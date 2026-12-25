// Package agent runs inside a managed cluster. It never keeps a long-lived
// connection open: it pushes snapshots and long-polls for commands with
// ordinary HTTPS requests, so proxies and load balancers that cut idle or
// upgraded connections (WebSocket) do not break it.
package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

type Agent struct {
	ServerURL string
	Token     string
	HTTP      *http.Client
	Collector *Collector
	Executor  *Executor
	Interval  time.Duration
	// PollWait is how long the server may hold a command poll open. Keep it
	// below the shortest request timeout of anything between agent and server.
	PollWait    time.Duration
	Concurrency int
	Log         *slog.Logger

	// retryAfter is how long it waits before it sends a result again.
	retryAfter time.Duration
	// finishIn is how long what it is doing may go on once it is told to
	// stop, and tellIn how much longer the results have to be sent.
	finishIn, tellIn time.Duration
	// name is what it calls itself since it started.
	name      string
	startedAt atomic.Int64
	// lastRound is when the report loop last finished a round, whether the
	// report got through or not.
	lastRound atomic.Int64
	// partial are the errors of the last round's snapshot; the report loop's
	// own.
	partial []string
}

// Run blocks until ctx is cancelled, and what it was doing then has ended.
func (a *Agent) Run(ctx context.Context) {
	a.startedAt.Store(time.Now().UnixNano())
	if a.retryAfter == 0 {
		a.retryAfter = time.Second
	}
	if a.finishIn == 0 {
		a.finishIn, a.tellIn = 5*time.Second, 5*time.Second
	}
	id := make([]byte, 8)
	rand.Read(id)
	a.name = hex.EncodeToString(id)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.reportLoop(ctx) }()
	go func() { defer wg.Done(); a.commandLoop(ctx) }()
	wg.Wait()
}

// Healthy is false when the report loop has not finished a round for a long
// time, i.e. the agent is stuck. An unreachable server does not count: every
// request has a timeout, so rounds keep finishing, and restarting the agent
// would not bring the server back.
func (a *Agent) Healthy(now time.Time) bool {
	last := a.lastRound.Load()
	if last == 0 {
		last = a.startedAt.Load()
	}
	if last == 0 {
		return true // not started yet
	}
	return now.Sub(time.Unix(0, last)) < max(5*a.Interval, 5*time.Minute)
}

func (a *Agent) endpoint(path string) string {
	return strings.TrimRight(a.ServerURL, "/") + path
}

func (a *Agent) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.endpoint(path), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("User-Agent", "kartal-agent/"+a.Collector.Version)
	return req, nil
}

func (a *Agent) reportLoop(ctx context.Context) {
	for {
		start := time.Now()
		var err error
		if caught := guard.Do(a.Log, "a report", func() { err = a.reportOnce(ctx) }); caught != nil {
			err = caught
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.Log.Warn("report failed", "err", err)
		} else {
			a.Log.Debug("report sent", "took", time.Since(start))
		}
		a.lastRound.Store(time.Now().UnixNano())
		if !sleep(ctx, a.Interval) {
			return
		}
	}
}

func (a *Agent) reportOnce(ctx context.Context) error {
	snap := a.Collector.Collect(ctx)
	snap.Capabilities = a.Executor.Capabilities()
	a.tellPartial(snap.Errors)
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err := json.NewEncoder(zw).Encode(snap); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := a.newRequest(ctx, http.MethodPost, "/agent/v1/report", &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode/100 != 2 {
		return statusError(resp)
	}
	return nil
}

// tellPartial logs what a snapshot could not read, once, not every round it
// stays so, and that nothing is missing any more.
func (a *Agent) tellPartial(errs []string) {
	for _, e := range errs {
		if !slices.Contains(a.partial, e) {
			a.Log.Warn("partial collection", "err", e)
		}
	}
	if len(errs) == 0 && len(a.partial) > 0 {
		a.Log.Info("collection is complete again")
	}
	a.partial = errs
}

// commandLoop runs what the server asks for. Told to stop, as when its pod
// is replaced, it lets quick commands end, and tells the server of the
// others that they will not: somebody waits for them.
func (a *Agent) commandLoop(ctx context.Context) {
	sem := make(chan struct{}, max(a.Concurrency, 1))
	failures := 0
	work, endWork := guard.After(ctx, a.finishIn)
	tell, endTell := guard.After(ctx, a.finishIn+a.tellIn)
	var running sync.WaitGroup
	defer func() {
		done := make(chan struct{})
		go func() { running.Wait(); close(done) }()
		select {
		case <-done:
		case <-tell.Done():
		}
		endWork()
		endTell()
	}()
	send := func(res protocol.Result) {
		if err := a.deliver(tell, res); err != nil {
			a.Log.Warn("sending result failed", "id", res.CommandID, "err", err)
		}
	}
	for ctx.Err() == nil {
		start := time.Now()
		cmds, err := a.poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			backoff := min(time.Second<<min(failures, 5), 30*time.Second)
			a.Log.Warn("command poll failed", "err", err, "retry_in", backoff)
			if !sleep(ctx, backoff) {
				return
			}
			continue
		}
		failures = 0
		if len(cmds) == 0 {
			// A server or proxy that answers at once instead of holding the
			// poll open must not turn this loop into a busy loop.
			if rest := time.Second - time.Since(start); rest > 0 && !sleep(ctx, rest) {
				return
			}
			continue
		}
		for i, cmd := range cmds {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				for _, cmd := range cmds[i:] {
					send(protocol.Result{CommandID: cmd.ID, Error: "the agent was stopped before it began; try again"})
				}
				return
			}
			running.Add(1)
			go func(cmd protocol.Command) {
				defer running.Done()
				defer func() { <-sem }()
				// Changes are worth a line each; reads (logs, lists, a "follow"
				// every few seconds) would drown them.
				level := slog.LevelDebug
				if altering(cmd) && !cmd.DryRun {
					level = slog.LevelInfo
				}
				a.Log.Log(ctx, level, "running command", "id", cmd.ID, "type", cmd.Type, "namespace", cmd.Namespace, "kind", cmd.Kind, "name", cmd.Name)
				res := a.Executor.Run(work, cmd)
				if work.Err() != nil {
					res = cutShort(cmd, res)
				}
				send(res)
			}(cmd)
		}
	}
}

// cutShort is what a command gave that was under way when the agent had to
// end: a change that was made stays made, but what a scan had found so far
// is not what there is.
func cutShort(cmd protocol.Command, res protocol.Result) protocol.Result {
	if res.OK && altering(cmd) {
		return res
	}
	return protocol.Result{CommandID: cmd.ID, Error: "the agent was stopped before it was done; try again"}
}

// changes are the commands that alter the cluster or run something in it.
var changes = map[string]bool{
	protocol.CommandRestart: true, protocol.CommandScale: true, protocol.CommandDelete: true,
	protocol.CommandCordon: true, protocol.CommandSuspend: true, protocol.CommandTrigger: true,
	protocol.CommandRollback: true, protocol.CommandExec: true, protocol.CommandApply: true,
}

// altering tells whether a command alters the cluster or runs something in
// it. The databases' commands do by what they ask for: the server keeps
// their backups' CronJobs as they should be every few minutes. So do the
// buckets', of which what lets a file out is worth a line too.
func altering(cmd protocol.Command) bool {
	switch {
	case cmd.Type == protocol.CommandDatabase && cmd.Database != nil:
		return cmd.Database.Op != protocol.DatabaseOverviewOp && cmd.Database.Op != protocol.DatabaseReplicationOp
	case cmd.Type == protocol.CommandBackup && cmd.Backup != nil:
		return cmd.Backup.Op != protocol.BackupSync
	case cmd.Type == protocol.CommandBucket && cmd.Bucket != nil:
		// A link lets a file out, and a download too, which begins once.
		b := cmd.Bucket
		return b.Op == protocol.BucketShare || b.Op == protocol.BucketAddRule || b.Op == protocol.BucketRemoveRule || b.Op == protocol.BucketRead && b.Offset == 0
	}
	return changes[cmd.Type]
}

func (a *Agent) poll(ctx context.Context) ([]protocol.Command, error) {
	wait := strconv.Itoa(int(a.PollWait / time.Second))
	req, err := a.newRequest(ctx, http.MethodGet, "/agent/v1/commands?wait="+wait, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(protocol.AgentHeader, a.name)
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode/100 != 2:
		return nil, statusError(resp)
	}
	var cmds []protocol.Command
	// Commands carry YAML to save at most; more is no command list.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&cmds); err != nil {
		return nil, fmt.Errorf("decode commands: %w", err)
	}
	return cmds, nil
}

// deliver sends a command's result: once more when the server could not be
// reached, as an answer may be of minutes of work; and when the server, or
// a proxy before it, would not take it, as too large, it says so in its
// place, so that whoever waits for it hears why at once.
func (a *Agent) deliver(ctx context.Context, res protocol.Result) error {
	for try := 0; ; try++ {
		err := a.sendResult(ctx, res)
		var refused *refusal
		switch {
		case err == nil || ctx.Err() != nil || try == 3:
			return err
		case !errors.As(err, &refused) || refused.code >= 500 || refused.code == http.StatusTooManyRequests:
			if !sleep(ctx, a.retryAfter<<try) {
				return err
			}
		case refused.code == http.StatusNotFound || !res.OK:
			// Nobody waits for it any more, or it will not take this either.
			return err
		default:
			a.Log.Warn("the server did not take a result", "id", res.CommandID, "bytes", len(res.Output), "err", err)
			res = protocol.Result{CommandID: res.CommandID, Error: fmt.Sprintf("the agent's answer, of %d KiB, was not taken: %s", len(res.Output)>>10, refused.status)}
		}
	}
}

func (a *Agent) sendResult(ctx context.Context, res protocol.Result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	req, err := a.newRequest(ctx, http.MethodPost, "/agent/v1/results", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode/100 != 2 {
		return statusError(resp)
	}
	return nil
}

// refusal is an answer of the server that is not a success.
type refusal struct {
	code   int
	status string
	text   string
}

func (r *refusal) Error() string { return "server returned " + r.status + ": " + r.text }

func statusError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	return &refusal{code: resp.StatusCode, status: resp.Status, text: strings.TrimSpace(string(b))}
}

// drain lets the connection be reused for the next request.
func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

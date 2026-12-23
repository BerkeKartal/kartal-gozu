// Package guard keeps work done in the background from taking its process
// down with it. net/http catches what a request's handler panics with; a
// goroutine of one's own that panics ends the program, and with it the
// pulls of a registry, the watching of every cluster, or an agent, over one
// image, answer or address that was not as expected. After lets it end what it
// is doing when it is told to stop.
package guard

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"
)

// Do runs f. Should it panic, that is logged with where it was, and given
// back as an error.
func Do(log *slog.Logger, what string, f func()) (err error) {
	defer Catch(log, what, &err)
	f()
	return nil
}

// Catch, deferred, makes what the function panicked with its error.
func Catch(log *slog.Logger, what string, err *error) {
	p := recover()
	if p == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	log.Error("a panic was caught", "in", what, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
	*err = fmt.Errorf("it failed unexpectedly (%v); the log tells where", p)
}

// After is ctx, but ends so much later: a program that is told to stop lets
// what it is doing come to its end. The function it answers ends it.
func After(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			cancel()
		case <-out.Done():
		}
	})
	return out, func() { stop(); cancel() }
}

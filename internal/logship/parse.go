// Package logship sends log lines to kartal-logs: those of the pods of a
// node, which the kubelet keeps under /var/log/pods, and those of files on
// a server outside the clusters. It follows the files as they grow and are
// rotated, joins the lines of a stack trace into one, and remembers how far
// it got, so that nothing is sent twice in the normal course of things and
// nothing is lost when kartal-logs cannot be reached for a while.
package logship

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// record is a line as the runtime or the program wrote it, before the
// lines of one message are joined.
type record struct {
	time    int64
	stderr  bool
	text    string
	partial bool // the runtime split the line; more of it follows
}

// The formats of the files followed.
const (
	formatCRI    = iota // /var/log/pods: "<time> <stream> <P|F> <text>"
	formatPlain         // a program's own file
	formatDocker        // the json-file driver: {"log": ..., "stream": ..., "time": ...}
)

// parseCRI reads a line of a container's log as containerd and CRI-O
// write it, and as dockershim did in JSON.
func parseCRI(line []byte) (record, bool) {
	if len(line) > 0 && line[0] == '{' {
		return parseDocker(line)
	}
	ts, rest, ok := bytes.Cut(line, []byte{' '})
	if !ok {
		return record{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(ts))
	if err != nil {
		return record{}, false
	}
	stream, rest, ok := bytes.Cut(rest, []byte{' '})
	if !ok {
		return record{}, false
	}
	r := record{time: t.UnixNano(), stderr: string(stream) == "stderr"}
	// The tag says whether the runtime split a long line; very old ones
	// leave it out.
	if tag, text, ok := bytes.Cut(rest, []byte{' '}); ok && len(tag) == 1 && (tag[0] == 'P' || tag[0] == 'F') {
		r.partial, r.text = tag[0] == 'P', string(text)
	} else if len(rest) == 1 && (rest[0] == 'P' || rest[0] == 'F') {
		r.partial = rest[0] == 'P'
	} else {
		r.text = string(rest)
	}
	return r, true
}

func parseDocker(line []byte) (record, bool) {
	var d struct {
		Log    string    `json:"log"`
		Stream string    `json:"stream"`
		Time   time.Time `json:"time"`
	}
	if json.Unmarshal(line, &d) != nil {
		return record{}, false
	}
	text := strings.TrimSuffix(d.Log, "\n")
	return record{time: d.Time.UnixNano(), stderr: d.Stream == "stderr", text: text, partial: !strings.HasSuffix(d.Log, "\n")}, true
}

// leadingTime finds the time a program wrote at the start of its line:
// 2026-11-29T10:00:00.123Z, 2026-11-29 10:00:00,123, 2026/11/29 10:00:00.
var leadingTime = regexp.MustCompile(`^\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)`)

var timeLayouts = []string{"2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999"}

// plainTime is the time at the start of a line of a program's file, in
// the server's zone when it names none; ok is false for a line without.
func plainTime(text string, loc *time.Location) (int64, bool) {
	if loc == nil {
		loc = time.Local
	}
	m := leadingTime.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	s := strings.NewReplacer("T", " ", "/", "-", ",", ".").Replace(m[1])
	for _, layout := range timeLayouts {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t.UnixNano(), true
		}
	}
	return 0, false
}

// joiner decides which lines carry on the message before them: by
// default those that start with a space or a tab, "Caused by:" and
// "... 12 more", as in a Java stack trace, and "--- End of stack trace from
// previous location ---", as in one of .NET; or, given what the first line
// of a message looks like, every line that does not.
type joiner struct {
	start *regexp.Regexp
}

var continuation = regexp.MustCompile(`^(?:[ \t]|Caused by:|\.\.\. \d+ (?:more|common frames omitted)|--- End of )`)

func (j joiner) carriesOn(text string) bool {
	if text == "" {
		return false
	}
	if j.start != nil {
		return !j.start.MatchString(text)
	}
	return continuation.MatchString(text)
}

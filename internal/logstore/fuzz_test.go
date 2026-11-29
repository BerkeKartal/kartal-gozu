package logstore

import (
	"encoding/json"
	"testing"
)

// FuzzText: any search text is read or refused, and a read one matches any
// line without a panic.
func FuzzText(f *testing.F) {
	for _, s := range []string{`timeout "connection refused"`, `-healthz /err(or)?/`, `status>=200 user!=admin`, `path~^/api/`,
		`/api/orders/12`, `a->b`, `"unclosed`, `/`, `-`, `x=`, `=y`, `a~(`, `duration>1.5s`} {
		f.Add(s, `{"status":201,"duration":"1.5s","user":{"id":7},"path":"/api/orders/12"}`)
		f.Add(s, `method=GET path=/health status=200 took=3`)
	}
	f.Fuzz(func(t *testing.T, text, line string) {
		m, err := parseText(text)
		if err != nil {
			return
		}
		m.match(line)
		DetectLevel(line)
		template(line)
	})
}

// FuzzDecode: a damaged chunk is refused or read, never a panic.
func FuzzDecode(f *testing.F) {
	var raw []byte
	var prev int64
	for i, e := range []Entry{{Time: 5, Level: LevelError, Text: "a"}, {Time: 3, Stderr: true, Text: "bb"}, {Time: 9, Text: ""}} {
		raw = appendEntry(raw, prev, e)
		prev = e.Time
		_ = i
	}
	f.Add(raw)
	f.Add([]byte{0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		decode(b, func(Entry) bool { return true })
	})
}

// FuzzPush: whatever a push says, it is refused or kept.
func FuzzPush(f *testing.F) {
	f.Add(`{"streams":[{"labels":{"pod":"p"},"entries":[{"t":"2026-11-29T10:00:00Z","m":"x","l":"error"}]}]}`)
	f.Add(`{"streams":[{"labels":{"pod":"p"},"entries":[{"t":1e300,"m":"x"}]}]}`)
	f.Add(`{"from":"-1","to":"9223372036854775807"}`)
	f.Fuzz(func(t *testing.T, s string) {
		var pb PushBody
		if json.Unmarshal([]byte(s), &pb) == nil {
			convert(pb, t0)
		}
		var q Query
		json.Unmarshal([]byte(s), &q)
	})
}

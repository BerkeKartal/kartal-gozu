package logship

import (
	"testing"
	"time"
)

// FuzzParse: any line of a runtime's or a program's file is read or left
// as it is, never a panic.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"2026-11-29T10:00:00.123456789Z stderr F connection refused", "2026-11-29T13:00:00+03:00 stdout P part",
		`{"log":"hello\n","stream":"stdout","time":"2026-11-29T10:00:00Z"}`, "2026-11-29 13:00:00,123 ERROR boom", "[2026/11/29 13:00:01] x",
		"x y z", "", " "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		parseCRI([]byte(s))
		plainTime(s, time.UTC)
		joiner{}.carriesOn(s)
	})
}

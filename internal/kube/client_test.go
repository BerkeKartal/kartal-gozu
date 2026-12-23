package kube

import (
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
)

func TestTailOf(t *testing.T) {
	var all strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&all, "line %04d\n", i)
	}
	for name, r := range map[string]*strings.Reader{"at once": strings.NewReader(all.String()), "a byte at a time": strings.NewReader(all.String())} {
		var got string
		var cut bool
		var err error
		if name == "at once" {
			got, cut, err = tailOf(r, 105)
		} else {
			got, cut, err = tailOf(iotest.OneByteReader(r), 105)
		}
		if want := "line 0990\n"; err != nil || !cut || !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "line 0999\n") {
			t.Errorf("%s: %q cut %v err %v", name, got, cut, err)
		}
	}
	if got, cut, err := tailOf(strings.NewReader("a\nb\n"), 100); got != "a\nb\n" || cut || err != nil {
		t.Errorf("what fits: %q %v %v", got, cut, err)
	}
	// A line longer than all that is kept has no start to begin from.
	if got, cut, _ := tailOf(strings.NewReader(strings.Repeat("x", 50)), 10); len(got) != 10 || !cut {
		t.Errorf("one long line: %q %v", got, cut)
	}
	if _, _, err := tailOf(iotest.TimeoutReader(iotest.OneByteReader(strings.NewReader("abc"))), 10); err == nil {
		t.Error("a broken answer is no error")
	}
}

package guard

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestDo(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	ran := false
	if err := Do(log, "a scan", func() { ran = true }); err != nil || !ran || out.Len() != 0 {
		t.Errorf("err %v, ran %v, log %q", err, ran, out.String())
	}
	var list []int
	err := Do(log, "a scan", func() { list[3]++ })
	if err == nil || !strings.Contains(err.Error(), "index out of range") {
		t.Errorf("err %v", err)
	}
	for _, want := range []string{"a scan", "index out of range", "guard_test.go"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log lacks %q: %s", want, out.String())
		}
	}
}

func TestCatchKeepsErrors(t *testing.T) {
	f := func() (n int, err error) {
		defer Catch(nil, "x", &err)
		return 1, errors.New("an error of its own")
	}
	if n, err := f(); n != 1 || err == nil || err.Error() != "an error of its own" {
		t.Errorf("%d, %v", n, err)
	}
}

func TestAfter(t *testing.T) {
	over := func(ctx context.Context, d time.Duration) bool {
		select {
		case <-ctx.Done():
			return true
		case <-time.After(d):
			return false
		}
	}
	type key struct{}
	ctx, stop := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	out, end := After(ctx, 300*time.Millisecond)
	defer end()
	early, endEarly := After(ctx, time.Hour)
	if over(out, 20*time.Millisecond) || out.Value(key{}) != "v" {
		t.Error("it is over before the first is")
	}
	stop()
	if over(out, 50*time.Millisecond) {
		t.Error("it is over with the first")
	}
	if !over(out, 10*time.Second) {
		t.Error("it is never over")
	}
	if endEarly(); !over(early, 10*time.Second) {
		t.Error("it is not over when it was ended")
	}
}

package api

import (
	"strconv"
	"testing"
	"time"
)

// Names tried once long ago do not stay forever.
func TestThrottleForgetsOldNames(t *testing.T) {
	var th throttle
	then := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 2*maxThrottled; i++ {
		th.failed("name-"+strconv.Itoa(i), then)
	}
	now := then.Add(nameWindow + time.Minute)
	th.failed("ayse", now)
	if n := len(th.byName); n > maxThrottled {
		t.Errorf("%d names kept", n)
	}
	// A name still being tried stays counted.
	for i := 0; i < nameFailures-1; i++ {
		th.failed("ayse", now)
	}
	if th.wait("ayse", now) == 0 {
		t.Error("ayse may try again at once")
	}
}

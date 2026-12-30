package slo

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestCompute(t *testing.T) {
	for _, x := range []struct {
		name      string
		count     Count
		target    float64
		ok        bool
		sli       float64
		remaining float64
		burn      float64
	}{
		{name: "no traffic", count: Count{}, target: 99.9},
		{name: "no error", count: Count{Good: 1000}, target: 99.9, ok: true, sli: 1, remaining: 1, burn: 0},
		{name: "half of the budget used", count: Count{Good: 9995, Bad: 5}, target: 99.9, ok: true, sli: 0.9995, remaining: 0.5, burn: 0.5},
		{name: "the budget just used up", count: Count{Good: 999, Bad: 1}, target: 99.9, ok: true, sli: 0.999, remaining: 0, burn: 1},
		{name: "the budget just used up at 99%", count: Count{Good: 99, Bad: 1}, target: 99, ok: true, sli: 0.99, remaining: 0, burn: 1},
		{name: "past the budget", count: Count{Good: 997, Bad: 3}, target: 99.9, ok: true, sli: 0.997, remaining: -2, burn: 3},
		{name: "every request failed", count: Count{Bad: 10}, target: 99.9, ok: true, sli: 0, remaining: -999, burn: 1000},
		{name: "one request, which failed", count: Count{Bad: 1}, target: 50, ok: true, sli: 0, remaining: -1, burn: 2},
		{name: "a low target", count: Count{Good: 95, Bad: 5}, target: 90, ok: true, sli: 0.95, remaining: 0.5, burn: 0.5},
		{name: "a target of 100, which has no budget", count: Count{Good: 1}, target: 100},
		{name: "a count that is no number", count: Count{Good: math.NaN()}, target: 99},
	} {
		b, ok := Compute(x.count, x.target)
		if ok != x.ok {
			t.Errorf("%s: ok is %v", x.name, ok)
			continue
		}
		near := func(what string, got, want float64) {
			if math.Abs(got-want) > 1e-6 {
				t.Errorf("%s: %s is %v, want %v", x.name, what, got, want)
			}
		}
		near("the SLI", b.SLI, x.sli)
		near("what remains", b.Remaining, x.remaining)
		near("the burn rate", b.Burn, x.burn)
		if ok {
			near("the error rate", b.ErrorRate, 1-x.sli)
			// Round numbers come out round: they are compared to limits.
			if x.remaining == 0 && (b.Remaining != 0 || math.Signbit(b.Remaining)) {
				t.Errorf("%s: %v remains, not 0", x.name, b.Remaining)
			}
		}
	}
}

func TestSeverity(t *testing.T) {
	r := func(v float64) *float64 { return &v }
	none := (*float64)(nil)
	// The rates over 5m, 1h, 30m and 6h.
	for _, x := range []struct {
		name          string
		m5, h1, m30   *float64
		h6            *float64
		unknown       time.Duration
		want          string
		sure          bool
		detailMention string
	}{
		{"all is well", r(0), r(0.2), r(0.1), r(0.4), 0, "", true, ""},
		{"no traffic", none, none, none, none, 0, "", true, ""},
		{"both short windows past 14.4", r(20), r(15), r(16), r(3), 0, "critical", true, "15 times too fast over 1h and 20 times over 5m, more than 14.4"},
		{"at the limit is not past it", r(14.4), r(14.4), r(6), r(6), 0, "", true, ""},
		{"it was bad, and is over", r(0), r(40), r(2), r(8), 0, "", true, ""},
		{"it just began", r(40), r(3), r(5), r(1), 0, "", true, ""},
		{"slow but steady", r(7), r(7), r(7), r(6.5), 0, "warning", true, "6.5 times too fast over 6h and 7 times over 30m, more than 6"},
		{"both alerts", r(100), r(100), r(100), r(100), 0, "critical", true, "100 times"},
		{"critical though the slow windows are unknown", r(20), r(20), none, none, 6 * time.Hour, "critical", true, ""},
		{"an unknown window", none, r(20), r(1), r(1), 5 * time.Minute, "", false, ""},
		{"a warning, or worse: a fast window is unknown", none, r(20), r(7), r(7), 5 * time.Minute, "warning", false, ""},
		{"an unknown window that could not make an alert by itself", none, r(2), r(1), r(1), 5 * time.Minute, "", true, ""},
		{"a warning, and an unknown window could not make it worse", none, r(9), r(7), r(7), 5 * time.Minute, "warning", true, ""},
		{"just past a limit is not said to be at it", r(14.41), r(14.4001), r(1), r(1), 0, "critical", true, "14.5 times too fast over 1h and 14.5 times over 5m, more than 14.4"},
	} {
		burns := []Burn{{Window: 5 * time.Minute, Rate: x.m5}, {Window: time.Hour, Rate: x.h1},
			{Window: 30 * time.Minute, Rate: x.m30}, {Window: 6 * time.Hour, Rate: x.h6}}
		for i := range burns {
			if x.unknown != 0 && burns[i].Window == x.unknown {
				burns[i].Rate, burns[i].Unknown = nil, true
			}
		}
		got, detail, sure := Severity(burns)
		if got != x.want || sure != x.sure || !strings.Contains(detail, x.detailMention) || (got == "") != (detail == "") {
			t.Errorf("%s: %q %v %q", x.name, got, sure, detail)
		}
	}
	if s, _, sure := Severity(nil); s != "" || sure {
		t.Errorf("nothing measured: %q %v", s, sure)
	}
}

// With a low target, no burn rate gets past the limits.
func TestCanAlert(t *testing.T) {
	for _, x := range []struct {
		target            float64
		critical, warning bool
	}{{99.9, true, true}, {95, true, true}, {93, false, true}, {90, false, true}, {83, false, false}, {50, false, false}} {
		if c, w := CanAlert(x.target, "critical"), CanAlert(x.target, "warning"); c != x.critical || w != x.warning {
			t.Errorf("%v%%: critical %v, warning %v", x.target, c, w)
		}
		// As the calculation has it: every request fails, in every window.
		b, _ := Compute(Count{Bad: 1}, x.target)
		var burns []Burn
		for _, w := range []time.Duration{5 * time.Minute, 30 * time.Minute, time.Hour, 6 * time.Hour} {
			burns = append(burns, Burn{Window: w, Rate: &b.Burn})
		}
		got, _, _ := Severity(burns)
		if (got == "critical") != x.critical || (got != "") != x.warning {
			t.Errorf("%v%%, all failing: %q", x.target, got)
		}
	}
}

func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{5 * time.Minute: "5m", 30 * time.Minute: "30m", time.Hour: "1h", 6 * time.Hour: "6h", 720 * time.Hour: "30d"} {
		if got := span(d); got != want {
			t.Errorf("%v: %s, want %s", d, got, want)
		}
	}
}

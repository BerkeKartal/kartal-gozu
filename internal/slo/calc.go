// Package slo measures the SLOs kept in the settings: how many of a
// service's requests went well, how much of the error budget is left and
// how fast it burns. It counts them in a Prometheus (Traefik's requests)
// or in Elastic APM (transactions), keeps the results in the metric store
// for dashboards, and alerts when a budget burns too fast.
package slo

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Count is how many requests went well and how many failed.
type Count struct {
	Good, Bad float64
}

// Total are all requests.
func (c Count) Total() float64 { return c.Good + c.Bad }

// Budget is how an SLO is doing by a count of its requests.
type Budget struct {
	// SLI is the part of the requests that went well, 0 to 1; ErrorRate
	// the part that failed.
	SLI, ErrorRate float64
	// Remaining is the part of the error budget that is left: 1 without a
	// failed request, 0 when it is used up, below 0 past that.
	Remaining float64
	// Burn is the burn rate: at 1 the budget is just used up at the end of
	// the window, at 2 in half of it.
	Burn float64
}

// Allowed is the part of the requests that may fail: 0.001 at 99.9%.
func Allowed(target float64) float64 { return 1 - target/100 }

// Compute tells how an SLO is doing. Without requests there is nothing to
// tell (ok is false): no traffic is not a service that works.
func Compute(c Count, target float64) (b Budget, ok bool) {
	total, allowed := c.Total(), Allowed(target)
	if !(total > 0) || !(allowed > 0) || math.IsInf(total, 0) {
		return Budget{}, false
	}
	b.ErrorRate = c.Bad / total
	b.SLI = 1 - b.ErrorRate
	b.Burn = exact(b.ErrorRate / allowed)
	b.Remaining = exact(1 - b.ErrorRate/allowed)
	return b, true
}

// exact takes away what floats add to a round number: a budget that is
// just used up is 0, not -0.00000000000005.
func exact(v float64) float64 {
	r := math.Round(v*1e9) / 1e9
	if r == 0 {
		return 0 // not -0
	}
	return r
}

// limit is a burn rate that alerts when both of its windows are past it:
// the long one says that it matters, the short one that it still goes on.
type limit struct {
	severity    string
	long, short time.Duration
	above       float64
}

// limits are the worst first. Over 30 days, 14.4 for an hour is 2% of the
// budget, and 6 for six hours is 5% of it.
var limits = []limit{
	{"critical", time.Hour, 5 * time.Minute, 14.4},
	{"warning", 6 * time.Hour, 30 * time.Minute, 6},
}

// Burn is the burn rate over a window of the last while.
type Burn struct {
	Window time.Duration
	// Rate is nil when there was no traffic.
	Rate *float64
	// Unknown says that the source had nothing at all for the window, not
	// even of other services: that is no lack of traffic, and tells
	// nothing about the service.
	Unknown bool
}

// Severity is the alert that burn rates make: critical, warning, or empty.
// sure is false when it could be another, or a worse one, by what is not
// known: of a limit's two windows, one that is known to be below it settles
// it.
func Severity(burns []Burn) (severity, detail string, sure bool) {
	rate := map[time.Duration]Burn{}
	for _, b := range burns {
		rate[b.Window] = b
	}
	sure = true
	for _, l := range limits {
		long, short := rate[l.long], rate[l.short]
		if past(long, l.above) && past(short, l.above) {
			return l.severity, fmt.Sprintf("the error budget burns %s times too fast over %s and %s times over %s, more than %s",
				roundUp(*long.Rate), span(l.long), roundUp(*short.Rate), span(l.short), number(l.above)), sure
		}
		if (past(long, l.above) || unknown(rate, l.long)) && (past(short, l.above) || unknown(rate, l.short)) {
			sure = false
		}
	}
	return "", "", sure
}

func past(b Burn, above float64) bool { return b.Rate != nil && *b.Rate > above }

func unknown(rate map[time.Duration]Burn, window time.Duration) bool {
	b, measured := rate[window]
	return !measured || b.Unknown
}

func number(v float64) string {
	return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0")
}

// roundUp writes a rate that is past a limit: 14.41 is past 14.4, and is
// not to be read as 14.4.
func roundUp(v float64) string { return number(math.Ceil(exact(v*10)) / 10) }

// span is a window as people and PromQL say it: 5m, 1h, 30d.
func span(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

// CanAlert tells whether a target leaves room for an alert of a severity:
// when every request fails, the burn rate is 1/Allowed, and at 90% that is
// 10, which never gets past 14.4.
func CanAlert(target float64, severity string) bool {
	for _, l := range limits {
		if l.severity == severity {
			return exact(1/Allowed(target)) > l.above
		}
	}
	return false
}

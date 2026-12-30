package settings

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode"
)

// SLO is what is promised of a service: that so many of its requests go
// well over a window of time, such as 99.9% over 30 days. What may go
// wrong within that is its error budget.
type SLO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Service is the service's name in the source: Traefik's label
	// "service", in which * stands for anything between two dashes, or
	// APM's service.name.
	Service string `json:"service"`
	// Target is the promise in percent, above 0 and below 100: at 100 no
	// request may ever fail, and there is no budget to reckon with.
	Target float64 `json:"target"`
	// Window is over how many days, 30 when unset.
	Window int `json:"window"`
	// Source is what counts the requests: SLOPrometheus or SLOElasticAPM.
	Source string `json:"source"`
	// DataSource is the ID of the data source of that kind; empty, for
	// Prometheus, is the server's own metric store.
	DataSource string `json:"dataSource,omitempty"`
}

const (
	// SLOPrometheus counts Traefik's requests in a Prometheus, or in the
	// server's own metric store.
	SLOPrometheus = "prometheus"
	// SLOElasticAPM counts the transactions of Elastic APM.
	SLOElasticAPM = "elastic_apm"

	// MaxSLOs keeps the server from loading the sources: each is measured
	// every minute.
	MaxSLOs          = 50
	defaultSLOWindow = 30
	maxSLOWindow     = 90
)

// DataSourceType is the type of data source an SLO's source is.
func (o SLO) DataSourceType() string {
	if o.Source == SLOElasticAPM {
		return SourceElasticsearch
	}
	return SourcePrometheus
}

// Normalize trims an SLO and fills in the defaults, then validates it.
func (o *SLO) Normalize() error {
	for _, s := range []*string{&o.Name, &o.Service, &o.Source, &o.DataSource} {
		*s = strings.TrimSpace(*s)
	}
	if o.Window == 0 {
		o.Window = defaultSLOWindow
	}
	return o.Validate()
}

// Validate tells what is wrong with an SLO, if anything.
func (o SLO) Validate() error {
	control := func(s string) bool { return strings.IndexFunc(s, unicode.IsControl) >= 0 }
	switch {
	case o.Name == "" || longer(o.Name, 100) || control(o.Name):
		return errors.New("the name must be 1 to 100 characters on one line")
	case o.Service == "" || longer(o.Service, 300) || control(o.Service):
		return errors.New("give the service's name, of up to 300 characters")
	case math.IsNaN(o.Target) || o.Target <= 0 || o.Target >= 100:
		return errors.New("the target must be above 0 and below 100 percent, such as 99.9: at 100 no request may ever fail, and there is no error budget")
	case o.Target > 99.9999:
		// The numbers would be smaller than what a float can tell apart.
		return errors.New("the target may be 99.9999 percent at most")
	case o.Window < 1 || o.Window > maxSLOWindow:
		return fmt.Errorf("the window must be 1 to %d days", maxSLOWindow)
	case o.Source != SLOPrometheus && o.Source != SLOElasticAPM:
		return fmt.Errorf("the source must be %s or %s, not %q", SLOPrometheus, SLOElasticAPM, o.Source)
	case len(o.DataSource) > 64:
		return errors.New("choose the data source to count in")
	case o.Source == SLOElasticAPM && o.DataSource == "":
		return errors.New("choose the Elasticsearch data source that has the APM metrics")
	case o.Source == SLOElasticAPM && strings.Contains(o.Service, "*"):
		return errors.New("give the service's whole name, as APM has it: * is for Traefik's services only")
	}
	return nil
}

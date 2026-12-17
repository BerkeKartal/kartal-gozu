package settings

import "time"

// AppTarget is a web app that admins scan (app scans): at an address
// (Kind "url"), or the Service or the Pod Object in Namespace of Cluster
// (Kind "service" or "pod"), on Port, over HTTPS when HTTPS is set. The
// tokens of its identities are secrets: the API tells only whether one is
// kept.
type AppTarget struct {
	ID      string `json:"id"`
	Cluster string `json:"cluster"`
	// Name names it in alerts and suppressions ("App/shop/...").
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	URL       string `json:"url,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Object    string `json:"object,omitempty"`
	Port      int    `json:"port,omitempty"`
	HTTPS     bool   `json:"https,omitempty"`
	// Paths are where to start besides the root; Exclude what not to ask
	// for, by what paths start with.
	Paths   []string `json:"paths,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// Identities are the users the scan asks as.
	Identities []AppIdentity `json:"identities,omitempty"`
	// Active adds the checks that send made-up input: only for apps whose
	// owners agreed to it.
	Active      bool `json:"active,omitempty"`
	MaxRequests int  `json:"maxRequests,omitempty"`
	PerSecond   int  `json:"perSecond,omitempty"`
	// EveryHours is how often the server scans it; 0 only when asked.
	EveryHours int       `json:"everyHours,omitempty"`
	By         string    `json:"by,omitempty"`
	At         time.Time `json:"at"`
}

// AppIdentity is a user an app scan asks as: its requests carry Header
// set to Value.
type AppIdentity struct {
	Name   string `json:"name"`
	Header string `json:"header"`
	Value  string `json:"value,omitempty"`
}

// MaxAppTargets bounds the apps scanned, of all clusters: they share the
// settings' Secret.
const MaxAppTargets = 100

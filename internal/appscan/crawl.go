package appscan

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The places an app describes itself: robots.txt and sitemaps name its
// pages, OpenAPI documents its API's.
var apiDocs = []string{
	"openapi.json", "swagger.json", "v3/api-docs", "v2/api-docs", "api-docs", "swagger/v1/swagger.json",
	"api/openapi.json", "api/swagger.json", "swagger/doc.json",
}

// skipped are kinds of files the crawl does not ask for: they hold no
// links, and seldom anything else it looks for.
var skippedExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".bmp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true, ".css": true, ".mp4": true,
	".webm": true, ".mp3": true, ".wav": true, ".pdf": true, ".zip": true, ".gz": true, ".tgz": true, ".rar": true,
	".7z": true, ".exe": true, ".msi": true, ".dmg": true, ".iso": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true, ".map": true, ".wasm": true,
}

var (
	// htmlLink finds where a page links to: href, src, action and the
	// like, quoted.
	htmlLink = regexp.MustCompile(`(?i)\b(?:href|src|action|data-src|data-url|formaction)\s*=\s*(?:"([^"]{1,500})"|'([^']{1,500})')`)
	// bareLink finds those without quotes, as pages made small have them
	// (<script src=/js/app.js>): in a tag alone, as a script's text may
	// well set a.href=b.
	bareLink = regexp.MustCompile("(?i)<[a-z][a-z0-9-]*\\b(?:[^<>]{0,1000}?\\s)?(?:href|src|action|data-src|data-url|formaction)=([^\\s\"'`=<>]{1,500})")
	// scriptPath finds addresses in scripts: quoted strings that start
	// with / and look like paths.
	scriptPath = regexp.MustCompile("[\"'`](/[A-Za-z0-9_~.\\-/]{1,200}(?:\\?[A-Za-z0-9_~.\\-=&%]{0,200})?)[\"'`]")
	// templatePath finds addresses in templates, up to what they fill in:
	// `/api/orders/${id}` and `/api/orders?page=${n}` are /api/orders.
	templatePath = regexp.MustCompile("`(/[A-Za-z0-9_~.\\-/]{1,200})(?:\\?|\\$\\{)")
	// scriptPart finds the parts of a script a bundler loads on demand:
	// import("./Page-1a2b.js") beside it, and "assets/Page-1a2b.js" from
	// the app's root.
	scriptPart = regexp.MustCompile(`["'](\.{1,2}/[A-Za-z0-9_\-./]{1,200}\.m?js|[A-Za-z0-9_\-]{1,100}/[A-Za-z0-9_\-./]{1,200}\.m?js)["']`)
	// fullURL finds absolute addresses, to keep those of the app's own.
	fullURL = regexp.MustCompile(`https?://[A-Za-z0-9.\-:\[\]]+(?:/[A-Za-z0-9_~.\-/%]*)?(?:\?[A-Za-z0-9_~.\-=&%]*)?`)
	formTag = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	method  = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?\s*([a-z]+)`)
	action  = regexp.MustCompile(`(?i)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	field   = regexp.MustCompile(`(?i)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*(?:"([^"]{1,100})"|'([^']{1,100})'|([^\s"'>]{1,100}))`)
	locTag  = regexp.MustCompile(`(?i)<loc>\s*([^<\s]{1,500})\s*</loc>`)
)

// seed queues where the crawl starts: the app's root and the paths given,
// as each identity and anyone; what robots.txt and the sitemap name; the
// API that an OpenAPI document describes.
func (s *scanner) seed() {
	starts := []*url.URL{s.base}
	for _, p := range s.opt.Paths {
		starts = append(starts, s.at(p))
	}
	whos := []int{-1}
	if n := len(s.opt.Identities); n > 0 {
		whos = whos[:0]
		for i := range n {
			whos = append(whos, i)
		}
	}
	for _, who := range whos {
		for _, u := range starts {
			s.enqueue(u, who, true)
		}
	}
	first := whos[0]
	if r, err := s.get(s.at("robots.txt"), -1, nil); err == nil && r.ok() && !s.soft404(r) && !r.html() {
		for _, line := range strings.Split(string(r.body[:min(len(r.body), 64<<10)]), "\n") {
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "allow", "disallow":
				value, _, _ = strings.Cut(value, "*")
				value = strings.TrimSuffix(value, "$")
				if strings.HasPrefix(value, "/") && len(value) > 1 {
					if u, err := s.base.Parse(value); err == nil {
						s.enqueue(u, first, false)
					}
				}
			case "sitemap":
				if u, err := s.base.Parse(value); err == nil {
					s.sitemap(u, first)
				}
			}
		}
	}
	s.sitemap(s.at("sitemap.xml"), first)
	// An API's description is asked for as anyone, and, where anyone is
	// told to sign in, as the first user: what it describes is crawled as
	// them, and the finding says who may read it.
	for _, d := range apiDocs {
		u := s.at(d)
		p, err := s.get(u, -1, nil)
		if err == nil && first >= 0 && (p.status == http.StatusUnauthorized || p.status == http.StatusForbidden) {
			p, err = s.get(u, first, nil)
		}
		if errors.Is(err, errBudget) {
			return
		}
		if err != nil {
			continue
		}
		s.fetched[key(u)] = true
		if p.ok() && strings.Contains(p.media, "json") && s.openAPI(p, first) {
			s.look(p)
			f := finding("app-api-description", s.shown(p.url))
			f.Identity = s.identityName(p.who)
			s.add(f, "")
			break
		}
	}
}

// sitemap queues the addresses a sitemap names, up to 100.
func (s *scanner) sitemap(u *url.URL, who int) {
	if !s.inScope(u) || s.fetched[key(u)] {
		return
	}
	s.fetched[key(u)] = true
	p, err := s.get(u, -1, nil)
	if err != nil || !p.ok() || s.soft404(p) || !strings.Contains(p.media, "xml") {
		return
	}
	for i, m := range locTag.FindAllSubmatch(p.body, 100) {
		if i >= 100 {
			break
		}
		if v, err := url.Parse(html.UnescapeString(string(m[1]))); err == nil {
			s.enqueue(v, who, false)
		}
	}
}

// openAPI queues the GET operations of an OpenAPI (or Swagger) document:
// a path's parameters as 1, an ID that may well exist. It says whether
// the answer was such a document.
func (s *scanner) openAPI(p *page, who int) bool {
	var doc struct {
		OpenAPI  string                                `json:"openapi"`
		Swagger  string                                `json:"swagger"`
		BasePath string                                `json:"basePath"`
		Servers  []struct{ URL string }                `json:"servers"`
		Paths    map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(p.body, &doc) != nil || (doc.OpenAPI == "" && doc.Swagger == "") {
		return false
	}
	prefix := doc.BasePath
	if len(doc.Servers) > 0 {
		if u, err := url.Parse(doc.Servers[0].URL); err == nil && (u.Host == "" || strings.EqualFold(u.Host, s.base.Host)) {
			prefix = u.Path
		}
	}
	names := make([]string, 0, len(doc.Paths))
	for name, ops := range doc.Paths {
		if _, ok := ops["get"]; ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names[:min(len(names), 150)] {
		filled := paramRE.ReplaceAllString(name, "1")
		full := path.Join("/", prefix, filled)
		if strings.HasSuffix(filled, "/") {
			full += "/"
		}
		u := &url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: full}
		if !s.inScope(u) {
			// Paths of the app's own, which a proxy put under a path.
			u.Path = strings.TrimSuffix(s.base.Path, "/") + full
		}
		s.enqueue(u, who, false)
	}
	return true
}

var paramRE = regexp.MustCompile(`\{[^}/]*\}`)

// enqueue queues an address for the crawl, once.
func (s *scanner) enqueue(u *url.URL, who int, again bool) {
	if who < 0 && len(s.opt.Identities) > 0 {
		who = 0 // the crawl asks as a user when it has one: it is shown more
	}
	u = s.base.ResolveReference(u)
	u.Fragment = ""
	if !s.inScope(u) || skippedExt[strings.ToLower(path.Ext(u.Path))] {
		return
	}
	if len(s.queue) >= maxPages*2 {
		return
	}
	// Once for any identity, or, again, once for each: a page links to
	// hundreds of addresses, the queue may hold hundreds.
	k := key(u)
	as := k + "\x00" + strconv.Itoa(who)
	if !again && (s.queued[k] || s.fetched[k]) || s.queued[as] {
		return
	}
	s.queued[k], s.queued[as] = true, true
	s.queue = append(s.queue, queued{u, who})
}

// crawl looks at the app's pages, following its links: each page as the
// identity that found it. What needs signing in is asked again as anyone,
// later (signInChecks).
func (s *scanner) crawl() {
	s.fetched[key(s.base)] = true
	s.pages++
	s.follow(s.home)
	s.seed()
	done := map[string]bool{key(s.base) + "\x00-1": true}
	for len(s.queue) > 0 && s.pages < maxPages && s.used < s.crawlUntil {
		q := s.queue[0]
		s.queue = s.queue[1:]
		k := key(q.u)
		wk := k + "\x00" + strconv.Itoa(q.who)
		if done[wk] || (s.fetched[k] && q.who < 0) {
			continue
		}
		done[wk] = true
		p, err := s.get(q.u, q.who, nil)
		if errors.Is(err, errBudget) || s.ctx.Err() != nil {
			return
		}
		if err != nil {
			continue
		}
		s.fetched[k] = true
		s.pages++
		if q.who >= 0 {
			s.byWho = append(s.byWho, s.keep(p))
		}
		s.look(p)
		s.follow(p)
	}
	switch left := len(s.queue); {
	case left > 0 && s.pages >= maxPages:
		s.skip(fmt.Sprintf("the crawl stopped at the %d pages it looks at, with %d addresses not looked at: name the paths to look at, and leave out those that need no look", maxPages, left))
	case left > 0:
		s.skip(fmt.Sprintf("the crawl stopped with %d addresses not looked at, to keep requests for the checks after it: allow more requests, or name the paths to look at", left))
	}
}

// follow queues what a page links to, as the identity that saw it.
func (s *scanner) follow(p *page) {
	if loc := p.header.Get("Location"); loc != "" && p.status >= 300 && p.status < 400 {
		if u, err := p.url.Parse(loc); err == nil {
			s.enqueue(u, p.who, false)
		}
	}
	// A single-page app answers every address with its home page: there,
	// it is what the app is, not what it says where there is nothing.
	if !p.ok() || !p.text() || (s.soft404(p) && key(p.url) != key(s.base)) {
		return
	}
	body := p.searched()
	// A script is searched to its end, up to maxScript: as far into it as
	// into anything else, the names in it go as much further.
	n := 1
	if p.script() {
		n = maxScript / maxSearched
	}
	var links []string
	if p.html() {
		for _, m := range htmlLink.FindAllStringSubmatch(body, 500) {
			links = append(links, html.UnescapeString(m[1]+m[2]))
		}
		for _, m := range bareLink.FindAllStringSubmatch(body, 500) {
			links = append(links, html.UnescapeString(m[1]))
		}
		s.forms(p, body)
	}
	if p.script() || p.html() || p.data() {
		for _, m := range scriptPath.FindAllStringSubmatch(body, 500*n) {
			if !strings.HasPrefix(m[1], "//") {
				links = append(links, m[1])
			}
		}
		for _, m := range templatePath.FindAllStringSubmatch(body, 200*n) {
			if l := strings.TrimRight(m[1], "/"); l != "" && !strings.HasPrefix(m[1], "//") {
				links = append(links, l)
			}
		}
	}
	if p.script() || p.html() {
		s.chunks(p, body)
	}
	if p.script() {
		// A part named from the app's root is in the script's own folder
		// (assets/, static/js/): other names in a bundle are of its
		// libraries, and not on the app.
		dir, _, _ := strings.Cut(strings.TrimPrefix(p.url.Path, s.base.Path), "/")
		for _, m := range scriptPart.FindAllStringSubmatch(body, 200*n) {
			from := s.base
			if strings.HasPrefix(m[1], ".") {
				from = p.url
			} else if !strings.HasPrefix(m[1], dir+"/") {
				continue
			}
			if u, err := from.Parse(m[1]); err == nil {
				s.enqueue(u, p.who, false)
			}
		}
	}
	links = append(links, fullURL.FindAllString(body, 300*n)...)
	for _, l := range links {
		l = strings.TrimSpace(l)
		low := strings.ToLower(l)
		if l == "" || strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "mailto:") ||
			strings.HasPrefix(low, "data:") || strings.HasPrefix(low, "tel:") || strings.HasPrefix(l, "#") || strings.Contains(l, "${") {
			continue
		}
		u, err := p.url.Parse(l)
		if err != nil {
			continue
		}
		if u.RawQuery != "" && s.inScope(u) && len(s.params) < 100 {
			s.params = append(s.params, u)
		}
		s.enqueue(u, p.who, false)
	}
	if p.script() && len(s.maps) < 3 {
		// A script names its source map at its end, or in a header; the
		// same script is seen by each identity, its map is asked for once.
		ref := p.header.Get("SourceMap")
		if ref == "" {
			ref = p.header.Get("X-SourceMap")
		}
		if m := sourceMapRE.FindStringSubmatch(tail(body, 512)); m != nil {
			ref = m[1]
		}
		if u, err := p.url.Parse(strings.TrimSpace(ref)); ref != "" && err == nil && s.inScope(u) &&
			!slices.ContainsFunc(s.maps, func(v *url.URL) bool { return key(v) == key(u) }) {
			s.maps = append(s.maps, u)
		}
	}
}

var sourceMapRE = regexp.MustCompile(`//[#@] sourceMappingURL=([^\s'"]+\.map)\s*$`)

var (
	// chunkFile finds how webpack's runtime names the parts it loads on
	// demand, as their names are made when they are loaded:
	// "static/js/"+e+"."+{218:"0c7b3c64"}[e]+".chunk.js", the part's ID
	// put through a map of names first where parts are named
	// (({305:"settings"}[e]||e)), with no folder before it at all in some.
	chunkFile = regexp.MustCompile(`(?:"([A-Za-z0-9_\-./]{0,100})"\+)?\(?(?:\(\{([^{}]*)\}\[[\w$]+\]\|\|[\w$]+\)|[\w$]+)\+"([.~-])"\+\{([^{}]*)\}\[[\w$]+\]\+"([A-Za-z0-9_\-.]{0,40}\.m?js)"`)
	// chunkEntry is an entry of those maps: a part's ID, and its hash or
	// name.
	chunkEntry = regexp.MustCompile(`(?:"([^"]{1,200})"|'([^']{1,200})'|([\w$]{1,200}))\s*:\s*"([A-Za-z0-9_\-.~/]{1,200})"`)
	// publicPath is where the runtime loads the parts from (r.p="/").
	publicPath = regexp.MustCompile(`\.p\s*=\s*"([^"]{0,200})"`)
)

// maxChunks bounds the parts of a webpack runtime queued.
const maxChunks = 300

// chunks queues the parts a webpack runtime (in a script, or in a page, as
// Create React App puts it) loads on demand: their names are not in it
// whole, but made of a folder, the part's ID or name, and its hash.
func (s *scanner) chunks(p *page, body string) {
	n := 0
	for _, m := range chunkFile.FindAllStringSubmatchIndex(body, 10) {
		group := func(i int) string {
			if m[2*i] < 0 {
				return ""
			}
			return body[m[2*i]:m[2*i+1]]
		}
		folder, names, sep, hashes, suffix := group(1), group(2), group(3), group(4), group(5)
		// The public path is set beside the runtime's other parts: a
		// library's .p= megabytes away is not it.
		from := s.base
		near := body[max(m[0]-5000, 0):min(m[1]+5000, len(body))]
		if pm := publicPath.FindStringSubmatch(near); pm != nil && pm[1] != "" && pm[1] != "auto" {
			if u, err := s.base.Parse(pm[1]); err == nil {
				from = u
			}
		}
		named := map[string]string{}
		for _, e := range chunkEntry.FindAllStringSubmatch(names, maxChunks) {
			named[e[1]+e[2]+e[3]] = e[4]
		}
		for _, e := range chunkEntry.FindAllStringSubmatch(hashes, maxChunks) {
			if n >= maxChunks {
				return
			}
			id := e[1] + e[2] + e[3]
			name, ok := named[id]
			if !ok {
				name = id
			}
			file := folder + name + sep + e[4] + suffix
			if strings.Contains(file, "..") || strings.ContainsAny(file, `"'\ `) {
				continue
			}
			if u, err := from.Parse(file); err == nil {
				s.enqueue(u, p.who, false)
				n++
			}
		}
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// forms keeps the forms that send with GET, with their fields, for the
// active checks: such a form's address with a query is what a person
// sends.
func (s *scanner) forms(p *page, body string) {
	for _, m := range formTag.FindAllStringSubmatch(body, 20) {
		attrs, inner := m[1], m[2]
		if mm := method.FindStringSubmatch(attrs); mm != nil && !strings.EqualFold(mm[1], "get") {
			continue
		}
		target := ""
		if a := action.FindStringSubmatch(attrs); a != nil {
			target = html.UnescapeString(a[1] + a[2] + a[3])
		}
		u, err := p.url.Parse(target)
		if err != nil || !s.inScope(u) {
			continue
		}
		q := u.Query()
		for _, f := range field.FindAllStringSubmatch(inner, 20) {
			name := html.UnescapeString(f[1] + f[2] + f[3])
			if !q.Has(name) {
				q.Set(name, "kartal")
			}
		}
		if len(q) == 0 {
			continue
		}
		u.RawQuery = q.Encode()
		if s.inScope(u) && len(s.params) < 100 {
			s.params = append(s.params, u)
		}
	}
}

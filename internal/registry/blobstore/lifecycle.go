package blobstore

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// A bucket's rules (its lifecycle configuration) are written all at once:
// S3 has no way to add one. The rules that are there are kept as they are,
// letter by letter, whatever they say, and nothing is written when they
// are not those that the person saw.

const (
	lifecycleNS = "http://s3.amazonaws.com/doc/2006-03-01/"
	// maxLifecycle bounds the configuration: S3 takes a thousand rules.
	maxLifecycle = 4 << 20
	// transitionHeader is a setting of the whole configuration that S3
	// keeps in a header; left out, it would go back to the default.
	transitionHeader = "X-Amz-Transition-Default-Minimum-Object-Size"
)

// ErrRulesChanged is a change to rules that are not as they were seen.
var ErrRulesChanged = errors.New(protocol.RulesChanged)

type lifecycleRule struct {
	Raw    string `xml:",innerxml"`
	ID     string `xml:"ID"`
	Status string `xml:"Status"`
	// Prefix is where older rules say it.
	Prefix *string `xml:"Prefix"`
	Filter *struct {
		lifecycleFilter
		And *lifecycleFilter `xml:"And"`
	} `xml:"Filter"`
	Expiration *struct {
		Days         int    `xml:"Days"`
		Date         string `xml:"Date"`
		DeleteMarker bool   `xml:"ExpiredObjectDeleteMarker"`
	} `xml:"Expiration"`
	Old *struct {
		Days int `xml:"NoncurrentDays"`
		Keep int `xml:"NewerNoncurrentVersions"`
	} `xml:"NoncurrentVersionExpiration"`
	Abort *struct {
		Days int `xml:"DaysAfterInitiation"`
	} `xml:"AbortIncompleteMultipartUpload"`
	Transitions []struct {
		Days  int    `xml:"Days"`
		Date  string `xml:"Date"`
		Class string `xml:"StorageClass"`
	} `xml:"Transition"`
	OldTransitions []struct {
		Days  int    `xml:"NoncurrentDays"`
		Class string `xml:"StorageClass"`
	} `xml:"NoncurrentVersionTransition"`
}

type lifecycleFilter struct {
	Prefix string `xml:"Prefix"`
	Tags   []struct {
		Key   string `xml:"Key"`
		Value string `xml:"Value"`
	} `xml:"Tag"`
	Larger  int64 `xml:"ObjectSizeGreaterThan"`
	Smaller int64 `xml:"ObjectSizeLessThan"`
}

type lifecycle struct {
	rules      []lifecycleRule
	transition string
	version    string
}

// prefixed finds a name with a namespace's prefix, which a rule put into
// another document would have lost the meaning of.
var prefixed = regexp.MustCompile(`<[^\s/>!?]*:|\s[^\s=>]+:[^\s=>]+\s*=`)

func (b *Bucket) lifecycle(ctx context.Context) (*lifecycle, error) {
	resp, err := b.get(ctx, "", url.Values{"lifecycle": {""}}, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLifecycle+1))
	if err != nil {
		return nil, err
	}
	out := &lifecycle{transition: resp.Header.Get(transitionHeader)}
	switch {
	case resp.StatusCode == http.StatusNoContent,
		resp.StatusCode == http.StatusNotFound && bytes.Contains(raw, []byte("NoSuchLifecycleConfiguration")):
		raw = nil
	case resp.StatusCode == http.StatusNotImplemented:
		return nil, errors.New("this S3 service has no rules that delete old files")
	case resp.StatusCode != http.StatusOK:
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil, fmt.Errorf("reading the bucket's rules: %w", s3Error(resp))
	case len(raw) > maxLifecycle:
		return nil, errors.New("the bucket has too many rules to look at")
	}
	h := md5.New()
	if len(raw) > 0 {
		var doc struct {
			Rules []lifecycleRule `xml:"Rule"`
		}
		if err := xml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("the bucket's rules cannot be read: %w", err)
		}
		out.rules = doc.Rules
		for _, r := range out.rules {
			fmt.Fprintf(h, "%d:%s", len(r.Raw), r.Raw)
		}
		h.Write([]byte(out.transition))
	}
	out.version = hex.EncodeToString(h.Sum(nil))
	return out, nil
}

// key names a rule: by what it says, as not every one has an ID.
func (r lifecycleRule) key() string { return sha256Hex([]byte(r.Raw))[:24] }

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

func (r lifecycleRule) view() protocol.BucketRule {
	v := protocol.BucketRule{Key: r.key(), ID: r.ID, Enabled: r.Status == "Enabled"}
	if r.Prefix != nil {
		v.Prefix = *r.Prefix
	}
	if r.Filter != nil {
		f := r.Filter.lifecycleFilter
		if r.Filter.And != nil {
			f = *r.Filter.And
		}
		if f.Prefix != "" {
			v.Prefix = f.Prefix
		}
		for _, t := range f.Tags {
			v.Only = append(v.Only, "tag "+t.Key+"="+t.Value)
		}
		if f.Larger > 0 {
			v.Only = append(v.Only, fmt.Sprintf("larger than %d bytes", f.Larger))
		}
		if f.Smaller > 0 {
			v.Only = append(v.Only, fmt.Sprintf("smaller than %d bytes", f.Smaller))
		}
	}
	if x := r.Expiration; x != nil {
		v.Days = x.Days
		if x.Date != "" {
			v.Also = append(v.Also, "deletes files on "+x.Date)
		}
		if x.DeleteMarker {
			v.Also = append(v.Also, "deletes the markers of deleted files")
		}
	}
	if x := r.Old; x != nil {
		v.OldDays = x.Days
		if x.Keep > 0 {
			v.Also = append(v.Also, "keeps the last "+plural(x.Keep, "old version", "old versions"))
		}
	}
	if r.Abort != nil {
		v.Also = append(v.Also, "drops unfinished uploads after "+plural(r.Abort.Days, "day", "days"))
	}
	for _, x := range r.Transitions {
		when := "after " + plural(x.Days, "day", "days")
		if x.Date != "" {
			when = "on " + x.Date
		}
		v.Also = append(v.Also, "moves files to "+x.Class+" "+when)
	}
	for _, x := range r.OldTransitions {
		v.Also = append(v.Also, "moves old versions to "+x.Class+" after "+plural(x.Days, "day", "days"))
	}
	return v
}

// Rules are the bucket's rules, those of its other directories too.
func (b *Bucket) Rules(ctx context.Context) (*protocol.BucketRules, error) {
	l, err := b.lifecycle(ctx)
	if err != nil {
		return nil, err
	}
	out := &protocol.BucketRules{Rules: []protocol.BucketRule{}, Version: l.version}
	for _, r := range l.rules {
		out.Rules = append(out.Rules, r.view())
	}
	out.Versioned = b.versioned(ctx)
	return out, nil
}

// versioned tells whether the bucket keeps old versions; nil when it does
// not say: not every service knows of them, and not all keys may ask.
func (b *Bucket) versioned(ctx context.Context) *bool {
	resp, err := b.get(ctx, "", url.Values{"versioning": {""}}, nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var v struct {
		Status string `xml:"Status"`
	}
	if resp.StatusCode != http.StatusOK || xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v) != nil {
		return nil
	}
	// Versions kept before it was suspended are still there.
	on := v.Status != ""
	return &on
}

// inside tells whether a rule's prefix is within the directory that the
// bucket was made with.
func (b *Bucket) inside(prefix string) bool { return strings.HasPrefix(prefix, b.s.cfg.Prefix) }

// AddRule adds a rule that deletes old files, to the rules as version says
// they were.
func (b *Bucket) AddRule(ctx context.Context, rule protocol.BucketRule, version string) error {
	if err := rule.CheckNew(); err != nil {
		return err
	}
	if !b.inside(rule.Prefix) {
		return fmt.Errorf("the rule is for files outside %s, which is all that is looked at here", b.s.cfg.Prefix)
	}
	l, err := b.lifecycle(ctx)
	if err != nil {
		return err
	}
	if l.version != version {
		return ErrRulesChanged
	}
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	var x strings.Builder
	x.WriteString("<ID>kartal-" + hex.EncodeToString(id) + "</ID><Filter><Prefix>")
	if err := xml.EscapeText(&x, []byte(rule.Prefix)); err != nil {
		return err
	}
	x.WriteString("</Prefix></Filter><Status>Enabled</Status><Expiration><Days>" + strconv.Itoa(rule.Days) + "</Days></Expiration>")
	if rule.OldDays > 0 {
		x.WriteString("<NoncurrentVersionExpiration><NoncurrentDays>" + strconv.Itoa(rule.OldDays) + "</NoncurrentDays></NoncurrentVersionExpiration>")
	}
	l.rules = append(l.rules, lifecycleRule{Raw: x.String()})
	return b.putLifecycle(ctx, l)
}

// RemoveRule takes away the rule that key names, from the rules as version
// says they were.
func (b *Bucket) RemoveRule(ctx context.Context, key, version string) (*protocol.BucketRule, error) {
	l, err := b.lifecycle(ctx)
	if err != nil {
		return nil, err
	}
	if l.version != version {
		return nil, ErrRulesChanged
	}
	for i, r := range l.rules {
		if r.key() != key {
			continue
		}
		gone := r.view()
		if !b.inside(gone.Prefix) {
			return nil, fmt.Errorf("the rule is for files outside %s, which is all that is looked at here", b.s.cfg.Prefix)
		}
		l.rules = append(l.rules[:i:i], l.rules[i+1:]...)
		return &gone, b.putLifecycle(ctx, l)
	}
	return nil, ErrRulesChanged
}

func (b *Bucket) putLifecycle(ctx context.Context, l *lifecycle) error {
	q := url.Values{"lifecycle": {""}}
	if len(l.rules) == 0 {
		resp, err := b.s.doIn(ctx, http.MethodDelete, "", q, nil, 0, emptySHA256, nil)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("saving the bucket's rules: %w", s3Error(resp))
		}
		return resp.Body.Close()
	}
	var x strings.Builder
	x.WriteString(`<LifecycleConfiguration xmlns="` + lifecycleNS + `">`)
	for _, r := range l.rules {
		if prefixed.MatchString(r.Raw) {
			return errors.New("the bucket has a rule that Kartal Gözü cannot keep as it is: change its rules where they were made")
		}
		x.WriteString("<Rule>" + r.Raw + "</Rule>")
	}
	x.WriteString("</LifecycleConfiguration>")
	body := []byte(x.String())
	sum := md5.Sum(body)
	h := http.Header{"Content-Type": {"application/xml"}, "Content-Md5": {base64.StdEncoding.EncodeToString(sum[:])}}
	if l.transition != "" {
		h.Set(transitionHeader, l.transition)
	}
	resp, err := b.s.doIn(ctx, http.MethodPut, "", q, bytes.NewReader(body), int64(len(body)), sha256Hex(body), h)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("saving the bucket's rules: %w", s3Error(resp))
	}
	return resp.Body.Close()
}

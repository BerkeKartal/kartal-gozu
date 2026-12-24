package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
)

// The agent looks at S3 buckets for the server. The keys are in a Secret
// that says it may be used so (protocol.BucketLabel), and that says which
// services they are for (protocol.BucketEndpoints): the server names the
// bucket, but cannot have the keys used anywhere else, nor see them. A
// link to a file, which the agent signs, holds the access key's name and a
// signature, never the secret key.

const (
	bucketTimeout = 25 * time.Second
	// measureFor is how long one look at a whole bucket counts files.
	measureFor = 10 * time.Second
	// maxBucketClients bounds the clients kept for the CAs of the Secrets.
	maxBucketClients = 32
)

var (
	errBucketsDisabled     = errors.New("looking at buckets is disabled on this agent (KARTAL_BUCKETS=false)")
	errBucketFilesDisabled = errors.New("reading and sharing a bucket's files is disabled on this agent (KARTAL_BUCKET_FILES=false)")
	errBucketRulesDisabled = errors.New("changing a bucket's rules is disabled on this agent (KARTAL_BUCKET_RULES=false)")
)

// bucketKeys are the keys of a bucket's Secret: the names of the Secret's
// keys that have them, for a pod, and what is there, for the agent.
type bucketKeys struct {
	accessName, secretName string
	access, secret, ca     string
}

// bucketSecret reads the keys of a bucket, if its Secret lets them be used
// at the endpoints.
func (e *Executor) bucketSecret(ctx context.Context, ns, name string, endpoints ...string) (*bucketKeys, error) {
	s, err := e.readLabelled(ctx, ns, name, protocol.BucketLabel)
	if err != nil {
		return nil, err
	}
	for _, x := range endpoints {
		if !protocol.EndpointAllowed(s.annotations[protocol.BucketEndpoints], x) {
			return nil, fmt.Errorf("%s does not say that its keys are for %s: annotate it with %s=%s", s.where, x, protocol.BucketEndpoints, x)
		}
	}
	k := &bucketKeys{}
	var names []string
	for name := range s.data {
		names = append(names, name)
	}
	if k.accessName, k.secretName, err = protocol.BucketKeys(names); err != nil {
		return nil, fmt.Errorf("%s %w", s.where, err)
	}
	if k.access, err = s.value(k.accessName); err != nil {
		return nil, err
	}
	if k.secret, err = s.value(k.secretName); err != nil {
		return nil, err
	}
	if _, ok := s.data["ca.crt"]; ok {
		if k.ca, err = s.value("ca.crt"); err != nil {
			return nil, err
		}
	}
	// A line break at the end is nobody's key.
	k.access, k.secret = strings.TrimSpace(k.access), strings.TrimSpace(k.secret)
	return k, nil
}

// bucketClient is what asks the buckets whose Secrets have this CA, kept
// so that a file's parts come over one connection.
func (e *Executor) bucketClient(ca string) (*http.Client, error) {
	if e.BucketHTTP != nil {
		return e.BucketHTTP, nil
	}
	e.bucketMu.Lock()
	defer e.bucketMu.Unlock()
	sum := sha256.Sum256([]byte(ca))
	if c := e.bucketClients[sum]; c != nil {
		return c, nil
	}
	c, err := blobstore.NewClient(ca, false)
	if err != nil {
		return nil, err
	}
	if e.bucketClients == nil || len(e.bucketClients) >= maxBucketClients {
		e.bucketClients = map[[sha256.Size]byte]*http.Client{}
	}
	e.bucketClients[sum] = c
	return c, nil
}

// bucketConfig is how to ask a bucket, with the keys of its Secret.
func (e *Executor) bucketConfig(ctx context.Context, t protocol.BucketTarget) (blobstore.S3Config, error) {
	endpoints := []string{t.Endpoint}
	if t.PublicEndpoint != "" {
		endpoints = append(endpoints, t.PublicEndpoint)
	}
	k, err := e.bucketSecret(ctx, t.Namespace, t.Secret, endpoints...)
	if err != nil {
		return blobstore.S3Config{}, err
	}
	client, err := e.bucketClient(k.ca)
	if err != nil {
		return blobstore.S3Config{}, fmt.Errorf("the Secret %s/%s: %w", t.Namespace, t.Secret, err)
	}
	return blobstore.S3Config{Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, Prefix: t.Prefix,
		PathStyle: t.PathStyle, AccessKey: k.access, SecretKey: k.secret, HTTP: client}, nil
}

func (e *Executor) openBucket(ctx context.Context, t protocol.BucketTarget) (*blobstore.Bucket, error) {
	cfg, err := e.bucketConfig(ctx, t)
	if err != nil {
		return nil, err
	}
	return blobstore.NewBucket(cfg)
}

func (e *Executor) bucket(ctx context.Context, cmd protocol.Command) (string, error) {
	if cmd.Bucket == nil {
		return "", errors.New("the command says no bucket")
	}
	req := *cmd.Bucket
	if err := req.Check(); err != nil {
		return "", err
	}
	switch req.Op {
	case protocol.BucketRead, protocol.BucketShare:
		if !e.AllowBucketFiles {
			return "", errBucketFilesDisabled
		}
	case protocol.BucketAddRule, protocol.BucketRemoveRule:
		if !e.AllowBucketRules {
			return "", errBucketRulesDisabled
		}
	}
	ctx, cancel := context.WithTimeout(ctx, bucketTimeout)
	defer cancel()
	if req.Op == protocol.BucketNamesOp {
		cfg, err := e.bucketConfig(ctx, req.BucketTarget)
		if err != nil {
			return "", err
		}
		names, err := blobstore.BucketNames(ctx, cfg)
		if err != nil {
			return "", bucketTrouble(req, err)
		}
		return marshal(names)
	}
	b, err := e.openBucket(ctx, req.BucketTarget)
	if err != nil {
		return "", err
	}
	out, err := bucketDo(ctx, b, req)
	if err != nil {
		return "", bucketTrouble(req, err)
	}
	return marshal(out)
}

// bucketTrouble adds what to do about an error that only the Secret can
// mend.
func bucketTrouble(req protocol.BucketRequest, err error) error {
	if unknown := (x509.UnknownAuthorityError{}); errors.As(err, &unknown) {
		return fmt.Errorf("%w: put the CA that signed it into the key ca.crt of Secret %s/%s", err, req.Namespace, req.Secret)
	}
	return err
}

func bucketDo(ctx context.Context, b *blobstore.Bucket, req protocol.BucketRequest) (any, error) {
	switch req.Op {
	case protocol.BucketList:
		return b.List(ctx, req.Dir, req.Next)
	case protocol.BucketMeasure:
		return b.Measure(ctx, req.Next, time.Now().Add(measureFor))
	case protocol.BucketStat:
		return b.Stat(ctx, req.Name)
	case protocol.BucketRead:
		data, err := b.Read(ctx, req.Name, req.Offset, req.Length, req.ETag)
		return protocol.BucketPart{Data: data}, err
	case protocol.BucketShare:
		// A link to a file that is not there would only say so later.
		if _, err := b.Stat(ctx, req.Name); err != nil {
			return nil, err
		}
		return b.Link(req.Name, req.PublicEndpoint, req.Seconds)
	case protocol.BucketRulesOp:
		return b.Rules(ctx)
	case protocol.BucketAddRule:
		if err := b.AddRule(ctx, *req.Rule, req.Version); err != nil {
			return nil, err
		}
		rules, err := b.Rules(ctx)
		if err != nil {
			return nil, fmt.Errorf("the rule was added, and the rules could not be read: %w", err)
		}
		return rules, nil
	case protocol.BucketRemoveRule:
		gone, err := b.RemoveRule(ctx, req.Key, req.Version)
		if err != nil {
			return nil, err
		}
		rules, err := b.Rules(ctx)
		if err != nil {
			return nil, fmt.Errorf("the rule was taken away, and the others could not be read: %w", err)
		}
		rules.Gone = gone
		return rules, nil
	}
	return nil, fmt.Errorf("unsupported bucket operation %q", req.Op)
}

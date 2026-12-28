// Package aws is the AWS agentless connector. It pulls the read-only describe-*
// state from an AWS account and turns it into the same events the file-upload
// path produces - by reusing the existing cloudnet and iam collectors verbatim.
//
// The acquisition is abstracted behind a transport so the architecture is
// provable without credentials: the `fixtures` transport reads local describe-*
// JSON (demo/test), while the `sdk` transport calls AWS via aws-sdk-go-v2. Both
// hand the exact same JSON to the collectors, so everything downstream - identity
// resolution, the graph, the analyzer - is unchanged.
package aws

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/eks"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/lambda"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Feed names a unit of AWS state and the collector shape it must arrive in.
type Feed string

const (
	// FeedNetwork is the cloudnet bundle: ec2 describe-security-groups +
	// describe-instances + describe-vpc-peering-connections.
	FeedNetwork Feed = "cloudnet"
	// FeedIAM is iam get-account-authorization-details.
	FeedIAM Feed = "iam"
	// FeedEKS is each EKS cluster's Pod Identity associations and access entries: the
	// ways between a cluster and the account that the cluster's own objects do not show.
	FeedEKS Feed = "eks"
	// FeedLambda is each Lambda function with its URL, resource policy and tags.
	FeedLambda Feed = "lambda"
	// FeedAPIGateway is each REST, HTTP and WebSocket API with its stages, its routes'
	// authorization and what they integrate with.
	FeedAPIGateway Feed = "apigateway"
)

// transport acquires the raw describe-* JSON the existing collectors parse.
type transport interface {
	// Mode is a short label for logs/status, e.g. "fixtures" or "sdk".
	Mode() string
	// Fetch returns the raw JSON for one feed, or (nil, nil) when that feed is
	// not configured for this transport (so an account with no IAM access can
	// still pull the network feed). A feed read in full that holds nothing is JSON too: the
	// last function of an account is retracted by the list it is missing from. JSON and an
	// error together are a feed read in part: used, and never taken for all there is.
	Fetch(ctx context.Context, feed Feed) ([]byte, error)
	// Account is the cloud account this transport reads, or "" when it cannot say.
	// It qualifies the ids of assets whose native identifiers (i-…, sg-…) are unique
	// only within one account - so a transport that does not know its account must
	// return "" rather than guess: the empty string keeps the single-account ids the
	// graph already has, while a wrong id would split one account into two. An error means
	// that the account has an id and it could not be found out: asking again may find it.
	// What was read without it until then stays beside what is read with it.
	Account(ctx context.Context) (string, error)
}

// Connector is the AWS agentless connector.
type Connector struct {
	t     transport
	feeds []feedBinding
	// role is the role this one of several accounts is read with, for its errors to name.
	role string
	// tap, when set, is handed each feed's raw JSON once it has parsed (Config.Tap).
	tap func(feed Feed, account string, raw []byte)
	// nothing, when set, is the error of a run that finds no feed at all (NewFromConfig).
	nothing error
}

type feedBinding struct {
	feed Feed
	col  ingestion.Collector // the existing collector that parses this feed
}

// New builds the AWS connector over a transport (Fixtures or SDK). The feed→
// collector bindings are the whole point: the connector itself parses nothing,
// it routes each feed to the collector that already understands it.
func New(t transport) *Connector {
	return &Connector{
		t: t,
		feeds: []feedBinding{
			{FeedNetwork, cloudnet.New()},
			{FeedIAM, iam.New()},
			{FeedEKS, eks.New()},
			{FeedLambda, lambda.New()},
			{FeedAPIGateway, apigateway.New()},
		},
	}
}

// Mode exposes the transport mode for logging.
func (c *Connector) Mode() string { return c.t.Mode() }

// Source identifies the connector.
func (*Connector) Source() string { return "aws" }

// Collect pulls every feed and parses it through its collector. A feed that
// fails (or is absent) doesn't sink the others: its error is joined and the
// remaining events are still returned, so a partial pull degrades gracefully.
func (c *Connector) Collect(ctx context.Context) ([]ontology.Event, error) {
	var out []ontology.Event
	var errs []error
	// Resolved once per pass, not per feed: every feed in this pass describes the same
	// account by construction. Where it could not be, it is asked for once more when the
	// first feed has been read and nothing made of it yet: the calls that read it got
	// through, so what was in the way has most likely passed.
	account, unnamed := c.t.Account(ctx)
	settled := unnamed == nil
	read := false
	for _, b := range c.feeds {
		raw, ferr := c.t.Fetch(ctx, b.feed)
		if ferr != nil && !errors.Is(ferr, errNotGranted) {
			errs = append(errs, fmt.Errorf("fetch %s: %w", b.feed, ferr))
		}
		if len(raw) == 0 {
			continue // not read, or not configured for this transport
		}
		read = true
		if !settled {
			account, unnamed = c.t.Account(ctx)
			settled = true
		}
		evs, err := b.col.Parse(bytes.NewReader(raw), ingestion.Options{Account: account})
		if err != nil {
			errs = append(errs, fmt.Errorf("parse %s: %w", b.feed, err))
			continue
		}
		if c.tap != nil {
			c.tap(b.feed, account, raw)
		}
		// Read in part, it is no complete snapshot: what is not in it may still be there. The
		// next one of the scope that is read in full takes its place.
		if scope := c.snapshotScope(b.feed, account); scope != "" {
			for i := range evs {
				if ferr == nil {
					evs[i].Snapshot = &ontology.Snapshot{Scope: scope}
				} else {
					evs[i].PartialOf = scope
				}
			}
		}
		out = append(out, evs...)
	}
	// Assets without their account are worth more than none, but not the same: other sources
	// do not meet them, and nothing retracts them. Where no feed was read there are none, and
	// the feeds' errors say why.
	if settled && unnamed != nil {
		errs = append(errs, fmt.Errorf("AWS did not say which account this is, so its instances, VPCs and APIs have no account id: %w", unnamed))
	}
	if !read && len(errs) == 0 && c.nothing != nil {
		errs = append(errs, c.nothing)
	}
	return out, errors.Join(errs...)
}

// snapshotScope is what a feed pulled in full describes completely, so that an asset it
// no longer lists - an instance terminated, a role deleted, a security group rule
// revoked - can be retracted: IAM is one account, the network feed one account in one
// region. There is one only when it is known which account was read: two accounts that
// cannot be told apart would retract each other's assets, so an unknown account (fixtures,
// a failed STS call) pulls as a partial observation.
func (c *Connector) snapshotScope(feed Feed, account string) string {
	if account == "" {
		return ""
	}
	switch feed {
	case FeedIAM:
		return "aws:" + account
	case FeedNetwork, FeedEKS, FeedLambda, FeedAPIGateway:
		r, ok := c.t.(interface{ Region() string })
		if !ok || r.Region() == "" {
			return ""
		}
		// EKS clusters and Lambda functions are regional: a deleted association, access
		// entry or function is retracted with the next pull of its region.
		switch feed {
		case FeedEKS:
			return "aws:" + account + "/" + r.Region() + "/eks"
		case FeedLambda:
			return "aws:" + account + "/" + r.Region() + "/lambda"
		case FeedAPIGateway:
			return "aws:" + account + "/" + r.Region() + "/apigateway"
		}
		return "aws:" + account + "/" + r.Region()
	}
	return ""
}

// Package ingestion is the entry point for external scanner output. Each
// supported tool has a Collector that parses its native format into normalized
// ontology.Events. A small HTTP server (server.go) receives webhooks/uploads
// and publishes the resulting events onto the bus.
package ingestion

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Options carries per-request context a collector may need when the tool's own
// output doesn't self-identify the scanned asset. Sourced from query params on
// the ingest webhook, e.g.
//
//	POST /ingest/semgrep?repo=payments-api&slug=acme/payments-api&pr=42&sha=abc123
type Options struct {
	// Repository is the repo a report pertains to. Semgrep output, for
	// instance, contains file paths but not the repository identity.
	Repository string

	// Pull-request context, set by CI when scanning a PR. When present,
	// collectors stamp it onto their primary asset node so the action layer
	// can comment on the originating pull request.
	RepoSlug  string // "owner/name"
	PRNumber  int
	CommitSHA string

	// Account is the cloud account the report describes, for sources whose output
	// carries native identifiers (i-…, sg-…) that are unique only within one account.
	// Empty keeps the pre-multi-account behaviour, so an estate that ingests from a
	// single account is unaffected by this existing at all.
	Account string

	// EstateAccount is the account a change report is taken to be of where neither Account nor
	// what it changes says: that of the estate it is compared with.
	EstateAccount string

	// Cluster is the Kubernetes cluster a dump describes. Names in a cluster are unique only
	// within it - every cluster has a prod namespace, a default ServiceAccount and a
	// cluster-admin - so dumps of two clusters sent without it describe one imaginary
	// cluster, and a route can start in one and end in the other. Empty keeps the ids a
	// single-cluster estate always had.
	Cluster string

	// LiveFeeds are the account's feeds as a live read fetched them, by feed name: the
	// network ("cloudnet": security groups, instances, routes, network ACLs, load
	// balancers…) and API Gateway ("apigateway"). A change report lays its own over them,
	// so that a rule it adds to a group meets the instances elsewhere that use the group,
	// an instance it puts in a group meets the group's rules, and a route it adds to an API
	// meets the API's stages. Empty without a live read; the graph holds none of it.
	LiveFeeds map[string][]byte

	// LiveAccount is the account LiveFeeds are of, where the read could say. A change to another
	// account is not laid over them.
	LiveAccount string

	// LiveRegion is the Region they were read in: they say nothing of what a change has in
	// another. Empty, it is the one the API Gateway feed names.
	LiveRegion string

	// Snapshot is the scope the sender declares the report complete for (?snapshot=), and
	// empty when it declares none. What the report omits of that scope is taken away, so a
	// collector that can tell a report which cannot be complete refuses it, or says so in
	// Notes.Incomplete.
	Snapshot string

	// Notes, when set, takes what a collector has to say of a report besides its events.
	Notes *Notes
}

// Notes is what a collector says of a report besides its events, for whoever sent it.
type Notes struct {
	// Incomplete says why a report declared complete cannot be. It is then taken for what it
	// holds, and takes nothing away.
	Incomplete string
	// Ignored counts the resources of types the collector does not read, by type.
	Ignored map[string]int
	// Warnings are remarks on what was taken and does not do what its sender may expect.
	Warnings []string
}

// Warn adds a remark. There may be nobody to read it - a connector's own reads, the gate -
// and no notes to put it in.
func (n *Notes) Warn(format string, args ...any) {
	if n != nil {
		n.Warnings = append(n.Warnings, fmt.Sprintf(format, args...))
	}
}

// Quoted lists words a sender chose, for a message to it: each once, and of many the first.
func Quoted(words []string) string {
	const most = 10
	words = slices.Compact(slices.Sorted(slices.Values(words)))
	var out []string
	for _, w := range words[:min(len(words), most)] {
		out = append(out, strconv.Quote(ontology.Truncate(w)))
	}
	list := strings.Join(out, ", ")
	if more := len(words) - most; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return list
}

// PRProps returns the PR-context node properties carried by these options, or
// nil when there is no PR context. Collectors merge this into their primary
// asset node (the Repository for SAST, the Image for container scans).
func (o Options) PRProps() map[string]any {
	if o.RepoSlug == "" && o.PRNumber == 0 && o.CommitSHA == "" {
		return nil
	}
	p := map[string]any{}
	if o.RepoSlug != "" {
		p[ontology.PropRepoSlug] = o.RepoSlug
	}
	if o.PRNumber > 0 {
		p[ontology.PropPRNumber] = o.PRNumber
	}
	if o.CommitSHA != "" {
		p[ontology.PropCommitSHA] = o.CommitSHA
	}
	return p
}

// Collector parses one tool's output into normalized events.
type Collector interface {
	// Source is the tool identifier, e.g. "trivy". Used as the bus subject
	// suffix and the Event.Source field.
	Source() string
	// Parse reads a single report and returns the events it describes.
	Parse(r io.Reader, opts Options) ([]ontology.Event, error)
}

// ChangeParser is a collector for a report that describes a change before it is made: a
// Terraform plan. Besides the state the change leads to - what Parse returns - it says
// which state the change starts from, and what cannot be known until it is applied.
//
// The gate takes Before as part of the estate. A plan describes the resources it manages
// as they are now, and the comparison has to start from that description, not only from
// whatever the estate holds: an asset read two ways - from the cloud's API, and from the
// plan - would otherwise differ between the two sides for no reason the change gives.
//
// Such a report is the gate's alone. It describes what is not deployed yet, so the ingest
// webhook refuses it rather than write a planned state into the live graph.
type ChangeParser interface {
	Collector
	ParseChange(r io.Reader, opts Options) (Change, error)
	// ParseChangeContext is ParseChange for a request that can end before the reading
	// does: once ctx is done the reading stops and returns ctx's error, never a change read
	// in part. The gate's server reads a plan this way, under its request's deadline.
	ParseChangeContext(ctx context.Context, r io.Reader, opts Options) (Change, error)
}

// Change is a change report, parsed.
type Change struct {
	Before, After []ontology.Event
	// Account is the one the change is to, where the report says or was told.
	Account string
	// Unknown lists what the change leaves unknown until it is applied - a policy that
	// names a resource not created yet. A route through any of it can be neither found
	// nor ruled out, so a comparison that finds none is not clean but unknown.
	Unknown []string
	// Outside lists what the change reaches but neither it nor the estate describes - a
	// security group it opens that instances it does not describe may use. Like Unknown, a
	// route through it can be neither found nor ruled out.
	Outside []string
	// Settled are the assets whose reach - whether the internet gets to them - the change
	// leaves as it was. What the change says of it rests on what it describes, which may not
	// be all that decides it: where the estate says it, the comparison believes the estate
	// (LeaveToEstate), and where it does not, the change.
	Settled []string
	// Supposed is what the change names and does not describe, each thing taken for the most
	// it could be - a security group for one that lets the internet in, a role for one that
	// holds the account. A route the change opens only with some of them supposed is neither
	// found nor ruled out: the comparison lists it as Outside, and never counts it.
	Supposed []Supposition
	// Replaced are the assets the change destroys and makes anew, each by the one that takes
	// its place. With what is supposed the two are compared as one asset: that nobody
	// describes what the new one is reached through, or leads to, is no news where it was so
	// of the old.
	Replaced map[string]string
}

// Supposition is one thing a change names and does not describe, and what the graph would
// hold were it the most it could be.
//
// Each thing is supposed on its own: what a role may do is not known of one policy, and is
// not known of another, and a route the first may give is no reason to pass one the second
// may. So what a supposition leads to, or leads from, is an asset of its own (Apart), and the
// one an asset really is stays beside it.
type Supposition struct {
	// Why says what is not known, as the verdict prints it.
	Why string
	// Node is the asset an estate can settle it by describing, and Of what of that asset it
	// has to say. Empty, nothing an estate holds settles it.
	Node string
	Of   Aspect
	// By is the session of a role it lets in, by ARN, where only that one is. Whose it is
	// nothing says, and whoever has it has no other: a way by one, there before the change, is
	// no news of a way by another, and they are judged each by itself.
	By string
	// Before and After are what it adds to the state the change starts from, and to the one
	// it leads to. What the change begins to name is in After alone: what it named until then
	// is no reason to take the new for open already.
	Before, After Part
}

// Apart is the id of an asset taken for one thing supposed of it alone: the account as a
// policy nobody describes may give it, an API as a route nobody describes may serve it. Whole
// gives the asset back. Such an id is no store's: it lives as long as a comparison.
func Apart(id, what string) string { return id + "\x00" + what }

// Whole is the asset an id is of, and what it is taken for alone: nothing, where it was not
// made by Apart.
func Whole(id string) (asset, what string) {
	asset, what, _ = strings.Cut(id, "\x00")
	return asset, what
}

// Part is a piece of a graph.
type Part struct {
	Nodes []ontology.Node
	Edges []ontology.Edge
	// Guessed are edges the report gives the state by a guess, which it may not have had: a
	// supposition takes them out of it.
	Guessed []ontology.Edge
}

// Aspect is what of an asset an estate says.
type Aspect string

const (
	// Reach is how an asset is reached and where it leads: whether the internet gets to it,
	// what gets to it from inside, what it holds or forwards to.
	Reach Aspect = "reach"
	// Grants is what a role or a user may do.
	Grants Aspect = "grants"
	// Holders is what holds a role, where what may do so was read elsewhere than the change
	// is: only something that does says it.
	Holders Aspect = "holders"
	// Content is what a store holds.
	Content Aspect = "content"
	// Unblocked is whether the internet would get to a store with nothing blocking public
	// access to it.
	Unblocked Aspect = "unblocked"
)

// Describes reports whether an estate's record of an asset says what of it is asked: its
// reach, where it says whether the internet gets to it, as every feed of a workload, a load
// balancer, a function or an API does, open or not; its grants, where its policies were read,
// or it is known to be an administrator, which is all a role can be; its content, where it
// says anything at all. Whether the internet would get to a store but for a block is what its
// reach says where no block is what closes it.
func Describes(n ontology.Node, of Aspect) bool {
	switch of {
	case Reach:
		_, said := n.Properties[ontology.PropNetworkExposed]
		return said
	case Grants, Holders:
		return n.Bool(ontology.PropPoliciesRead) || n.Bool("admin")
	case Unblocked:
		by, said := n.Properties["public_blocked_by"].(string)
		return said && by == "" && Describes(n, Reach)
	}
	return len(n.Properties) > 0
}

// ReachProps are what the collectors write about whether the internet reaches an asset.
var ReachProps = []string{
	ontology.PropNetworkExposed, ontology.PropInternetExposed, ontology.PropPublicAccess,
	"exposed_ports", "exposed_management_ports", "net_reachability", "exposure", ontology.PropExposureBasis, "public_via", "public_blocked_by", "open_routes",
}

// LeaveToEstate is events without what they say of the reach of the settled assets, where
// the estate says it. The events given are not modified.
func LeaveToEstate(events []ontology.Event, settled []string, estate func(id string) (ontology.Node, bool)) []ontology.Event {
	left := map[string]bool{}
	for _, id := range settled {
		if n, ok := estate(id); ok && Describes(n, Reach) {
			left[id] = true
		}
	}
	if len(left) == 0 {
		return events
	}
	return withoutReach(events, func(n ontology.Node) bool { return left[n.ID] })
}

// Unguessed is a change without what it guesses of the state it starts from, where the estate
// says how that is: an edge of the kind it guesses, from the same asset. The change given is
// not modified.
func Unguessed(ch Change, estate []ontology.Edge) Change {
	type end struct {
		typ  ontology.EdgeType
		from string
	}
	guessed := map[end]bool{}
	for _, s := range ch.Supposed {
		for _, e := range s.Before.Guessed {
			guessed[end{e.Type, e.From}] = true
		}
	}
	if len(guessed) == 0 {
		return ch
	}
	said := map[end]bool{}
	for _, e := range estate {
		if k := (end{e.Type, e.From}); guessed[k] {
			said[k] = true
		}
	}
	known := func(e ontology.Edge) bool { return said[end{e.Type, e.From}] }
	supposed := slices.Clone(ch.Supposed)
	ch.Supposed = slices.DeleteFunc(supposed, func(s Supposition) bool { return slices.ContainsFunc(s.Before.Guessed, known) })
	before := make([]ontology.Event, len(ch.Before))
	for i, ev := range ch.Before {
		ev.Edges = slices.DeleteFunc(slices.Clone(ev.Edges), known)
		before[i] = ev
	}
	ch.Before = before
	return ch
}

// withoutReach is events without what they say of the reach of some assets. The events given
// are not modified.
func withoutReach(events []ontology.Event, of func(ontology.Node) bool) []ontology.Event {
	out := make([]ontology.Event, len(events))
	for i, ev := range events {
		nodes := make([]ontology.Node, len(ev.Nodes))
		for j, n := range ev.Nodes {
			if of(n) {
				n.Properties = maps.Clone(n.Properties)
				for _, k := range ReachProps {
					delete(n.Properties, k)
				}
			}
			nodes[j] = n
		}
		ev.Nodes = nodes
		out[i] = ev
	}
	return out
}

// Together is the changes of one run as one. Each says of an asset what it describes of it,
// and two may describe the same one: a function and, in another configuration, its URL; a
// bucket and its policy. What one leaves as it was, closed, another may open, so the asset is
// open where any of them says so. And where one takes away what blocked the internet from it,
// it was not open until then, whatever another says that does not know of the block.
func Together(changes []Change) Change {
	if len(changes) == 1 {
		return changes[0]
	}
	// The changes that say an asset is open, before and after, and those that take a block
	// off it.
	before, after, unblock := map[string][]int{}, map[string][]int{}, map[string][]int{}
	open := func(n ontology.Node) bool {
		is, _ := n.Properties[ontology.PropNetworkExposed].(bool)
		return is
	}
	for i, ch := range changes {
		for _, state := range []struct {
			events []ontology.Event
			by     map[string][]int
		}{{ch.Before, before}, {ch.After, after}} {
			for _, ev := range state.events {
				for _, n := range ev.Nodes {
					if open(n) {
						state.by[n.ID] = append(state.by[n.ID], i)
					}
				}
			}
		}
		for _, s := range ch.Supposed {
			if s.Of == Unblocked {
				unblock[s.Node] = append(unblock[s.Node], i)
			}
		}
	}
	out := Change{Replaced: map[string]string{}}
	for i, ch := range changes {
		another := func(by []int) bool { return slices.ContainsFunc(by, func(j int) bool { return j != i }) }
		out.Before = append(out.Before, withoutReach(ch.Before, func(n ontology.Node) bool {
			if open(n) {
				return another(unblock[n.ID])
			}
			return another(before[n.ID])
		})...)
		out.After = append(out.After, withoutReach(ch.After, func(n ontology.Node) bool {
			return !open(n) && another(after[n.ID])
		})...)
		out.Unknown = append(out.Unknown, ch.Unknown...)
		out.Outside = append(out.Outside, ch.Outside...)
		out.Supposed = append(out.Supposed, ch.Supposed...)
		maps.Copy(out.Replaced, ch.Replaced)
	}
	return out
}

// Package impact answers the merge gate's question counterfactually: what does this
// change add to the attack paths of the estate as it stands?
//
// The gate used to answer a different question - which attack paths run through an asset
// stamped with the commit - and the two part ways as soon as a change touches something
// that already sits on a route. A pull request that rescans an image already in
// production, or that re-renders every manifest of a deployment, gets its commit stamped
// on assets that were reachable before it existed, and every one of those routes counted
// against it: in the demo lab, nine paths where the change itself opened two. A gate that
// blocks on routes a change did not open is one teams learn to ignore.
//
// So the change is applied to a copy of the estate, in memory - through the same
// normalizer the ingest path runs, so it lands as it would for real - and the critical
// paths of the copy are compared with those of the estate itself. A route between an
// entry and a sensitive asset that did not exist before is one the change opens; one
// that became more likely is one it worsens. Nothing is written: the estate is only read.
package impact

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Change is why a route counts against the change under test.
type Change string

const (
	// Introduced: no route joined this entry to this sensitive asset before the change.
	Introduced Change = "introduced"
	// Worsened: the route existed, and the change makes it more likely.
	Worsened Change = "worsened"
	// Recorded: the estate already carried this commit before the change was applied -
	// something wrote it into the graph earlier (the gate with persistence on, a pipeline
	// posting the same scan to the ingest webhook) - so a comparison cannot tell the
	// commit's own routes from the ones that were there, and a route through its assets
	// counts as the per-commit gate would count it. Conservative on purpose: it can only
	// block a change the comparison would have passed, never pass one it would block.
	Recorded Change = "recorded"
)

// Path is a critical path the gate counts against the change.
type Path struct {
	analyzer.AttackPath
	Change Change
	// PreviousScore is the route's score before the change, for a worsened route.
	PreviousScore float64
}

// Result is what the change does to the estate's attack paths.
type Result struct {
	// Analysed reports that the change put at least one asset stamped with the commit
	// into the graph, or opened a route between assets that do not carry it. False means the
	// report described nothing the engine could place - the gate answers UNKNOWN, never clean.
	Analysed bool
	// Recorded reports that the estate already carried the commit (see Recorded).
	Recorded bool
	// Reachable reports that at least one of the change's assets can be reached from an
	// attack seed. A change none of whose assets is reachable cannot open a route; when
	// that is a surprise, the usual cause is a scanned image named differently from the
	// workload that runs it.
	Reachable bool
	// Blocking are the routes the gate counts: introduced, worsened and recorded, the
	// highest priority first.
	Blocking []Path
	// Preexisting counts the routes through the change's assets that the change neither
	// opened nor worsened - there before it, and not its doing.
	Preexisting int
	// Waiting counts the edges still waiting for an endpoint once the change is applied:
	// references to assets neither the estate nor the change describes, nor the change says
	// that nobody does (Supposed). They cannot be part of a route. Sample is one of them, for
	// the message that explains it.
	Waiting int
	Sample  ontology.Edge
	// Outside is what the change reaches that neither it nor the estate describes: what the
	// report says of itself (Input.Outside), then what a route may open through (Supposed).
	Outside []string
	// Undescribed are the assets no feed describes that the graph links to what the change
	// reaches, where a route may open through the link.
	Undescribed []string
	// Incomplete says what the change leaves unknown - until it is applied (Input.Unknown),
	// or for good (Outside, Undescribed) - empty when nothing. A route found anyway is still a
	// route; no route found is not a clean answer but an unknown one.
	Incomplete string
}

// Input is the estate and the change to apply to it.
type Input struct {
	// Base is the estate as it stands. It is copied, never modified.
	Base graph.Snapshot
	// BasePending are the estate's edges still waiting for an endpoint - a workload's
	// link to an image only a scan describes. A snapshot leaves them out; the copy takes
	// them back, so the change's report lands them as the live graph would.
	BasePending []ontology.Edge
	// Change is the change's scanner output, parsed into events and stamped with the
	// commit (slug and sha).
	Change []ontology.Event
	// BaseChange is the state a change report says it starts from (a Terraform plan's
	// prior state), applied to the estate - unstamped - before the comparison, so both
	// sides describe the assets the report describes the same way.
	BaseChange []ontology.Event
	// Unknown is what the change report says cannot be known until the change is applied;
	// Outside, what it reaches that neither it nor the estate describes.
	Unknown, Outside []string
	// Supposed is what the change names that nothing describes, each thing taken for the
	// most it could be. The change is judged a second time with all of it in the graph, and
	// a route it opens there and not in the first is listed in Outside: it may be real, so
	// the answer is not clean, and it may not, so it never blocks.
	Supposed []ingestion.Supposition
	// Replaced are the assets the change makes anew, by the one that takes the place of each:
	// the two are one asset there.
	Replaced  map[string]string
	Slug, SHA string
	// Normalizer builds the normalizer the change goes through. It must be configured
	// as the ingest path's is - threat intel, secret scrubbing - or the change lands
	// differently here than it would for real. nil means normalization.New's defaults.
	Normalizer func(*graph.Manager) *normalization.Normalizer
}

// held is the estate's record of an asset.
func (in *Input) held() func(id string) (ontology.Node, bool) {
	estate := make(map[string]ontology.Node, len(in.Base.Nodes))
	for _, n := range in.Base.Nodes {
		estate[n.ID] = n
	}
	return func(id string) (ontology.Node, bool) { n, ok := estate[id]; return n, ok }
}

// Take puts the change's reports into the comparison. Of the assets whose reach a report leaves
// as it was, the estate is believed, where it says it, over that report - and over no other,
// which may be the one that changes it - and so it is of what a report guesses of the state
// the change starts from.
func (in *Input) Take(reports ...ingestion.Change) {
	held := in.held()
	left := make([]ingestion.Change, len(reports))
	for i, r := range reports {
		r.Before = ingestion.LeaveToEstate(r.Before, r.Settled, held)
		r.After = ingestion.LeaveToEstate(r.After, r.Settled, held)
		left[i] = ingestion.Unguessed(r, in.Base.Edges)
	}
	ch := ingestion.Together(left)
	in.BaseChange, in.Change = ch.Before, ch.After
	in.Unknown, in.Outside, in.Supposed, in.Replaced = ch.Unknown, ch.Outside, ch.Supposed, ch.Replaced
}

// Evaluate applies the change to a copy of the estate and compares the critical paths.
func Evaluate(ctx context.Context, in Input) (Result, error) {
	plain, err := in.apply(ctx)
	if err != nil {
		return Result{}, err
	}
	res := compare(plain.before, plain.after, in.Slug, in.SHA)
	supposed := in.inFull(in.Supposed)
	missing := plain.undescribed(supposed)
	if res.Waiting = len(missing); res.Waiting > 0 {
		res.Sample = missing[0].edge
	}

	res.Outside = in.Outside
	links := mostOf(missing, in.named())
	outside := slices.Clone(in.Outside)
	key := keysIn(plain.after)
	for _, open := range apart(append(in.unsettled(supposed), links...)) {
		before := beside(plain.before, open, func(s ingestion.Supposition) ingestion.Part { return s.Before })
		after := beside(plain.after, open, func(s ingestion.Supposition) ingestion.Part { return s.After })
		routes, err := analyzer.NewRoutes(ctx, before, after, in.was(plain.before, key), scoreTolerance)
		if err != nil {
			return Result{}, err
		}
		for _, why := range throughSupposed(res, routes, open, key) {
			if slices.ContainsFunc(links, func(s ingestion.Supposition) bool { return s.Why == why }) {
				res.Undescribed = append(res.Undescribed, why)
			} else {
				outside = append(outside, why)
			}
		}
	}
	res.Outside, res.Undescribed = distinct(outside), distinct(res.Undescribed)
	res.Incomplete = IncompleteReason(in.Unknown, res.Outside, res.Undescribed)
	return res, nil
}

// maxApart bounds how many times a change is judged for the sessions it names, and again for
// their roles: past it, some are judged together.
const maxApart = 32

// apart are the sets of what is supposed that a change is judged with. What is supposed of a
// role's session is judged without what is supposed of the others (Supposition.By), so that a
// way by one does not hide a way by another, and then all of it is. A workload has its role by
// one session, whose name the platform gives, and a role it goes on to take by the session it
// likes: so each role's are left out, and put in one at a time, beside those of all the others.
func apart(supposed []ingestion.Supposition) [][]ingestion.Supposition {
	by := map[string][]ingestion.Supposition{} // a session -> what is supposed of it
	of := map[string][]string{}                // a role -> its sessions
	for _, s := range supposed {
		if s.By != "" && by[s.By] == nil {
			role := ingestion.RoleOfSession(s.By)
			of[role] = append(of[role], s.By)
		}
		by[s.By] = append(by[s.By], s)
	}
	rest := by[""]
	delete(by, "")
	var out [][]ingestion.Supposition
	few := 1 + len(by)/maxApart
	each := func(beside []ingestion.Supposition, sessions []string) {
		for some := range slices.Chunk(sessions, few) {
			set := slices.Clone(beside)
			for _, session := range some {
				set = append(set, by[session]...)
			}
			out = append(out, set)
		}
	}
	if len(rest) > 0 {
		out = append(out, rest)
	}
	each(rest, slices.Sorted(maps.Keys(by)))
	if len(by) > 1 {
		out = append(out, supposed)
	}
	if len(of) > 1 {
		for roles := range slices.Chunk(slices.Sorted(maps.Keys(of)), 1+len(of)/maxApart) {
			others := slices.DeleteFunc(slices.Clone(supposed), func(s ingestion.Supposition) bool {
				return s.By != "" && slices.Contains(roles, ingestion.RoleOfSession(s.By))
			})
			out = append(out, others)
			if own := of[roles[0]]; len(roles) == 1 && len(own) > few {
				each(others, own)
			}
		}
	}
	return out
}

// distinct leaves out what was already said.
func distinct(notes []string) []string {
	said := map[string]bool{}
	return slices.DeleteFunc(notes, func(note string) bool {
		if said[note] {
			return true
		}
		said[note] = true
		return false
	})
}

// inFull gives what is supposed of a role's session to the role the estate has. The ARN of a
// session leaves out the path its role is under, so a change that does not describe the role
// may name it by another ARN than its own.
func (in *Input) inFull(supposed []ingestion.Supposition) []ingestion.Supposition {
	short := map[string]string{} // the roles, by ARN without the path -> the node of that ARN
	for _, s := range supposed {
		if role := ingestion.RoleOfSession(s.By); role != "" {
			short[role] = ontology.NewID(ontology.LabelIAMRole, role)
		}
	}
	if len(short) == 0 {
		return supposed
	}
	full := map[string]string{} // that node -> the estate's
	for _, n := range in.Base.Nodes {
		arn, _ := n.Properties[ontology.PropARN].(string)
		if id := short[ingestion.WithoutPath(arn)]; id != "" && n.Label == ontology.LabelIAMRole {
			full[id] = n.ID
		}
	}
	for _, ev := range slices.Concat(in.BaseChange, in.Change) {
		for _, n := range ev.Nodes {
			delete(full, n.ID) // the change describes it
		}
	}
	if len(full) == 0 {
		return supposed
	}
	named := func(id string) string { return cmp.Or(full[id], id) }
	part := func(p ingestion.Part) ingestion.Part {
		p.Nodes, p.Edges = slices.Clone(p.Nodes), slices.Clone(p.Edges)
		for i := range p.Nodes {
			p.Nodes[i].ID = named(p.Nodes[i].ID)
		}
		for i := range p.Edges {
			p.Edges[i].From, p.Edges[i].To = named(p.Edges[i].From), named(p.Edges[i].To)
		}
		return p
	}
	out := slices.Clone(supposed)
	for i, s := range out {
		out[i].Node, out[i].Before, out[i].After = named(s.Node), part(s.Before), part(s.After)
	}
	return out
}

// named gives the name of an asset the change describes, "" of any other: whoever sent the
// report knows the first, and may not see the second.
func (in *Input) named() func(id string) string {
	names := map[string]string{}
	for _, ev := range slices.Concat(in.BaseChange, in.Change) {
		for _, n := range ev.Nodes {
			names[n.ID] = n.Name
		}
	}
	return func(id string) string { return names[id] }
}

// applied is the estate before and after the change.
type applied struct {
	before, after graph.Snapshot
	// waited and waiting are the edges that wait for an endpoint in each, oldest first.
	waited, waiting []ontology.Edge
}

// hanging is an edge that waits, once the change is applied, for an asset nothing describes.
type hanging struct {
	edge ontology.Edge
	// from and to say which of its ends the graph has.
	from, to bool
	// before says that it waited before the change too.
	before bool
}

// undescribed are the edges that wait for an asset nothing describes, but for those whose
// asset the change itself says that nobody describes: what is supposed of that one says it
// better, and says whose it is.
func (a applied) undescribed(supposed []ingestion.Supposition) []hanging {
	if len(a.waiting) == 0 {
		return nil
	}
	known, said := map[string]bool{}, map[string]bool{}
	for _, n := range a.after.Nodes {
		known[n.ID] = true
	}
	for _, s := range supposed {
		said[s.Node] = true
	}
	was := map[edgeKey]bool{}
	for _, e := range a.waited {
		was[keyOf(e)] = true
	}
	var out []hanging
	for _, e := range a.waiting {
		if h := (hanging{e, known[e.From], known[e.To], was[keyOf(e)]}); !(h.from || said[e.From]) || !(h.to || said[e.To]) {
			out = append(out, h)
		}
	}
	return out
}

// mostOf supposes, of each edge that waits for an asset nothing describes and that a route
// may cross, that the asset is the most it could be: what matters, where the edge leads to
// it, and open to the internet, where it leads from it. named names the asset at the other
// end, if whoever reads the verdict may be told.
func mostOf(missing []hanging, named func(id string) string) []ingestion.Supposition {
	var out []ingestion.Supposition
	for _, h := range missing {
		from, to := acts(h.edge.From), acts(h.edge.To)
		if h.from == h.to || from == "" || to == "" {
			continue
		}
		called := func(id, kind string) string {
			if name := named(id); name != "" {
				return kind + " " + name
			}
			return "some " + kind + " of the graph"
		}
		n := ontology.Node{ID: h.edge.To, Properties: map[string]any{ontology.PropCrownJewel: true}}
		why := "the " + to + " that " + called(h.edge.From, from) + " leads to, so what it may do is not known"
		if h.to {
			n = ontology.Node{ID: h.edge.From, Properties: map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}}
			why = "the " + from + " that leads to " + called(h.edge.To, to) + ", so who gets to it is not known"
		}
		n.Label, n.Name = ontology.LabelVirtualMachine, "not described"
		s := ingestion.Supposition{Why: why, After: ingestion.Part{Nodes: []ontology.Node{n}, Edges: []ontology.Edge{h.edge}}}
		if h.before {
			s.Before = s.After
		}
		out = append(out, s)
	}
	return out
}

// acts is the word for an asset that runs, or that something runs as, going by its id, and ""
// for any other: a link to one nothing describes may hide where a route goes on. A workload's
// image waits for a scan to describe it, and hides none.
func acts(id string) string {
	label, _, _ := strings.Cut(id, ":")
	return map[ontology.Label]string{
		ontology.LabelVirtualMachine: "instance", ontology.LabelFunction: "function", ontology.LabelContainer: "workload",
		ontology.LabelLoadBalancer: "load balancer", ontology.LabelAPI: "API", ontology.LabelUser: "user", ontology.LabelIAMRole: "role",
		ontology.LabelServiceAccount: "service account", ontology.LabelBucket: "bucket", ontology.LabelDatabase: "database",
	}[ontology.Label(label)]
}

// apply lands the change on a copy of the estate.
func (in Input) apply(ctx context.Context) (applied, error) {
	store := memory.New()
	nodes := make([]ontology.Node, len(in.Base.Nodes))
	for i, n := range in.Base.Nodes {
		// The snapshot may share its property maps with a live in-memory store; the copy
		// must never write through them.
		n.Properties = maps.Clone(n.Properties)
		nodes[i] = n
	}
	edges := make([]ontology.Edge, 0, len(in.Base.Edges)+len(in.BasePending))
	for _, e := range append(append([]ontology.Edge(nil), in.Base.Edges...), in.BasePending...) {
		e.Properties = maps.Clone(e.Properties)
		edges = append(edges, e)
	}
	if err := store.UpsertBatch(ctx, nodes, edges); err != nil {
		return applied{}, err
	}
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		return applied{}, err
	}
	norm := normalization.New(mgr)
	if in.Normalizer != nil {
		norm = in.Normalizer(mgr)
	}
	// "Before" is read back from the copy rather than taken from Base, so both sides of
	// the comparison went through the same store: a node listed twice, an edge to a node
	// that is not there, are settled the same way on both.
	state := func(events []ontology.Event) (graph.Snapshot, []ontology.Edge, error) {
		for _, ev := range events {
			ev.Merged = true
			// An edge to an asset the estate does not describe waits, as it would in the live
			// graph; it cannot be part of a route, and what it hides is supposed (undescribed).
			if err := norm.Handle(ctx, ev); err != nil && !errors.Is(err, graph.ErrEndpointsMissing) {
				return graph.Snapshot{}, nil, err
			}
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			return graph.Snapshot{}, nil, err
		}
		waiting, _, err := store.PendingEdges(ctx, -1)
		return snap, waiting, err
	}
	var out applied
	if out.before, out.waited, err = state(in.BaseChange); err != nil {
		return applied{}, err
	}
	if out.after, out.waiting, err = state(in.Change); err != nil {
		return applied{}, err
	}
	return out, nil
}

// beside is a state of the graph with what is supposed added to it, and without what is
// guessed of it. Of the rest a supposition only adds: a node keeps what is known of it, and
// an edge gives way to one at least as likely.
func beside(snap graph.Snapshot, supposed []ingestion.Supposition, part func(ingestion.Supposition) ingestion.Part) graph.Snapshot {
	out := graph.Snapshot{Nodes: append([]ontology.Node(nil), snap.Nodes...), Edges: append([]ontology.Edge(nil), snap.Edges...)}
	guessed := map[edgeKey]bool{}
	for _, s := range supposed {
		for _, e := range part(s).Guessed {
			guessed[keyOf(e)] = true
		}
	}
	if len(guessed) > 0 {
		out.Edges = slices.DeleteFunc(out.Edges, func(e ontology.Edge) bool { return guessed[keyOf(e)] })
	}
	nodeAt := make(map[string]int, len(out.Nodes))
	for i, n := range out.Nodes {
		nodeAt[n.ID] = i
	}
	edgeAt := make(map[edgeKey]int, len(out.Edges))
	for i, e := range out.Edges {
		edgeAt[keyOf(e)] = i
	}
	for _, s := range supposed {
		for _, n := range part(s).Nodes {
			i, ok := nodeAt[n.ID]
			if !ok {
				nodeAt[n.ID] = len(out.Nodes)
				out.Nodes = append(out.Nodes, n)
				continue
			}
			out.Nodes[i].Properties = graph.MergeProps(out.Nodes[i].Properties, n.Properties)
		}
	}
	for _, s := range supposed {
		for _, e := range part(s).Edges {
			_, from := nodeAt[e.From]
			_, to := nodeAt[e.To]
			if !from || !to {
				continue
			}
			i, ok := edgeAt[keyOf(e)]
			switch {
			case !ok:
				edgeAt[keyOf(e)] = len(out.Edges)
				out.Edges = append(out.Edges, e)
			case out.Edges[i].ExploitProbability < e.ExploitProbability:
				out.Edges[i] = e
			}
		}
	}
	return out
}

// was gives the ids by which the estate, with what is supposed beside it, may know an asset of
// the state after the change: its own, or that of the one it takes the place of; those of the
// other replicas of its workload (key), of a replica the estate has not; and, of an
// asset taken for one thing supposed of it, the asset itself. An attacker who already got to
// the account gets nothing more by a policy nobody describes, and one who already got in by
// an API nothing more by another of its routes, but where that one was open for a fact.
func (in Input) was(estate graph.Snapshot, key func(id string) string) func(id string) []string {
	known := estate.NodeByID()
	replicas := map[string][]string{} // a workload -> its replicas in the estate
	for id := range known {
		if k := key(id); k != id {
			replicas[k] = append(replicas[k], id)
		}
	}
	return func(id string) []string {
		asset, what := ingestion.Whole(id)
		if old, ok := in.Replaced[asset]; ok {
			asset = old
		}
		assets := []string{asset}
		if _, held := known[asset]; !held {
			if others := replicas[key(asset)]; len(others) > 0 {
				assets = others
			}
		}
		if what == "" {
			return assets
		}
		var ids []string
		for _, asset := range assets {
			ids = append(ids, ingestion.Apart(asset, what))
			if n := known[asset]; n.IsSeed() || n.Bool(ontology.PropCrownJewel) {
				ids = append(ids, asset)
			}
		}
		return ids
	}
}

type edgeKey struct {
	typ      ontology.EdgeType
	from, to string
}

func keyOf(e ontology.Edge) edgeKey { return edgeKey{e.Type, e.From, e.To} }

// unsettled are the suppositions the estate does not settle by describing what they are
// about.
func (in *Input) unsettled(supposed []ingestion.Supposition) []ingestion.Supposition {
	estate, taken := in.held(), map[string]bool{}
	for _, e := range in.Base.Edges {
		taken[e.To] = taken[e.To] || e.Type == ontology.EdgeAssumes
	}
	var out []ingestion.Supposition
	for _, s := range supposed {
		if n, ok := estate(s.Node); s.Node != "" && ok && ingestion.Describes(n, s.Of) && (s.Of != ingestion.Holders || taken[s.Node]) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// throughSupposed are the reasons of the suppositions that a route the change opens or
// worsens only with them rests on, each once, those of the likeliest routes first, and none
// the change report already gives (res.Outside), nor of a route between two assets that one
// already counted joins. A supposition that adds edges is on a route that takes one of them,
// unless one likelier took its place; one that only says more of an asset - that the internet
// reaches it, that it holds what matters - on a route that starts or ends there. The route
// itself is not named: it can cross assets that whoever asks may not see.
func throughSupposed(res Result, routes []analyzer.Route, supposed []ingestion.Supposition, key func(id string) string) []string {
	counted := map[string]bool{}
	for _, p := range res.Blocking {
		counted[pairKey(p.AttackPath)] = true
	}
	ends, edges := map[string][]int{}, map[edgeKey][]int{}
	for i, s := range supposed {
		for _, e := range s.After.Edges {
			edges[keyOf(e)] = append(edges[keyOf(e)], i)
		}
		for _, n := range s.After.Nodes {
			if len(s.After.Edges) == 0 {
				ends[n.ID] = append(ends[n.ID], i)
			}
		}
	}
	var out []string
	said := map[string]bool{}
	for _, why := range res.Outside {
		said[why] = true
	}
	say := func(on []int) {
		for _, i := range on {
			if why := supposed[i].Why; !said[why] {
				said[why] = true
				out = append(out, why)
			}
		}
	}
	for _, r := range routes {
		if counted[pairOf(key(r.Source), key(r.Target))] {
			continue
		}
		say(ends[r.Source])
		for _, st := range r.Steps {
			k := edgeKey{st.EdgeType, st.From, st.To}
			say(slices.DeleteFunc(slices.Clone(edges[k]), func(i int) bool {
				return !slices.ContainsFunc(supposed[i].After.Edges, func(e ontology.Edge) bool {
					return keyOf(e) == k && graph.ClampProbability(e.ExploitProbability) >= st.Probability
				})
			}))
		}
		say(ends[r.Target])
	}
	return out
}

// The kinds of thing that leave a verdict incomplete, as its reason introduces each.
const (
	KnownAfterApply = "known only after apply"
	OutsideThePlan  = "outside the plan"
	ByNoFeed        = "described by no feed"
)

// IncompleteReason renders what of a change could not be judged as the reason a verdict is
// incomplete: what is known only after apply, what lies outside the plan, then what no feed
// describes, the first few of each and how many more.
func IncompleteReason(unknown, outside, undescribed []string) string {
	var parts []string
	for _, kind := range []struct {
		what  string
		notes []string
	}{{KnownAfterApply, unknown}, {OutsideThePlan, outside}, {ByNoFeed, undescribed}} {
		if len(kind.notes) == 0 {
			continue
		}
		const shown = 3
		head := kind.notes
		if len(head) > shown {
			head = head[:shown]
		}
		part := kind.what + " - " + strings.Join(head, "; ")
		if n := len(kind.notes) - len(head); n > 0 {
			part += fmt.Sprintf("; and %d more", n)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// compare is the diff itself, on two snapshots: the estate before and after the change.
func compare(before, after graph.Snapshot, slug, sha string) Result {
	var res Result
	for _, n := range before.Nodes {
		if ontology.StampedWith(n.Properties, slug, sha) {
			res.Recorded = true
			break
		}
	}
	mine := map[string]bool{}
	for _, n := range after.Nodes {
		if ontology.StampedWith(n.Properties, slug, sha) {
			mine[n.ID] = true
		}
	}
	res.Analysed = len(mine) > 0
	res.Reachable = anyReachable(after, mine)

	// The best route per (entry, sensitive asset) - one per pair is what the path search
	// returns - before and after. Both are told by what the state after the change says of
	// the two: it may be the change that says which workload an asset is a replica of.
	key, was := keysIn(after), map[string]float64{}
	for _, p := range analyzer.FindCriticalPaths(before) {
		k := pairOf(key(p.Source().ID), key(p.Target().ID))
		was[k] = math.Max(was[k], p.Score)
	}
	now := analyzer.FindCriticalPaths(after)
	analyzer.Prioritize(now)

	// A route seen through two replicas of a workload has one id, and counts once.
	counted, there := map[string]bool{}, map[string]bool{}
	count := func(p Path) {
		if !counted[p.ID] {
			counted[p.ID] = true
			res.Blocking = append(res.Blocking, p)
		}
	}
	for _, p := range now {
		touches := false
		for _, n := range p.Nodes {
			if mine[n.ID] {
				touches = true
				break
			}
		}
		prev, existed := was[pairKey(p)]
		switch {
		case !existed:
			count(Path{AttackPath: p, Change: Introduced})
		case p.Score > prev+scoreTolerance:
			count(Path{AttackPath: p, Change: Worsened, PreviousScore: prev})
		case touches && res.Recorded:
			count(Path{AttackPath: p, Change: Recorded})
		case touches:
			there[p.ID] = true
		}
	}
	for id := range there {
		if !counted[id] {
			res.Preexisting++
		}
	}
	// A change may only join two assets it does not describe - a role to a cluster - and carry
	// the commit into neither. The route that opens says it was judged.
	if len(res.Blocking) > 0 {
		res.Analysed, res.Reachable = true, true
	}
	sort.SliceStable(res.Blocking, func(i, j int) bool {
		a, b := res.Blocking[i], res.Blocking[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.ID < b.ID
	})
	return res
}

// scoreTolerance absorbs floating-point noise: a route whose inputs did not change scores
// the same bits, and one the change made likelier moves by far more than this.
const scoreTolerance = 1e-9

// pairKey names the question a route answers - can this entry reach this asset - so a
// route that took a different way to the same place is the same question, better or
// worse answered, and so is one that starts or ends at another replica of the workload.
func pairKey(p analyzer.AttackPath) string {
	return pairOf(ontology.RouteKey(p.Source()), ontology.RouteKey(p.Target()))
}

func pairOf(entry, asset string) string { return entry + "\x00" + asset }

// keysIn gives the key by which a state of the graph tells an asset (ontology.RouteKey), and
// one taken for a thing supposed of it.
func keysIn(snap graph.Snapshot) func(id string) string {
	nodes := snap.NodeByID()
	return func(id string) string {
		id, _ = ingestion.Whole(id)
		if n, ok := nodes[id]; ok {
			return ontology.RouteKey(n)
		}
		return id
	}
}

// anyReachable reports whether any of the given nodes is reachable from an attack seed,
// whatever the probabilities: the question is whether the change's assets are on the
// attack surface at all.
func anyReachable(snap graph.Snapshot, targets map[string]bool) bool {
	if len(targets) == 0 {
		return false
	}
	adj := map[string][]string{}
	for _, e := range snap.Edges {
		if e.Type.Walkable() {
			adj[e.From] = append(adj[e.From], e.To)
		}
	}
	seen := map[string]bool{}
	var stack []string
	for _, n := range snap.Nodes {
		if n.IsSeed() && !seen[n.ID] {
			seen[n.ID] = true
			stack = append(stack, n.ID)
		}
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if targets[cur] {
			return true
		}
		for _, next := range adj[cur] {
			if !seen[next] {
				seen[next] = true
				stack = append(stack, next)
			}
		}
	}
	return false
}

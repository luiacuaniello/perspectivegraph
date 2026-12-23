package terraform

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// What a plan uses and another configuration manages - the security group an instance is
// in, the route table of its subnet, the role behind its profile, the policy attached to a
// role - it names and does not describe. The feeds read what is not described as if it were
// nothing: a group with no rules, a table with no routes, a role that may do nothing. That
// is an answer the plan does not give, and the route it hides is one the change may open.
//
// So each state is read a second time for the most those things could be, and what that
// adds is handed to the comparison beside the change (ingestion.Change.Supposed): a group
// that lets the internet in, a role that holds the account. A route the change opens only
// with some of it is not one the gate found, nor one it can rule out.
//
// What a state names is supposed of it, and of the other state only what that one names
// too: what the plan begins to name may be open where the rest was not. And each thing is
// supposed on its own, as leading to an account of its own, or from an attacker of its own
// (ingestion.Apart): a policy nobody describes that a role had already may give it the
// account, and that is no reason to pass another way to it.

// doubt is one thing a state names and does not describe, and what it adds to the graph
// taken for the most it could be.
type doubt struct {
	// of is the asset it decides something of, kind what, and ref what is named, by which the
	// two states' are paired.
	of, kind, ref string
	// why says what is not known, and since, where the state before the plan named it too,
	// says so in place of it.
	why, since string
	// latent, the state holds something in its place, which it is taken at its word on: what
	// would be not known without. A plan that only takes that away leaves it as unknown as
	// it was.
	latent bool
	// node is the asset it is about where the graph can hold one - a role, a function - and
	// aspect what an estate has to say of it. Of what the graph has no asset for - a group's
	// rules, a target group's targets - an estate knows through the asset it decides, as
	// long as the plan leaves it as it was: own is what the estate then says of that one.
	node   string
	aspect ingestion.Aspect
	own    ingestion.Aspect
	// under is what caps it, where something does: the estate says no more of it once the
	// plan changes that.
	under string
	part  ingestion.Part
	by    string // the session of a role it lets in, where only that one is (ingestion.Supposition)
	// runs are, of a workload whose role is not known, the AWS services that may run it: a
	// role that lets one of them take it may be the one (orphans).
	runs []string
}

// Kinds of doubt.
const (
	halfKind  = "half"  // one of the two halves that open a function
	fromKind  = "from"  // whether what gets to it is reached by the internet
	heldKind  = "held"  // whether whoever gets to a role gets the session of it that leads there
	leadsKind = "leads" // whether whoever holds it holds the account
	keptKind  = "kept"  // what it holds
)

// supposeProb is the likelihood of a hop supposed: that of a role taken from the workload
// that holds it, the highest a feed gives one.
const supposeProb = 0.9

// accountAdmin is the node the identity feed draws for full control of the account.
var accountAdmin = ontology.Node{ID: ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:account-admin"),
	Label: ontology.LabelIAMRole, Name: "account-admin (effective)",
	Properties: map[string]any{ontology.PropCrownJewel: true, "admin": true, "synthetic": true}}

// toAdmin supposes that whoever holds an asset holds the account, by one thing nobody
// describes.
func toAdmin(from, what string) ingestion.Part {
	to := accountAdmin
	to.ID = ingestion.Apart(to.ID, what)
	return ingestion.Part{Nodes: []ontology.Node{to},
		Edges: []ontology.Edge{{Type: ontology.EdgeCanEscalateTo, From: from, To: to.ID, ExploitProbability: supposeProb}}}
}

// opened supposes that the internet reaches an asset.
func opened(n ontology.Node) ingestion.Part {
	return ingestion.Part{Nodes: []ontology.Node{{ID: n.ID, Label: n.Label, Name: n.Name,
		Properties: map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}}}}
}

// public supposes that anyone may read a store.
func public(n ontology.Node) ingestion.Part {
	part := opened(n)
	part.Nodes[0].Properties[ontology.PropPublicAccess] = true
	return part
}

// shut supposes that it does not.
func shut(n ontology.Node) ingestion.Part {
	return ingestion.Part{Nodes: []ontology.Node{{ID: n.ID, Label: n.Label, Name: n.Name,
		Properties: map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false}}}}
}

// keeps supposes that a store holds what matters.
func keeps(n ontology.Node) ingestion.Part {
	return ingestion.Part{Nodes: []ontology.Node{{ID: n.ID, Label: n.Label, Name: n.Name,
		Properties: map[string]any{ontology.PropCrownJewel: true}}}}
}

// heldBy supposes something the internet reaches that holds a role or a user, and by it gets to
// an asset.
func heldBy(who ontology.Node, prob float64, to string) ingestion.Part {
	return reachedBy(ontology.LabelVirtualMachine, "holder of "+who.ID, "holder of "+who.Name, ontology.EdgeAssumes, prob, to)
}

// reachedBy supposes something the internet reaches, which the plan does not describe, that
// leads to an asset: key tells it from the others.
func reachedBy(label ontology.Label, key, name string, hop ontology.EdgeType, prob float64, to string) ingestion.Part {
	from := ontology.Node{ID: ontology.NewID(label, "perspectivegraph:outside-the-plan:"+key), Label: label, Name: name + " (outside the plan)",
		Properties: map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true, "synthetic": true}}
	return ingestion.Part{Nodes: []ontology.Node{from}, Edges: []ontology.Edge{{Type: hop, From: from.ID, To: to, ExploitProbability: prob}}}
}

// words are the sentences that say what a state does not describe, the same wherever they
// are said, so that one said twice is listed once. They say which of the account's feeds were
// read too, and what the plan takes over: that is there, by an identifier it does not say.
// Load balancers may be left out of a network that was read, and are where it has none.
type words struct {
	network, balancers, apis, identities, away bool

	adopted map[string]bool
}

func (l *liveState) words(adopted map[string]bool) words {
	if l == nil {
		return words{}
	}
	w := words{network: l.net != nil && !l.away, apis: l.api != nil, identities: l.iam != nil && !l.away, away: l.away, adopted: adopted}
	w.balancers = w.network && len(l.net.LoadBalancers)+len(l.net.TargetGroups) > 0
	return w
}

// read says whether the account was read for things of a kind.
func (w words) read(kind string) bool {
	switch kind {
	case "API":
		return w.apis
	case "role", "user":
		return w.identities
	case "bucket":
		return false
	case "load balancer", "target group":
		return w.balancers
	}
	return w.network
}

// holders is what an estate has to say of a role for what holds it to be known. The roles of an
// account are in every read of it, and what holds them in one of its Region: of a read of
// another, only something that holds the role tells.
func (w words) holders() ingestion.Aspect {
	if w.away {
		return ingestion.Holders
	}
	return ingestion.Grants
}

// elsewhere says what happens to a thing outside the plan, and who may use it.
func (w words) elsewhere(kind, id, what, users string) string {
	if w.read(kind) && !w.adopted[id] {
		return kind + " " + id + " " + what + ", and the account read live does not hold it"
	}
	return kind + " " + id + " " + what + ", and " + users
}

// group is elsewhere for a security group.
func (w words) group(id, what string) string {
	return w.elsewhere("security group", id, what, "what the plan does not describe - an instance, a load balancer - may use it")
}

// lacks says that something an asset is reached through has contents nobody holds.
func (w words) lacks(who, thing, contents string) string {
	if w.network {
		return who + ": its " + thing + " has " + contents + " neither the configuration nor the account read live holds"
	}
	return who + ": its " + thing + " has " + contents + " the configuration does not hold"
}

// listNote says that a group lets in a prefix list the plan does not hold.
func listNote(group, list string, ports ingestion.PortSet) string {
	return "security group " + group + " lets in the prefix list " + list + " on " + ports.String() +
		", which is outside the plan, so whether that holds the internet is not known"
}

// sayOnce gives what is supposed of an API the plan only changes the words of the note that
// says how, so that the verdict does not list both.
func sayOnce(supposed []ingestion.Supposition, notes []string) {
	how := map[string]string{}
	for _, n := range notes {
		if api, ok := strings.CutPrefix(n, "API "); ok {
			id, _, _ := strings.Cut(api, " ")
			how[id] = cmp.Or(how[id], n)
		}
	}
	for i, s := range supposed {
		if id, _, ok := strings.Cut(strings.TrimPrefix(s.Why, "API "), " is changed, "); ok && how[id] != "" {
			supposed[i].Why = how[id]
		}
	}
}

// heldLive are the ids of the network's and API Gateway's parts a live read holds.
func heldLive(live *liveState) map[string]bool {
	held := map[string]bool{}
	if live != nil && live.net != nil {
		for _, g := range live.net.SecurityGroups {
			held[g.GroupID] = true
		}
		for _, sn := range live.net.Subnets {
			held[sn.SubnetID] = true
		}
		for _, t := range live.net.RouteTables {
			held[t.RouteTableID] = true
		}
		for _, a := range live.net.NetworkACLs {
			held[a.NetworkACLID] = true
		}
		for _, lb := range live.net.LoadBalancers {
			held[lb.LoadBalancerArn] = true
			for _, g := range lb.TargetGroups {
				held[g.TargetGroupArn] = true
			}
		}
		for _, g := range live.net.TargetGroups {
			held[g.TargetGroupArn] = true
		}
		for _, svc := range live.net.ECSServices {
			held[svc.ServiceArn] = true
		}
		for _, vpc := range live.net.VPCs {
			held[vpc.VpcID] = true
		}
	}
	if live != nil && live.api != nil {
		for _, id := range liveAPIIDs(*live.api) {
			held[id] = true
		}
	}
	return held
}

// suppose is what the two states name and do not describe, as the comparison takes it.
func (p *Plan) suppose(prior, planned bundles, was, now []ontology.Event, live *liveState, settled []string, replaced map[string]string) ([]ingestion.Supposition, error) {
	inLive := heldLive(live)
	w := live.words(planned.net.adopted)
	// Of an API the account read live holds, the routes are in it as the OpenAPI document
	// made them before the plan.
	served := func(b bundles) map[string]bool {
		out := map[string]bool{}
		for id, doc := range b.api.documents {
			out[id] = inLive[id] && doc.mark == prior.api.documents[id].mark
		}
		return out
	}
	before, after := p.doubts(prior, was, inLive, served(prior), w), p.doubts(planned, now, inLive, served(planned), w)
	before.inUse = p.groupsInUse(prior.net, planned.net)
	after.inUse, after.wasLed = before.inUse, before.led
	before.apisRead = live != nil && live.api != nil
	after.apisRead = before.apisRead
	asItWas := map[string]bool{}
	for _, id := range settled {
		asItWas[id] = true
	}
	for _, had := range []map[string]bool{prior.net.described, prior.api.described} {
		for id := range had {
			after.gone[id] = !planned.net.described[id] && !planned.api.described[id]
		}
	}
	// What the plan destroys and a policy, a trust or a route still names leads nowhere.
	for label, typ := range map[ontology.Label]string{ontology.LabelIAMRole: "aws_iam_role", ontology.LabelUser: "aws_iam_user", ontology.LabelFunction: "aws_lambda_function"} {
		for arn := range p.goneARNs(typ) {
			after.gone[arn], after.gone[ontology.NewID(label, arn)] = true, true
		}
	}
	for _, f := range prior.fn.Functions {
		node := ontology.NewID(ontology.LabelFunction, f.FunctionArn)
		after.calledBy[node] = append(after.calledBy[node], f.calledBy()...)
	}
	for now, was := range replaced {
		after.calledBy[now] = append(after.calledBy[now], after.calledBy[was]...)
	}

	out, err := p.reaches(before, after, asItWas, replaced)
	if err != nil {
		return nil, err
	}
	apis, err := p.apiReaches(before, after, asItWas, replaced)
	if err != nil {
		return nil, err
	}
	was1, err := before.collect()
	if err != nil {
		return nil, err
	}
	now1, err := after.collect()
	if err != nil {
		return nil, err
	}
	out = append(append(out, apis...), paired(was1, now1, asItWas, replaced)...)
	out = append(out, orphans(before, after)...)
	out = append(out, unblocked(prior, planned)...)
	out = append(out, secondGrants(prior, planned)...)
	out = append(out, guessedRoles(prior, planned, inLive, was, now)...)
	out = append(out, p.endpoints(prior, planned, exposed(now))...)
	return append(out, p.moved(prior, planned, was, now)...), nil
}

// paired are the doubts of two states as the comparison takes them: what both name, on both
// sides, and what one does, on its own.
func paired(before, after []doubt, asItWas map[string]bool, replaced map[string]string) []ingestion.Supposition {
	type key struct{ of, kind, ref string }
	then := map[key]doubt{}
	for _, d := range before {
		then[key{d.of, d.kind, d.ref}] = d
	}
	// Of an asset the plan makes anew, what was named of the one it takes the place of.
	of := func(d doubt) key { return key{cmp.Or(replaced[d.of], d.of), d.kind, d.ref} }
	// A half the state did not hold before the plan may be what opens a function whose other
	// half was there.
	begun := map[string]bool{}
	for _, d := range after {
		if _, ok := then[of(d)]; !ok && d.kind == halfKind {
			begun[d.of] = true
		}
	}
	var out []ingestion.Supposition
	for _, d := range after {
		if d.latent {
			continue
		}
		k := of(d)
		old, ok := then[k]
		if bare, _, under := strings.Cut(k.ref, underMark); !ok && under {
			// Put under a boundary nobody holds, what nobody holds leaves no more than it did.
			k.ref = bare
			if old, ok = then[k]; ok {
				d.part = old.part
			}
		}
		s := ingestion.Supposition{Why: d.why, Node: d.node, Of: d.aspect, By: d.by, After: d.part}
		if ok && !begun[d.of] {
			s.Before, s.Why = old.part, cmp.Or(d.since, d.why)
			// The estate says of the asset itself what was so of it before the plan: not of one
			// that takes its place, nor whether the internet gets to one the plan touches.
			if s.Node == "" && d.own != "" && d.under == old.under && replaced[d.of] == "" && (d.kind != halfKind || asItWas[d.of]) {
				s.Node, s.Of = d.of, d.own
			}
			delete(then, k)
		}
		out = append(out, s)
	}
	for _, d := range before {
		if _, left := then[key{d.of, d.kind, d.ref}]; left && d.kind != halfKind {
			out = append(out, ingestion.Supposition{Node: d.node, Of: d.aspect, By: d.by, Before: d.part})
		}
	}
	return out
}

// exposed are the assets a state reads the internet as getting to.
func exposed(evs []ontology.Event) map[string]ontology.Node {
	out := map[string]ontology.Node{}
	for _, ev := range evs {
		for _, n := range ev.Nodes {
			if x, _ := n.Properties[ontology.PropNetworkExposed].(bool); x {
				out[n.ID] = n
			}
		}
	}
	return out
}

// moved supposes closed until now a load balancer, or a service with a public address, that
// the plan puts in other subnets and that reads as open where it was for want of what those
// use (told).
func (p *Plan) moved(prior, planned bundles, was, now []ontology.Event) []ingestion.Supposition {
	before, after := exposed(was), exposed(now)
	subnets := func(b netBundle) map[string][]string {
		out := map[string][]string{}
		for _, lb := range b.LoadBalancers {
			for _, z := range lb.AvailabilityZones {
				node := p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName)
				out[node] = append(out[node], z.SubnetID)
			}
		}
		for _, svc := range b.ECSServices {
			out[ontology.NewID(ontology.LabelContainer, svc.ServiceArn)] = svc.Subnets
		}
		return out
	}
	_, routed := routedToInternet(prior.view)
	told, in := prior.view.told(), subnets(prior.net)
	who := p.subjects(planned)
	var out []ingestion.Supposition
	for id, to := range subnets(planned.net) {
		_, wasOpen := before[id]
		n, isOpen := after[id]
		public := slices.ContainsFunc(in[id], func(sn string) bool { return routed[sn].any() && told[sn] })
		elsewhere := slices.ContainsFunc(to, func(sn string) bool { return !slices.Contains(in[id], sn) })
		if !wasOpen || !isOpen || public || !elsewhere {
			continue
		}
		out = append(out, ingestion.Supposition{Before: shut(n), After: opened(n),
			Why: who[id] + ": the plan puts it in other subnets, and does not hold the routes, or the network ACL, of those it was in, so whether the internet reached it there is not known"})
	}
	slices.SortFunc(out, func(x, y ingestion.Supposition) int { return cmp.Compare(x.Why, y.Why) })
	return out
}

// unblocked supposes public, and to hold what matters, a bucket the plan does not define
// and takes the Block Public Access off: its policy and its ACL, which that made nothing
// of, are elsewhere.
func unblocked(prior, planned bundles) []ingestion.Supposition {
	var out []ingestion.Supposition
	_, was := prior.s3.blocked()
	_, now := planned.s3.blocked()
	for _, name := range slices.Sorted(maps.Keys(was)) {
		n := ontology.Node{ID: ontology.NewID(ontology.LabelBucket, name), Label: ontology.LabelBucket, Name: name}
		off := lifted(was[name], now[name])
		if len(off) == 0 || !prior.partial[n.ID] {
			continue
		}
		why := "bucket " + name + ": the plan takes its Block Public Access away (" + strings.Join(off, ", ") +
			") and does not define it, so whether it is public but for it, and what it holds, is not known"
		out = append(out, ingestion.Supposition{Why: why, Node: n.ID, Of: ingestion.Unblocked, After: public(n)},
			ingestion.Supposition{Why: why, Node: n.ID, Of: ingestion.Content, After: keeps(n)})
	}
	return out
}

// secondGrants supposes closed until now a function whose URL, there before the plan and
// open to everyone, gets from it the second of the two permissions that one made since
// October 2025 needs: the plan does not say when it was, and the feed reads it as open.
func secondGrants(prior, planned bundles) []ingestion.Supposition {
	was := map[string]lambdaFunction{}
	for _, f := range prior.fn.Functions {
		was[f.FunctionArn] = f
	}
	var out []ingestion.Supposition
	for _, f := range planned.fn.Functions {
		old := was[f.FunctionArn]
		if old.URL == nil || f.URL == nil || old.URL.openness() != 2 || f.URL.openness() != 2 ||
			old.letsAnyone("lambda:InvokeFunction") || !f.letsAnyone("lambda:InvokeFunction") || !f.letsAnyone("lambda:InvokeFunctionUrl") {
			continue
		}
		n := ontology.Node{ID: ontology.NewID(ontology.LabelFunction, f.FunctionArn), Label: ontology.LabelFunction, Name: f.FunctionName}
		out = append(out, ingestion.Supposition{Before: shut(n), After: opened(n),
			Why: "function " + f.FunctionName + ": the plan lets everyone invoke it through its URL, which one made since October 2025 needs, and does not say when it was made, so whether it was open already is not known"})
	}
	return out
}

// guessedRoles supposes, of a service the plan takes off a task definition it does not hold,
// that until then it had not the role it is taken to have had: that of another revision.
func guessedRoles(prior, planned bundles, inLive map[string]bool, was, now []ontology.Event) []ingestion.Supposition {
	role := func(evs []ontology.Event, node string) []ontology.Edge {
		for _, ev := range evs {
			for _, e := range ev.Edges {
				if e.Type == ontology.EdgeAssumes && e.From == node {
					return []ontology.Edge{e}
				}
			}
		}
		return nil
	}
	var out []ingestion.Supposition
	for _, t := range prior.net.unknownTask {
		parts := strings.SplitN(t, "\x00", 3)
		if len(parts) < 3 || !prior.net.guessedTask[parts[1]] || planned.net.guessedTask[parts[1]] || inLive[parts[1]] {
			continue
		}
		node := ontology.NewID(ontology.LabelContainer, parts[1])
		if has := role(now, node); has != nil {
			out = append(out, ingestion.Supposition{Before: ingestion.Part{Guessed: role(was, node)}, After: ingestion.Part{Edges: has},
				Why: parts[0] + ": the plan takes it off the task definition " + parts[2] + ", which is outside the plan, so whether its tasks held until now the role they get is not known"})
		}
	}
	return out
}

// endpoints supposes closed until now an open API whose default endpoint the plan turns on
// (turnedOn).
func (p *Plan) endpoints(prior, planned bundles, open map[string]ontology.Node) []ingestion.Supposition {
	var out []ingestion.Supposition
	on := turnedOn(prior.api, planned.api)
	for _, id := range slices.Sorted(maps.Keys(on)) {
		if n, isOpen := open[p.api(id)]; isOpen {
			out = append(out, ingestion.Supposition{Before: shut(n), After: opened(n), Why: on[id]})
		}
	}
	return out
}

// turnedOn are the APIs whose default endpoint the plan turns on, each with a note that says
// so: off, only a domain of its own reaches one, which the feed takes it to have and the plan
// does not say.
func turnedOn(prior, planned apiBundle) map[string]string {
	off := func(b apiBundle) map[string]bool {
		out := map[string]bool{}
		for _, a := range b.RestAPIs {
			out[a.ID] = a.DisableExecuteAPIEndpoint
		}
		for _, a := range b.HTTPAPIs {
			out[a.APIID] = a.DisableExecuteAPIEndpoint
		}
		return out
	}
	was, out := off(prior), map[string]string{}
	for id, still := range off(planned) {
		if was[id] && !still {
			out[id] = "API " + id + ": the plan turns its default endpoint on, and does not say whether a domain of its own served it until then, so whether the internet reached it already is not known"
		}
	}
	return out
}

// doubts reads one state for what it names and does not describe.
func (p *Plan) doubts(b bundles, evs []ontology.Event, inLive, served map[string]bool, w words) *doubts {
	d := &doubts{p: p, b: b, inLive: inLive, served: served, w: w, who: p.subjects(b), nodes: map[string]ontology.Node{},
		gone: map[string]bool{}, calledBy: map[string][]string{}, led: map[string]bool{}, leads: map[string][]string{}}
	for _, ev := range evs {
		for _, n := range ev.Nodes {
			if old, ok := d.nodes[n.ID]; ok && len(old.Properties) > len(n.Properties) {
				continue // a stub beside the description
			}
			d.nodes[n.ID] = n
		}
		d.edges = append(d.edges, ev.Edges...)
	}
	return d
}

// doubts collects what one state names and does not describe.
type doubts struct {
	p      *Plan
	b      bundles
	inLive map[string]bool
	served map[string]bool // the APIs whose OpenAPI document the account read live serves
	inUse  map[string]bool // of the groups open to the internet, those something of the plan is in
	w      words
	who    map[string]string // the assets the plan describes or changes, as a note names them
	nodes  map[string]ontology.Node
	edges  []ontology.Edge
	// Of the state the plan leads to: gone is what the plan destroys - of the network and of the
	// APIs it held, the roles, the users and the functions - by its identifier or its node, and
	// calledBy what each function let call it before the plan.
	gone     map[string]bool
	calledBy map[string][]string
	// led are the functions an API of the state leads to, by node, and by the API and the ARN,
	// and leads those APIs, by the ARN; wasLed those one did before the plan; apisRead says that
	// the account read live holds the others.
	led, wasLed map[string]bool
	leads       map[string][]string
	apisRead    bool
	byName      map[string]string // the roles of the state, by ARN less the path (roleOfSession)
	out         []doubt
}

// collect are the doubts but those about how the internet gets to an asset (reaches,
// apiReaches).
func (d *doubts) collect() ([]doubt, error) {
	d.integrations()
	d.functions()
	d.groups()
	d.targets()
	d.roles()
	if err := d.identity(); err != nil {
		return nil, err
	}
	d.buckets()
	slices.SortStableFunc(d.out, func(x, y doubt) int {
		return cmp.Or(cmp.Compare(x.of, y.of), cmp.Compare(x.kind, y.kind), cmp.Compare(x.ref, y.ref))
	})
	return d.out, nil
}

func (d *doubts) add(x doubt) { d.out = append(d.out, x) }

// whole reports whether a part of the network - a group, a route table, an ACL, a load
// balancer - is held in full: by the configuration, which manages it, or by the account
// read live. One that comes with something the plan creates - a new VPC's default group,
// main table and default ACL - lets nothing in but what the plan writes on it, unless the
// plan only takes it over, and one the plan destroys lets in nothing.
func (d *doubts) whole(id string) bool {
	return d.b.net.described[id] || IsPlaceholder(id) && !d.b.net.adopted[id] || d.inLive[id] || d.gone[id]
}

// shared reports whether a load balancer may have listeners, rules and targets the plan does
// not hold: one there before the plan, which the account read live does not tell of.
func shared(arn string, inLive map[string]bool) bool {
	created := strings.HasSuffix(arn, "/"+strings.TrimSuffix(plannedMark, ":")) // as arnAt ends one AWS has yet to give
	return !created && !inLive[arn]
}

// closed reports whether a state reads the internet as not getting to an asset.
func (d *doubts) closed(id string) bool {
	open, _ := d.nodes[id].Properties[ontology.PropNetworkExposed].(bool)
	return !open
}

// subjects is how a note names each asset of a state the plan describes or changes.
func (p *Plan) subjects(b bundles) map[string]string {
	who := map[string]string{}
	for _, inst := range b.net.Instances {
		who[p.vm(inst.InstanceID)] = cmp.Or(b.net.address[inst.InstanceID], "instance "+inst.InstanceID)
	}
	for _, svc := range b.net.ECSServices {
		who[ontology.NewID(ontology.LabelContainer, svc.ServiceArn)] = "ECS service " + svc.ServiceName
	}
	for _, lb := range b.net.LoadBalancers {
		who[p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName)] = "load balancer " + lb.LoadBalancerName
	}
	for _, f := range b.fn.Functions {
		who[ontology.NewID(ontology.LabelFunction, f.FunctionArn)] = "function " + f.FunctionName
	}
	for _, id := range b.apiIDs() {
		who[p.api(id)] = "API " + id
	}
	for _, r := range b.iam.RoleDetailList {
		who[ontology.NewID(ontology.LabelIAMRole, r.Arn)] = "role " + r.RoleName
	}
	for _, u := range b.iam.UserDetailList {
		who[ontology.NewID(ontology.LabelUser, u.Arn)] = "user " + u.UserName
	}
	for _, c := range b.eks.Clusters {
		for _, a := range c.PodIdentityAssociations {
			who[ingestion.KubeID(ontology.LabelServiceAccount, c.Name, a.Namespace+"/"+a.ServiceAccount)] =
				"service account " + a.Namespace + "/" + a.ServiceAccount
		}
	}
	return who
}

func (p *Plan) vm(id string) string {
	return ontology.ScopedID(ontology.LabelVirtualMachine, p.Account, id)
}

// api is the node of an API: in the Region the account's were read in, where they were, by
// which the feed names those of the plan too.
func (p *Plan) api(id string) string {
	return ingestion.RegionalID(ontology.LabelAPI, p.Account, cmp.Or(p.apisIn, p.Region), id)
}

func (p *Plan) lbNode(arn, name string) string {
	return ingestion.LoadBalancerID(p.Account, arn, name)
}

// anywhere lets every port in from everywhere.
var anywhere = ipPermission{IpProtocol: "-1", IpRanges: []cidrV4{{"0.0.0.0/0"}}, Ipv6Ranges: []cidrV6{{"::/0"}}}

// otherDefaults are the default routes to an internet gateway a route table held in part may
// hold besides these, those it had before the plan among them: none for an address family one
// of these is the default route of, since AWS keeps one route for each destination.
func otherDefaults(routes []route) []route {
	has := defaultRoutes(netBundle{RouteTables: []rtRecord{{Routes: routes}}})[""]
	var out []route
	if !has.v4 {
		out = append(out, route{DestinationCidrBlock: "0.0.0.0/0", GatewayID: "igw-supposed"})
	}
	if !has.v6 {
		out = append(out, route{DestinationIpv6CidrBlock: "::/0", GatewayID: "igw-supposed"})
	}
	return out
}

// instGroups are the groups an instance is reached through, by any of its interfaces.
func instGroups(inst instRecord) []string {
	var out []string
	for _, g := range inst.SecurityGroups {
		out = append(out, g.GroupID)
	}
	for _, ni := range inst.NetworkInterfaces {
		if ni.Groups == nil {
			continue
		}
		for _, g := range *ni.Groups {
			out = append(out, g.GroupID)
		}
	}
	return dedupe(out)
}

// read is what a feed says of a bundle: the assets the internet gets to, and the edges.
func (d *doubts) read(c ingestion.Collector, bundle any) (open map[string]bool, edges []ontology.Edge, err error) {
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, err
	}
	evs, err := c.Parse(bytes.NewReader(raw), ingestion.Options{Account: d.p.Account})
	if err != nil {
		return nil, nil, fmt.Errorf("terraform plan, %s part, supposing open what it does not describe: %w", c.Source(), err)
	}
	open = map[string]bool{}
	for _, ev := range evs {
		for _, n := range ev.Nodes {
			if x, _ := n.Properties[ontology.PropNetworkExposed].(bool); x {
				open[n.ID] = true
			}
		}
		edges = append(edges, ev.Edges...)
	}
	return open, edges, nil
}

// valueless is said of a stage variable of an API the plan creates: no account holds it.
const valueless = "which no stage of the plan gives a value"

// integrations supposes, of a route of an API that asks for nothing and leads to an
// integration the state does not hold, or to what a stage variable names, that it leads to
// what holds the account.
func (d *doubts) integrations() {
	v := d.b.apiView
	none, valued := "leads to an integration the plan does not hold", "whose value the plan does not hold"
	if d.w.apis {
		none, valued = "leads to an integration neither the plan nor the account read live holds", "whose value neither the plan nor the account read live holds"
	}
	vars := map[string]variables{}
	// An estate settles none of it: the record of an API draws where its routes lead only while
	// the internet gets to it, and not where a variable the stage does not give is in the way.
	leads := func(id, key, typ, conn, uri string, held bool) {
		why := none
		switch cloudMap := v.unregistered(conn, uri); {
		case !held && IsPlaceholder(id):
			return
		case held && vars[id].nameless(typ, conn, uri):
			why = "calls what a stage variable names, " + valued
			if IsPlaceholder(id) {
				why = "calls what a stage variable names, " + valueless
			}
		case held && cloudMap != "":
			why = "leads to the Cloud Map service " + cloudMap + ", in which no ECS service that is read registers"
		case held:
			return
		}
		api := d.p.api(id)
		d.add(doubt{of: api, kind: leadsKind, ref: "route\x00" + key + "\x00" + uri, part: toAdmin(api, "what "+id+" calls by "+cmp.Or(uri, key)),
			why: d.who[api] + ": its route " + key + " " + why + ", so where it leads is not known"})
	}
	methods, integrations := map[string]restMethod{}, map[string]httpIntegration{}
	for _, a := range v.RestAPIs {
		vars[a.ID] = a.StageVariables
		for _, m := range a.Methods {
			methods[a.ID+"\x00"+m.key()] = m
		}
	}
	for _, a := range v.HTTPAPIs {
		vars[a.APIID] = a.StageVariables
		for _, in := range a.Integrations {
			integrations[a.APIID+"\x00integrations/"+in.IntegrationID] = in
		}
	}
	for _, a := range d.b.api.RestAPIs {
		for _, m := range a.Methods {
			if !m.open() {
				continue
			}
			if m.IntegrationType+m.IntegrationURI == "" { // defined elsewhere
				m = methods[a.ID+"\x00"+m.key()]
			}
			leads(a.ID, m.HTTPMethod+" "+m.Path, m.IntegrationType, "", m.IntegrationURI, m.IntegrationType+m.IntegrationURI != "")
		}
	}
	for _, a := range d.b.api.HTTPAPIs {
		for _, rt := range a.Routes {
			if rt.open() && rt.Target != "" {
				in, held := integrations[a.APIID+"\x00"+rt.Target]
				leads(a.APIID, rt.RouteKey, in.IntegrationType, in.ConnectionType, cmp.Or(in.IntegrationURI, rt.Target), held)
			}
		}
	}
}

// functions supposes open to everyone a function whose URL asks for nothing, or that lets
// everyone through one, where the state does not hold the other half of it: the permissions
// that let them through, which the provider or another configuration may have made, or the
// URL. And that an API it lets call it, which the state does not hold, asks for nothing.
func (d *doubts) functions() {
	for api, calls := range d.b.apiView.callees(d.b.api.documents, d.b.api.asked) {
		for _, arn := range calls {
			d.led[ontology.NewID(ontology.LabelFunction, arn)], d.led[api+"\x00"+arn] = true, true
			d.leads[arn] = append(d.leads[arn], api)
		}
	}
	namedBy := d.namedBy()
	for _, f := range d.b.fn.Functions {
		node := ontology.NewID(ontology.LabelFunction, f.FunctionArn)
		arns, apisRead := f.calledBy(), d.apisRead && d.p.wasRead(f.FunctionArn)
		var more unshown
		built, unnamed := false, false
		for _, by := range f.callers {
			if by.from == nil {
				continue
			}
			apis := namedBy(by.from)
			built, more, unnamed = true, more.or(by.from.unshown), unnamed || len(apis.all) == 0
			asked := apis.all
			if len(asked) > 1 && slices.ContainsFunc(d.leads[f.FunctionArn], func(id string) bool { return apis.ids[id] }) {
				asked = apis.loose // it is for the one that leads there, and the others for what they lead to
			}
			if len(asked) <= oneOf {
				for _, api := range asked {
					arns = append(arns, api.arn)
				}
			} else if i := slices.IndexFunc(asked, func(api namedAPI) bool { return api.elsewhere }); i >= 0 {
				d.add(doubt{of: node, kind: fromKind, ref: "one of the APIs", part: reachedBy(ontology.LabelAPI, "one of the APIs that may call "+node, "one of the APIs", ontology.EdgeRoutesTo, supposeProb, node),
					why: fmt.Sprintf("%s: the plan lets one of %d APIs call it, %s among them, and no route it holds is known to lead there, so whether one that does asks for nothing is not known", d.who[node], len(asked), asked[i].id)})
			}
		}
		if other := more.read || more.made; built && (unnamed || other) {
			// By an ARN known only after apply, it is for something the plan makes, unless what it
			// is written from may be another's: where a route the state holds leads there, for
			// that one's API.
			d.add(doubt{of: node, kind: fromKind, ref: "an API", latent: !more.made && (apisRead || !other && d.led[node] && !d.madeApart(f.FunctionArn)),
				part: reachedBy(ontology.LabelAPI, "an API that calls "+node, "an API", ontology.EdgeRoutesTo, supposeProb, node),
				why:  d.who[node] + ": the plan lets an API call it whose ARN is known only after apply, so whether that one asks for anything is not known"})
		}
		for _, arn := range dedupe(arns) {
			parts := strings.SplitN(arn, ":", 6)
			if len(parts) < 6 || parts[2] != "execute-api" {
				continue
			}
			id, on, _ := strings.Cut(parts[5], "/")
			if id == "" || IsPlaceholder(id) || d.gone[id] || strings.HasPrefix(on, "authorizers/") {
				continue // nothing else calls it, or an API asks it who may call one
			}
			// A narrower permission beside a wider one, or in its place, lets nobody new in.
			by, covered := arn, false
			for _, was := range d.calledBy[node] {
				if covered = ingestion.Covers(was, arn); covered {
					by = was
					break
				}
			}
			x := doubt{of: node, kind: fromKind, ref: by, part: reachedBy(ontology.LabelAPI, by, id, ontology.EdgeRoutesTo, supposeProb, node)}
			if strings.Contains(id, "*") {
				// The API of the plan that calls it is the one a permission that names none is for,
				// unless the plan is what widens it. One of any Region is taken to be of its own.
				read := apisRead
				if in := parts[3]; in != "" && in != "*" {
					read = d.apisRead && d.p.wasRead(arn)
				}
				read = read && (parts[4] == "" || parts[4] == "*" || parts[4] == d.p.Account)
				x.latent = read || d.led[node] && (covered || !d.wasLed[node])
				x.why = d.who[node] + ": the plan lets any API call it, so whether one it does not hold asks for nothing is not known"
			} else {
				// Where no route the state holds of the API leads there, nor did one the plan takes
				// away, another configuration has the one the permission is for.
				mine := id + "\x00" + f.FunctionArn
				x.latent = d.inLive[id] || d.led[mine] || d.b.api.described[id] && d.wasLed[mine]
				x.node, x.aspect = ingestion.RegionalID(ontology.LabelAPI, parts[4], parts[3], id), ingestion.Reach
				x.why = d.who[node] + ": the plan lets the API " + id + " call it, which it does not hold, so whether that one asks for anything is not known"
				if d.b.api.described[id] {
					x.why = d.who[node] + ": the plan lets the API " + id + " call it, and no route it holds is known to lead there, so whether one that does asks for nothing is not known"
				}
			}
			d.add(x)
		}
		if !d.closed(node) {
			continue
		}
		// Each half it does hold is a reference of its own: one the plan adds may open it, and
		// one it takes away does not.
		var halves []string
		for _, action := range []string{"lambda:InvokeFunctionUrl", "lambda:InvokeFunction"} {
			if f.letsAnyone(action) {
				halves = append(halves, action)
			}
		}
		why := ""
		switch {
		case f.URL != nil && f.URL.openness() > 0:
			halves = append(halves, "url")
			why = "its URL asks for nothing, and the plan does not hold the permissions that let everyone through it, so whether it is open is not known"
		case f.URL == nil && len(halves) > 0 && !d.b.fn.closed[f.FunctionArn]:
			why = "the plan lets everyone invoke it through a URL it does not hold, so whether that one asks for nothing is not known"
		default:
			continue
		}
		for _, half := range halves {
			d.add(doubt{of: node, kind: halfKind, ref: half, own: ingestion.Reach, part: opened(d.nodes[node]), why: d.who[node] + ": " + why})
		}
	}
}

// oneOf is up to how many APIs, where a permission is for one of several, something is supposed
// of each: of more, for as many functions, it would cost the square of their number.
const oneOf = 8

// namedAPI is one an ARN known only after apply may be of: a pattern of its own, and whether
// it may have a route the state does not hold.
type namedAPI struct {
	id, arn   string
	elsewhere bool
}

// apisNamed are the APIs such an ARN is built from, with their ids, and of them those that
// lead to none of the functions the permissions so written are for.
type apisNamed struct {
	all, loose []namedAPI
	ids        map[string]bool
}

// namedBy gives the APIs a permission's source is built from.
func (d *doubts) namedBy() func(*built) apisNamed {
	ids, called := map[string]bool{}, map[*built]map[string]bool{}
	for _, id := range d.b.apiIDs() {
		ids[id] = true
	}
	for _, f := range d.b.fn.Functions {
		for _, by := range f.callers {
			if by.from != nil && called[by.from] == nil {
				called[by.from] = map[string]bool{}
			}
			for _, api := range d.leads[f.FunctionArn] {
				if by.from != nil && d.p.step(len(api)) {
					called[by.from][api] = true
				}
			}
		}
	}
	aws := "arn:" + partitionOf(d.p.Region) + ":execute-api:" + d.p.Region + ":" + d.p.Account + ":"
	named := map[*built]apisNamed{}
	return func(from *built) apisNamed {
		out, done := named[from]
		if done {
			return out
		}
		out.ids = map[string]bool{}
		for _, text := range from.texts {
			id, by := text, aws
			if parts := strings.SplitN(text, ":", 6); len(parts) == 6 && parts[2] == "execute-api" {
				id, _, _ = strings.Cut(parts[5], "/")
				by = strings.Join(parts[:5], ":") + ":"
			} else if !ids[text] {
				continue
			}
			if out.ids[id] {
				continue
			}
			api := namedAPI{id: id, arn: by + id + "/*/*/*", elsewhere: !IsPlaceholder(id) && !d.gone[id] && !d.inLive[id]}
			out.ids[id], out.all = true, append(out.all, api)
			if !called[from][id] {
				out.loose = append(out.loose, api)
			}
		}
		named[from] = out
		return out
	}
}

// madeApart reports whether the plan makes APIs, and none of them is known to call a function.
func (d *doubts) madeApart(functionARN string) bool {
	made := false
	for _, id := range d.b.apiIDs() {
		if IsPlaceholder(id) {
			if made = true; d.led[id+"\x00"+functionARN] {
				return false
			}
		}
	}
	return made
}

// groups supposes, of a security group nobody holds that a rule names, that what the
// internet reaches is in it, where a group lets it in, and that what holds the account is,
// where it lets one in; and of a group the plan holds, open to the internet and used by
// nothing of its own, that something of another configuration is in it.
func (d *doubts) groups() {
	members := map[string][]string{} // group -> what is in it, of what the plan describes or changes
	put := func(node string, groups []string) {
		if d.who[node] == "" {
			return
		}
		for _, g := range groups {
			members[g] = append(members[g], node)
		}
	}
	for _, inst := range d.b.view.Instances {
		put(d.p.vm(inst.InstanceID), instGroups(inst))
	}
	for _, svc := range d.b.view.ECSServices {
		put(ontology.NewID(ontology.LabelContainer, svc.ServiceArn), svc.SecurityGroups)
	}
	// A group the plan holds, open to the internet, that nothing it holds is in: another
	// configuration's may be, behind which the groups that let it in are.
	open := map[string]bool{}
	for id, a := range admitted(d.b.net) {
		open[id] = d.b.net.described[id] && !IsPlaceholder(id) && !d.inLive[id] && !d.inUse[id] && a.v4.Union(a.v6).Transport()
	}
	for _, g := range d.b.view.SecurityGroups {
		for from, ports := range admitted(netBundle{SecurityGroups: []sgRecord{g}})[g.GroupID].from {
			if !ports.Transport() || from == g.GroupID {
				continue
			}
			for _, to := range members[g.GroupID] {
				if open[from] {
					d.add(doubt{of: to, kind: fromKind, ref: from + "\x00" + g.GroupID, own: ingestion.Reach,
						why:  "security group " + from + ", open to the internet, is let into " + g.GroupID + " on " + ports.String() + ", and what the plan does not describe may be in it",
						part: reachedBy(ontology.LabelVirtualMachine, from, from, ontology.EdgeConnectsTo, 0.8, to)})
				}
			}
			if !d.whole(from) {
				for _, to := range members[g.GroupID] {
					d.add(doubt{of: to, kind: fromKind, ref: from + "\x00" + g.GroupID, own: ingestion.Reach,
						why:  d.w.group(from, "is let into "+g.GroupID+" on "+ports.String()),
						part: reachedBy(ontology.LabelVirtualMachine, from, from, ontology.EdgeConnectsTo, 0.8, to)})
				}
			}
			if !d.whole(g.GroupID) {
				for _, of := range members[from] {
					d.add(doubt{of: of, kind: leadsKind, ref: g.GroupID + "\x00" + from, own: ingestion.Reach,
						why:  d.w.group(g.GroupID, "is opened to "+from+" on "+ports.String()),
						part: toAdmin(of, "in "+g.GroupID)})
				}
			}
		}
	}
}

// targets supposes, of what a load balancer or an API leads to outside the plan, that it
// holds the account, and of a target group a workload registers in that a load balancer
// outside the plan forwards to it from the internet.
func (d *doubts) targets() {
	named := func(g tgRecord, t target) (node, what string) {
		switch g.TargetType {
		case "lambda":
			arn := unversioned(t.ID)
			return ontology.NewID(ontology.LabelFunction, arn), "the function " + arn[strings.LastIndex(arn, ":")+1:]
		case "alb":
			name := ingestion.LoadBalancerNameFromARN(t.ID)
			return d.p.lbNode(t.ID, name), "the load balancer " + name
		case "ip":
			return "", ""
		}
		return d.p.vm(t.ID), "the instance " + t.ID
	}
	service := map[string]string{"lambda": "lambda", "instance": "ec2", "": "ec2"} // what runs a target of each type
	targets, run := map[string]string{}, map[string]string{}                       // what the load balancers lead to, as a note names it, and what runs it
	for _, lb := range d.b.view.LoadBalancers {
		for _, g := range lb.TargetGroups {
			for _, t := range g.Targets {
				node, what := named(g, t)
				targets[node], run[node] = what, service[g.TargetType]
			}
		}
	}
	// A function read as a data source says which role it has: where the plan defines that one,
	// all of it is known.
	said, defined := map[string]bool{}, d.defined()
	for arn, role := range d.b.fn.read {
		said[ontology.NewID(ontology.LabelFunction, arn)] = defined[ontology.NewID(ontology.LabelIAMRole, role)]
	}
	for _, e := range d.edges {
		who, ours := d.who[e.From]
		if e.Type != ontology.EdgeRoutesTo || !ours || d.who[e.To] != "" || d.gone[e.To] {
			continue
		}
		to, held := d.nodes[e.To]
		what, by := "", run[e.To]
		switch {
		case said[e.To]:
			continue
		case !held:
			what = targets[e.To]
		case to.Label == ontology.LabelFunction:
			what, by = "the function "+to.Name, "lambda"
		case to.Label == ontology.LabelLoadBalancer:
			if arn, _ := to.Properties[ontology.PropARN].(string); d.whole(arn) {
				continue
			}
			what = "the load balancer " + to.Name
		default:
			continue
		}
		x := doubt{of: e.From, kind: leadsKind, ref: e.To, node: e.To, aspect: ingestion.Reach,
			why: who + ": it leads to " + what + ", which is outside the plan, so what that one may do is not known", part: toAdmin(e.From, e.To)}
		if by != "" {
			x.runs = []string{by}
		}
		d.add(x)
	}

	// An address it leads to that no instance of the state has. With its network read live, it is
	// none of the account's.
	var hosts cloudnet.Hosts
	for _, sn := range d.b.view.Subnets {
		hosts.Subnet(sn.VpcID, sn.CidrBlock)
	}
	for _, inst := range d.b.view.Instances {
		hosts.Instance(inst.InstanceID, inst.VpcID, inst.PrivateIPAddress)
		if cloudnet.ClusterNode(tagMap(inst.Tags)) {
			continue // the others are its pods'
		}
		for _, ni := range inst.NetworkInterfaces {
			for _, a := range ni.PrivateIPAddresses {
				hosts.Other(inst.InstanceID, cmp.Or(ni.VpcID, inst.VpcID), a.PrivateIPAddress)
			}
		}
	}
	for _, lb := range d.b.net.LoadBalancers {
		node := d.p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName)
		for _, g := range lb.TargetGroups {
			read := d.w.network && d.p.wasRead(lb.LoadBalancerArn) && (g.VpcID == "" || IsPlaceholder(g.VpcID) || d.inLive[g.VpcID])
			for _, t := range g.Targets {
				if g.TargetType == "ip" && !read && len(hosts.At(g.VpcID, t.ID)) == 0 {
					d.add(doubt{of: node, kind: leadsKind, ref: "address " + t.ID, own: ingestion.Reach, part: toAdmin(node, "address "+t.ID), runs: []string{"ec2", "ecs-tasks"},
						why: d.who[node] + ": it leads to the address " + t.ID + ", which no instance the plan describes has, so what that one may do is not known"})
				}
			}
		}
	}

	forwarded := map[string]bool{} // target groups a load balancer of the view forwards to
	for _, lb := range d.b.view.LoadBalancers {
		for _, g := range lb.TargetGroups {
			forwarded[g.TargetGroupArn] = true
		}
	}
	for _, lb := range d.b.net.LoadBalancers {
		node := d.p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName)
		for _, g := range lb.TargetGroups {
			if IsPlaceholder(g.TargetGroupArn) || d.inLive[g.TargetGroupArn] {
				continue
			}
			// One the plan registers something in is described by that.
			why := d.w.elsewhere("target group", g.TargetGroupArn, "is forwarded to by "+lb.LoadBalancerName, "the plan does not describe its targets")
			if d.b.net.targetGroups[g.TargetGroupArn] {
				why = "target group " + g.TargetGroupArn + ", forwarded to by " + lb.LoadBalancerName + ", has no target in the plan, so whether another configuration registers one is not known"
			}
			d.add(doubt{of: node, kind: leadsKind, ref: g.TargetGroupArn, latent: d.b.net.described[g.TargetGroupArn], own: ingestion.Reach,
				why: why, part: toAdmin(node, g.TargetGroupArn)})
		}
		// Opened by the plan, or led to by what it opens, a load balancer there before it leads
		// wherever other configurations have it lead: to what is behind the listeners, rules and
		// targets they give it.
		if arn := lb.LoadBalancerArn; shared(arn, d.inLive) {
			d.add(doubt{of: node, kind: leadsKind, ref: "behind", node: node, aspect: ingestion.Reach, part: toAdmin(node, "behind "+arn),
				why: "load balancer " + lb.LoadBalancerName + ": the plan opens a way in to it, and what other configurations put behind it - a listener, a rule, a target - is not known"})
		}
	}
	fronted := map[[2]string]bool{}
	front := func(tg, node, begins, has string) {
		if tg == "" || IsPlaceholder(tg) || d.inLive[tg] || d.who[node] == "" || fronted[[2]string{tg, node}] {
			return
		}
		fronted[[2]string{tg, node}] = true
		say := func(what string) string {
			return d.w.elsewhere("target group", tg, what, "the load balancer that forwards to it is not in the plan")
		}
		d.add(doubt{of: node, kind: fromKind, ref: tg, latent: forwarded[tg], own: ingestion.Reach, why: say(begins), since: say(has),
			part: reachedBy(ontology.LabelLoadBalancer, tg, tg, ontology.EdgeRoutesTo, supposeProb, node)})
	}
	for _, svc := range d.b.net.ECSServices {
		for _, tg := range svc.TargetGroups {
			front(tg, ontology.NewID(ontology.LabelContainer, svc.ServiceArn), "gains target ECS service "+svc.ServiceName, "has target ECS service "+svc.ServiceName)
		}
	}
	groups := slices.Clone(d.b.net.looseGroups)
	for _, lb := range d.b.net.LoadBalancers {
		groups = append(groups, lb.TargetGroups...)
	}
	for _, g := range groups {
		for _, t := range g.Targets {
			node, _ := named(g, t)
			front(g.TargetGroupArn, node, "gains target "+t.ID, "has target "+t.ID)
		}
	}
	for _, f := range d.b.fn.Functions {
		for _, arn := range f.calledBy() {
			if strings.Contains(arn, ":targetgroup/") {
				what := "is let call function " + f.FunctionName
				front(arn, ontology.NewID(ontology.LabelFunction, f.FunctionArn), what, what)
			}
		}
	}
}

// unversioned is a function's ARN without the version or alias it may be named by.
func unversioned(arn string) string {
	if parts := strings.Split(arn, ":"); len(parts) > 7 {
		return strings.Join(parts[:7], ":")
	}
	return arn
}

// roles supposes that a role a workload holds, and the plan does not define, holds the
// account.
func (d *doubts) roles() {
	defined := d.defined()
	for _, e := range d.edges {
		who, ours := d.who[e.From]
		to := d.nodes[e.To]
		if e.Type != ontology.EdgeAssumes || !ours || defined[e.To] || d.gone[e.To] || to.Label != ontology.LabelIAMRole || d.nodes[e.From].Label == ontology.LabelIAMRole {
			continue
		}
		d.add(doubt{of: e.From, kind: leadsKind, ref: e.To, node: e.To, aspect: ingestion.Grants,
			why: who + ": the role it holds, " + to.Name + ", is defined outside the plan, so what it may do is not known", part: toAdmin(e.From, e.To)})
	}

	profiles := map[string]bool{}
	for _, pr := range d.b.view.InstanceProfiles {
		profiles[pr.Arn] = true
	}
	for _, inst := range d.b.view.Instances {
		node := d.p.vm(inst.InstanceID)
		if inst.IamInstanceProfile == nil || profiles[inst.IamInstanceProfile.Arn] || d.who[node] == "" {
			continue
		}
		arn := inst.IamInstanceProfile.Arn
		d.add(doubt{of: node, kind: leadsKind, ref: arn, own: ingestion.Reach, part: toAdmin(node, arn), runs: []string{"ec2"},
			why: d.who[node] + ": its instance profile " + arn[strings.LastIndex(arn, "/")+1:] + " is outside the plan, so the role it holds is not known"})
	}
	for inst, template := range d.b.net.unknownTemplate {
		node := d.p.vm(inst)
		d.add(doubt{of: node, kind: leadsKind, ref: template, own: ingestion.Reach, part: toAdmin(node, template), runs: []string{"ec2"},
			why: d.who[node] + ": the launch template " + template + " is outside the plan, so the instance profile it gives, and the role that holds, are not known"})
	}
	for _, t := range d.b.net.unknownTask {
		parts := strings.SplitN(t, "\x00", 3)
		if len(parts) < 3 || d.inLive[parts[1]] && !d.b.newTask[parts[1]] {
			continue // the account read live says which role the definition it runs gives it
		}
		node := ontology.NewID(ontology.LabelContainer, parts[1])
		d.add(doubt{of: node, kind: leadsKind, ref: parts[2], own: ingestion.Reach, part: toAdmin(node, parts[2]), runs: []string{"ecs-tasks"}, why: taskNote(parts[0], parts[2]),
			since: parts[0] + ": it runs the task definition " + parts[2] + ", which is outside the plan, so the role its tasks hold is not known"})
	}
	holds := map[string]string{} // ECS service -> the role its tasks hold
	for _, svc := range d.b.view.ECSServices {
		holds[svc.ServiceArn] = svc.TaskRoleArn
	}
	for _, t := range d.b.net.nextTask {
		if t.role.settled && (t.role.arn == "" || t.role.arn == holds[t.service]) {
			continue
		}
		node, role := ontology.NewID(ontology.LabelContainer, t.service), ontology.NewID(ontology.LabelIAMRole, t.role.arn)
		next := doubt{of: node, kind: leadsKind, ref: "next", part: toAdmin(node, "the next "+t.service),
			why: t.address + ": it stays on the task definition " + t.runs + " while the plan registers another revision, so the role its tasks hold once a deployment moves it is not known"}
		if t.role.settled {
			name := t.role.arn[strings.LastIndex(t.role.arn, "/")+1:]
			if !defined[role] { // which it is the plan says, and what it may do, who defines it
				d.add(doubt{of: node, kind: leadsKind, ref: "next\x00" + t.role.arn, node: role, aspect: ingestion.Grants, part: toAdmin(node, t.role.arn),
					why: t.address + ": the plan registers another revision of its task definition, whose role, " + name + ", is defined outside the plan, so what it may do is not known"})
			}
			next.part = ingestion.Part{Nodes: []ontology.Node{{ID: role, Label: ontology.LabelIAMRole, Name: name}},
				Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: node, To: role, ExploitProbability: supposeProb}}}
		}
		d.add(next)
	}
	for _, f := range d.b.fn.Functions {
		node := ontology.NewID(ontology.LabelFunction, f.FunctionArn)
		if d.b.partial[node] && f.Role == "" {
			d.add(doubt{of: node, kind: leadsKind, ref: node, node: node, aspect: ingestion.Reach, part: toAdmin(node, node), runs: []string{"lambda"},
				why: "function " + f.FunctionName + ": it is defined outside the plan, so the role it holds is not known"})
		}
	}
}

// defined are the nodes of the roles the plan defines.
func (d *doubts) defined() map[string]bool {
	out := map[string]bool{}
	for _, r := range d.b.iam.RoleDetailList {
		if r.managed {
			out[ontology.NewID(ontology.LabelIAMRole, r.Arn)] = true
		}
	}
	return out
}

// orphans supposes that a workload whose role is not known holds one the plan gives more: a
// role there before it, made for what runs such workloads, that nothing the plan describes
// gives to any.
func orphans(before, after *doubts) []ingestion.Supposition {
	made := map[string][]doubt{} // the AWS service that runs them -> the workloads whose role is not known
	for _, x := range after.out {
		for _, service := range x.runs {
			if !x.latent {
				made[service] = append(made[service], x)
			}
		}
	}
	if len(made) == 0 {
		return nil
	}
	type hop struct {
		typ      ontology.EdgeType
		from, to string
	}
	each := func(d *doubts, see func(hop, float64)) {
		for _, e := range d.edges {
			see(hop{e.Type, e.From, e.To}, e.ExploitProbability)
		}
		for _, x := range d.out {
			for _, e := range x.part.Edges {
				see(hop{e.Type, e.From, e.To}, e.ExploitProbability)
			}
		}
	}
	had, more, held := map[hop]float64{}, map[string]bool{}, map[string]bool{}
	takes := map[string][]string{} // a role -> what may take it
	each(before, func(h hop, p float64) { had[h] = max(had[h], p) })
	each(after, func(h hop, p float64) {
		more[h.from] = more[h.from] || p > had[h]
		if h.typ == ontology.EdgeAssumes {
			takes[h.to] = append(takes[h.to], h.from)
		}
	})
	// What a role is given, what may take that role is given too.
	for given := slices.Sorted(maps.Keys(more)); len(given) > 0; given = given[1:] {
		if !more[given[0]] {
			continue
		}
		for _, by := range takes[given[0]] {
			if !more[by] {
				more[by] = true
				given = append(given, by)
			}
		}
	}
	for arn := range after.b.net.taskRoles {
		held[arn] = true
	}
	worn := map[string]bool{} // the profiles an instance of the plan has, or a launch template gives
	for _, inst := range after.b.view.Instances {
		if inst.IamInstanceProfile != nil {
			worn[inst.IamInstanceProfile.Arn] = true
		}
	}
	for _, profile := range after.b.net.templates {
		worn[profile] = true
	}
	for _, pr := range after.b.view.InstanceProfiles {
		for _, r := range pr.Roles {
			held[r.Arn] = held[r.Arn] || worn[pr.Arn] || worn[pr.Arn[strings.LastIndex(pr.Arn, "/")+1:]]
		}
	}
	for _, f := range after.b.fn.Functions {
		held[f.Role] = true
	}
	for _, role := range after.b.fn.read {
		held[role] = true
	}
	there := map[string]bool{}
	trusted := map[string][]string{} // the services each role let in before the plan
	for _, r := range before.b.iam.RoleDetailList {
		there[r.Arn], trusted[r.Arn] = true, takenBy(r.AssumeRolePolicyDocument)
	}
	was := map[string]bool{} // what the state before the plan names too
	for _, x := range before.out {
		was[x.of+"\x00"+x.ref] = len(x.runs) > 0
	}
	var out []ingestion.Supposition
	joined := map[string]bool{}
	for _, r := range after.b.iam.RoleDetailList {
		node := ontology.NewID(ontology.LabelIAMRole, r.Arn)
		if !r.managed || !there[r.Arn] || held[r.Arn] {
			continue
		}
		for _, service := range takenBy(r.AssumeRolePolicyDocument) {
			lets := !slices.Contains(trusted[r.Arn], service) // from now on
			if len(made[service]) == 0 || !more[node] && !lets {
				continue
			}
			some := ontology.Node{ID: ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:outside-the-plan:role for "+service), Label: ontology.LabelIAMRole,
				Name: "a role for " + service + " (outside the plan)", Properties: map[string]any{"synthetic": true}}
			hop := func(from, to string, prob float64) ingestion.Part {
				return ingestion.Part{Nodes: []ontology.Node{some}, Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: from, To: to, ExploitProbability: prob}}}
			}
			why := "role " + r.RoleName + " is given more by the plan, and nothing the plan describes holds it, so who does is not known"
			if lets {
				why = "role " + r.RoleName + " lets in " + service + " from the plan on, and nothing the plan describes holds it, so who does is not known"
			}
			out = append(out, ingestion.Supposition{After: hop(some.ID, node, 1), Why: why})
			if joined[service] {
				continue
			}
			joined[service] = true
			for _, x := range made[service] {
				s := ingestion.Supposition{Why: x.why, Node: x.node, Of: x.aspect, After: hop(x.of, some.ID, supposeProb)}
				if was[x.of+"\x00"+x.ref] {
					s.Why = cmp.Or(x.since, x.why)
					if s.Node == "" {
						s.Node, s.Of = x.of, x.own
					}
				}
				out = append(out, s)
			}
		}
	}
	return out
}

// taskNote says that a service runs a task definition the plan does not hold.
func taskNote(service, definition string) string {
	return service + ": its task definition " + definition + " is outside the plan, so the role its tasks hold is not known"
}

// identity supposes, of the policies a role or a user is attached and the plan does not
// carry, that they allow everything a boundary and the denials it carries leave; of a
// permissions boundary it does not carry, that it caps nothing; and of a role defined
// elsewhere, or that trusts a principal defined elsewhere, that what the internet reaches
// can take it.
func (d *doubts) identity() error {
	carried := map[string]string{} // the policies the state carries, by ARN: what each says
	for _, pol := range d.b.iam.Policies {
		carried[pol.Arn] = fingerprint(pol)
	}
	uncapped, err := d.loosened(carried, false)
	if err != nil {
		return err
	}
	open, err := d.loosened(carried, true)
	if err != nil {
		return err
	}
	principal := func(node string, policies []attached, inlines []inline, boundary *boundaryRef) {
		// What caps it: its boundary, and what denies it something.
		beyond, caps := "", []string{}
		if boundary != nil {
			caps = append(caps, boundary.Arn, carried[boundary.Arn])
			if carried[boundary.Arn] == "" {
				beyond = underMark + boundary.Arn
			}
		}
		for _, pol := range inlines {
			caps = append(caps, fingerprint(pol))
		}
		for _, a := range policies {
			caps = append(caps, carried[a.PolicyArn])
		}
		caps = slices.DeleteFunc(caps, func(s string) bool { return strings.HasPrefix(s, "{") && !strings.Contains(s, "Deny") })
		under := strings.Join(slices.Sorted(slices.Values(caps)), "\x00")
		at := func(what string, prob float64) ingestion.Part {
			part := toAdmin(node, what)
			part.Edges[0].ExploitProbability = prob
			return part
		}
		for _, a := range policies {
			_, aws := awsManagedName(a.PolicyArn)
			if e, leaves := open[node]; carried[a.PolicyArn] == "" && !aws && leaves {
				d.add(doubt{of: node, kind: leadsKind, ref: a.PolicyArn + beyond, own: ingestion.Grants, under: under, part: at(a.PolicyArn+beyond, e),
					why: d.who[node] + ": the policy " + a.PolicyName + " attached to it is outside the plan, so what it allows is not known"})
			}
		}
		if e, ok := uncapped[node]; ok && beyond != "" {
			d.add(doubt{of: node, kind: leadsKind, ref: "boundary " + boundary.Arn, own: ingestion.Grants, under: under, part: at("boundary "+boundary.Arn, e),
				why: d.who[node] + ": its permissions boundary " + boundary.Arn[strings.LastIndex(boundary.Arn, "/")+1:] + " is outside the plan, so what it leaves it is not known"})
		}
	}
	principals := map[string]bool{}
	for _, r := range d.b.iam.RoleDetailList {
		principals[r.Arn] = r.managed
	}
	for _, u := range d.b.iam.UserDetailList {
		principals[u.Arn] = u.managed
	}
	for _, u := range d.b.iam.UserDetailList {
		principal(ontology.NewID(ontology.LabelUser, u.Arn), u.AttachedManagedPolicies, u.UserPolicyList, u.PermissionsBoundary)
	}
	for _, r := range d.b.iam.RoleDetailList {
		node := ontology.NewID(ontology.LabelIAMRole, r.Arn)
		principal(node, r.AttachedManagedPolicies, r.RolePolicyList, r.PermissionsBoundary)
		if !r.managed {
			d.add(doubt{of: node, kind: fromKind, ref: r.Arn, node: node, aspect: d.w.holders(),
				why:  d.w.elsewhere("role", r.RoleName, "is given more by the plan", "what the plan does not describe may hold it"),
				part: heldBy(principalNode(r.Arn), supposeProb, node)})
			continue
		}
		for _, arn := range principalsOf(r.AssumeRolePolicyDocument, "AWS") {
			if role := d.roleOfSession(arn); role != "" && role != r.Arn {
				d.session(arn, role, node, d.who[node]+": it trusts", ontology.EdgeAssumes, trustProb)
			}
		}
		for _, arn := range trusted(r.AssumeRolePolicyDocument) {
			if principals[arn] || d.gone[arn] {
				continue
			}
			// Where the estate holds that principal, it says what reaches it (trusts).
			d.add(doubt{of: node, kind: fromKind, ref: arn, node: principalNode(arn).ID, aspect: d.w.holders(),
				why:  d.who[node] + ": it trusts " + arn[strings.LastIndex(arn, ":")+1:] + ", which is defined outside the plan, so who can take it is not known",
				part: heldBy(principalNode(arn), trustProb, node)})
		}
	}
	return nil
}

// loosened is how likely each role and user would lead to the account were a permissions
// boundary the state does not hold to cap nothing: by what the policies it holds allow, less
// what it holds denies, or, with all, by those it does not hold too, each allowing everything.
// None would, where the state holds all of what is asked about.
func (d *doubts) loosened(carried map[string]string, all bool) (map[string]float64, error) {
	loose, any := d.b.iam, false
	loose.RoleDetailList, loose.UserDetailList, loose.Policies = slices.Clone(loose.RoleDetailList), slices.Clone(loose.UserDetailList), slices.Clone(loose.Policies)
	given := map[string]bool{}
	loosen := func(policies []attached, b **boundaryRef) {
		if *b != nil && carried[(*b).Arn] == "" {
			*b, any = nil, any || !all
		}
		for _, a := range policies {
			if _, aws := awsManagedName(a.PolicyArn); all && !aws && carried[a.PolicyArn] == "" && !given[a.PolicyArn] {
				given[a.PolicyArn], any = true, true
				loose.Policies = append(loose.Policies, iamPolicy{PolicyName: a.PolicyName, Arn: a.PolicyArn, DefaultVersionID: "v1",
					PolicyVersionList: []policyVersion{{Document: awsManaged["AdministratorAccess"], VersionID: "v1", IsDefaultVersion: true}}})
			}
		}
	}
	for i := range loose.RoleDetailList {
		loosen(loose.RoleDetailList[i].AttachedManagedPolicies, &loose.RoleDetailList[i].PermissionsBoundary)
	}
	for i := range loose.UserDetailList {
		loosen(loose.UserDetailList[i].AttachedManagedPolicies, &loose.UserDetailList[i].PermissionsBoundary)
	}
	if !any {
		return nil, nil
	}
	_, edges, err := d.read(iam.New(), loose)
	if err != nil {
		return nil, err
	}
	out := map[string]float64{}
	for _, e := range edges {
		if e.Type == ontology.EdgeCanEscalateTo && e.To == accountAdmin.ID {
			out[e.From] = max(out[e.From], e.ExploitProbability)
		}
	}
	return out, nil
}

// underMark is written after a policy nobody holds, before the permissions boundary nobody
// holds that caps it: without the one it may leave more, and with another.
const underMark = "\x00under "

// trustProb is what the identity feed gives a role's trust in a principal it names, and
// policyProb the bucket feed what a bucket's policy lets one do.
const (
	trustProb  = 0.8
	policyProb = 0.7
)

// principalNode is the node of a role or a user, by its ARN.
func principalNode(arn string) ontology.Node {
	label := ontology.LabelIAMRole
	if strings.Contains(arn, ":user/") {
		label = ontology.LabelUser
	}
	return ontology.Node{ID: ontology.NewID(label, arn), Label: label, Name: roleName(arn)}
}

// trusts draws who may take each role the plan manages, of the principals its trust policy
// names and the plan does not hold: the identity feed draws only what is in the same feed,
// and the estate may know what reaches that one.
func (b bundles) trusts() []ontology.Event {
	held := map[string]bool{}
	for _, r := range b.iam.RoleDetailList {
		held[r.Arn] = true
	}
	for _, u := range b.iam.UserDetailList {
		held[u.Arn] = true
	}
	ev := ontology.Event{Source: "iam", Kind: ontology.KindRelationship, ObservedAt: time.Now().UTC()}
	for _, r := range b.iam.RoleDetailList {
		if !r.managed {
			continue
		}
		for _, arn := range trusted(r.AssumeRolePolicyDocument) {
			if held[arn] {
				continue
			}
			who := principalNode(arn)
			ev.Nodes = append(ev.Nodes, who)
			ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeAssumes, From: who.ID, To: ontology.NewID(ontology.LabelIAMRole, r.Arn), ExploitProbability: trustProb})
		}
	}
	if len(ev.Edges) == 0 {
		return nil
	}
	return []ontology.Event{ev}
}

// runs draws the role of each function another configuration defines and this one reads as a
// data source: the function feed draws only what is in it.
func (b bundles) runs() []ontology.Event {
	ev := ontology.Event{Source: "lambda", Kind: ontology.KindRelationship, ObservedAt: time.Now().UTC()}
	for _, arn := range slices.Sorted(maps.Keys(b.fn.read)) {
		role := b.fn.read[arn]
		if role == "" || slices.ContainsFunc(b.fn.Functions, func(f lambdaFunction) bool { return f.FunctionArn == arn }) {
			continue
		}
		fn, to := ontology.NewID(ontology.LabelFunction, arn), ontology.NewID(ontology.LabelIAMRole, role)
		ev.Nodes = append(ev.Nodes, ontology.Node{ID: fn, Label: ontology.LabelFunction, Name: arn[strings.LastIndex(arn, ":")+1:], Properties: map[string]any{ontology.PropARN: arn}},
			ontology.Node{ID: to, Label: ontology.LabelIAMRole, Name: roleName(role), Properties: map[string]any{ontology.PropARN: role}})
		ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeAssumes, From: fn, To: to, ExploitProbability: supposeProb})
	}
	if len(ev.Edges) == 0 {
		return nil
	}
	return []ontology.Event{ev}
}

// buckets supposes, of a bucket the plan opens to everyone or to whom its policy names, and
// does not define, that it holds what matters; and of a role or a user such a policy names
// and the plan does not hold, that what the internet reaches can take it.
func (d *doubts) buckets() {
	held := map[string]bool{}
	for _, r := range d.b.iam.RoleDetailList {
		held[ontology.NewID(ontology.LabelIAMRole, r.Arn)] = true
	}
	for _, u := range d.b.iam.UserDetailList {
		held[ontology.NewID(ontology.LabelUser, u.Arn)] = true
	}
	kinds := map[ontology.Label]string{ontology.LabelIAMRole: "role ", ontology.LabelUser: "user "}
	lets, into := map[string][]string{}, map[string][]string{}
	for _, e := range d.edges {
		who, bucket := d.nodes[e.From], d.nodes[e.To]
		if e.Type != ontology.EdgeHasPermission || bucket.Label != ontology.LabelBucket {
			continue
		}
		lets[e.To] = append(lets[e.To], kinds[who.Label]+who.Name)
		if !held[e.From] {
			into[e.From] = append(into[e.From], bucket.Name)
		}
	}
	for _, l := range d.b.s3.sessions() {
		id := ontology.NewID(ontology.LabelBucket, l.bucket)
		lets[id] = append(lets[id], "the role session "+sessionName(l.session))
		d.session(l.session, d.roleOfSession(l.session), id, "bucket "+l.bucket+": its policy lets in", ontology.EdgeHasPermission, policyProb)
	}
	for id := range d.b.partial {
		n, to := d.nodes[id], "everyone"
		if n.Label != ontology.LabelBucket {
			continue
		}
		if d.closed(id) {
			if to = strings.Join(slices.Sorted(slices.Values(lets[id])), ", "); to == "" {
				continue
			}
		}
		d.add(doubt{of: id, kind: keptKind, ref: id, node: id, aspect: ingestion.Content,
			why: d.w.elsewhere("bucket", n.Name, "is opened to "+to, "the plan does not define it, so what it holds is not known"), part: keeps(n)})
	}
	for id, names := range into {
		if d.gone[id] {
			continue
		}
		n, what := d.nodes[id], "is let into the bucket "+strings.Join(slices.Sorted(slices.Values(names)), ", ")
		why := d.w.elsewhere("role", n.Name, what, "what the plan does not describe may hold it")
		if n.Label == ontology.LabelUser {
			why = d.w.elsewhere("user", n.Name, what, "who uses it is not known")
		}
		d.add(doubt{of: id, kind: fromKind, ref: "bucket", node: id, aspect: d.w.holders(), why: why,
			part: heldBy(n, supposeProb, id)})
	}
}

// roleOfSession is the role a session is of, by ARN, with the path that a session's ARN leaves
// out: as the state has it, or else the account read live or the plan's own texts. "" is for
// what is no session.
func (d *doubts) roleOfSession(arn string) string {
	role := ingestion.RoleOfSession(arn)
	if role == "" {
		return ""
	}
	if d.byName == nil {
		d.byName = map[string]string{}
		for _, r := range d.b.iam.RoleDetailList {
			d.byName[ingestion.WithoutPath(r.Arn)] = r.Arn
		}
	}
	if held := d.byName[role]; held != "" {
		return held
	}
	if full := d.p.inFull("role", roleName(role)); ingestion.WithoutPath(full) == role {
		return full
	}
	return role
}

// session supposes that whoever gets to a role gets the one session of it that a policy lets
// in to an asset, which only its name tells from the role's others, and nothing says who goes
// by it; and of a role the state does not hold, that something the internet reaches holds it.
// lets begins the note: what lets the session in.
func (d *doubts) session(arn, role, to, lets string, hop ontology.EdgeType, prob float64) {
	if d.gone[role] {
		return
	}
	held, who := d.byName[ingestion.WithoutPath(role)] != "", "who can take that is not known"
	if held {
		who = goesBy // what holds the role is known, and not the name it takes it by
	}
	why := lets + " the role session " + sessionName(arn) + ", and " + who
	from := principalNode(role)
	d.add(doubt{of: to, kind: heldKind, ref: arn, by: arn, why: why, part: ingestion.Part{Nodes: []ontology.Node{from},
		Edges: []ontology.Edge{{Type: hop, From: from.ID, To: to, ExploitProbability: prob}}}})
	if held {
		return
	}
	// Where the estate holds the role, it says what reaches it.
	holder := doubt{of: from.ID, kind: fromKind, ref: "session", node: from.ID, aspect: d.w.holders(), why: why,
		since: "role " + from.Name + " is defined outside the plan, so who can take it is not known", part: heldBy(from, supposeProb, from.ID)}
	if !slices.ContainsFunc(d.out, func(x doubt) bool { return x.of == holder.of && x.kind == holder.kind && x.ref == holder.ref }) {
		d.add(holder)
	}
}

const goesBy = "who goes by that name is not known"

// sessionName is what tells a session from all others of its account: its role, and its name.
func sessionName(arn string) string {
	_, name, _ := strings.Cut(arn, ":assumed-role/")
	return name
}

// trusted are the roles and users a trust policy lets in by name.
func trusted(doc any) []string {
	return slices.DeleteFunc(principalsOf(doc, "AWS"), func(arn string) bool {
		return !strings.HasPrefix(arn, "arn:") || !strings.Contains(arn, ":role/") && !strings.Contains(arn, ":user/")
	})
}

// takenBy are the AWS services a trust policy lets in, by the first part of their names:
// ec2, ecs-tasks, lambda.
func takenBy(doc any) []string {
	var out []string
	for _, name := range principalsOf(doc, "Service") {
		service, _, _ := strings.Cut(name, ".")
		out = append(out, service)
	}
	return dedupe(out)
}

// principalsOf are those of one kind a trust policy lets in by name.
func principalsOf(doc any, kind string) []string {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	var d struct {
		Statement oneOrMany[struct {
			Effect    string
			Principal json.RawMessage
		}]
	}
	if json.Unmarshal(raw, &d) != nil {
		return nil
	}
	var out []string
	for _, st := range d.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		var by map[string]oneOrMany[string]
		if json.Unmarshal(st.Principal, &by) != nil {
			continue // "*", or not one AWS reads
		}
		out = append(out, by[kind]...)
	}
	return dedupe(out)
}

// oneOrMany is a JSON value a policy writes alone or in a list.
type oneOrMany[T any] []T

func (l *oneOrMany[T]) UnmarshalJSON(raw []byte) error {
	var many []T
	if json.Unmarshal(raw, &many) == nil {
		*l = many
		return nil
	}
	var one T
	if err := json.Unmarshal(raw, &one); err != nil {
		return err
	}
	*l = oneOrMany[T]{one}
	return nil
}

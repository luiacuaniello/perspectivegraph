package impact

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

var (
	open = map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}
	shut = map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false}
)

// judge evaluates a change that itself says nothing, but for what it supposes.
func judge(t *testing.T, in Input) Result {
	t.Helper()
	in.Slug, in.SHA = slug, sha
	if in.Change == nil {
		in.Change = []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node("vpc", ontology.LabelVPC, stamp)}}}
	}
	res, err := Evaluate(context.Background(), in)
	must(t, err)
	return res
}

// What a change names and nobody describes is judged at the most it could be: a route that
// opens only then is listed, whichever end or step of it is supposed, and never counted.
func TestARouteThatRestsOnASuppositionIsListedAndNeverCounted(t *testing.T) {
	// web is reached by nothing, and may do nothing: either end of a route is missing.
	reached := graph.Snapshot{Nodes: []ontology.Node{node("web", ontology.LabelContainer, open), node("role", ontology.LabelIAMRole, nil)}}
	leads := graph.Snapshot{Nodes: []ontology.Node{node("web", ontology.LabelContainer, shut), node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})},
		Edges: []ontology.Edge{edge("web", "admin", ontology.EdgeAssumes, 0.9)}}
	jewel := ingestion.Part{Nodes: []ontology.Node{node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})}, Edges: []ontology.Edge{edge("web", "admin", ontology.EdgeAssumes, 0.9)}}
	exposed := ingestion.Part{Nodes: []ontology.Node{node("web", ontology.LabelContainer, open)}}
	joined := func(prob float64) graph.Snapshot {
		return graph.Snapshot{Nodes: append(slices.Clone(reached.Nodes), jewel.Nodes...), Edges: []ontology.Edge{edge("web", "admin", ontology.EdgeAssumes, prob)}}
	}
	faint, likely := joined(0.1), joined(0.9)
	const why = "its group is defined elsewhere"

	for _, c := range []struct {
		name     string
		base     graph.Snapshot
		supposed []ingestion.Supposition
		replaced map[string]string
		outside  []string
		want     []string
	}{
		{name: "an edge the change may open", base: reached, supposed: []ingestion.Supposition{{Why: why, After: jewel}}, want: []string{why}},
		{name: "an asset the internet may get to", base: leads, supposed: []ingestion.Supposition{{Why: why, After: exposed}}, want: []string{why}},
		{name: "an asset it got to before, for all anybody knows", base: leads, supposed: []ingestion.Supposition{{Why: why, Before: exposed, After: exposed}}},
		{name: "one that is on no route", base: leads, supposed: []ingestion.Supposition{{Why: why, After: ingestion.Part{Nodes: []ontology.Node{node("db", ontology.LabelDatabase, open)}}}}},
		{name: "said once, though two rest on it", base: leads, supposed: []ingestion.Supposition{{Why: why, After: exposed}, {Why: why, After: exposed}}, want: []string{why}},
		{name: "said already by the report", base: leads, supposed: []ingestion.Supposition{{Why: why, After: exposed}}, outside: []string{why}, want: []string{why}},
		{name: "a hop the graph has as unlikely, which the change may make likely", base: faint, supposed: []ingestion.Supposition{{Why: why, After: jewel}}, want: []string{why}},
		{name: "one the graph has as likely", base: likely, supposed: []ingestion.Supposition{{Why: why, After: jewel}}},
		{name: "an edge between assets neither of which is there", base: leads, supposed: []ingestion.Supposition{{Why: why, After: ingestion.Part{Edges: []ontology.Edge{edge("a", "b", ontology.EdgeRoutesTo, 0.9)}}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := judge(t, Input{Base: c.base, Supposed: c.supposed, Replaced: c.replaced, Outside: c.outside})
			if len(res.Blocking) != 0 {
				t.Errorf("counted: %+v", res.Blocking)
			}
			if !slices.Equal(res.Outside, c.want) || (res.Incomplete != "") != (len(c.want) > 0) {
				t.Errorf("outside %q, incomplete %q: want %q", res.Outside, res.Incomplete, c.want)
			}
		})
	}
}

// The estate settles a supposition by describing what it is about, as closed or as open: a
// record that does not say it settles nothing.
func TestTheEstateSettlesASupposition(t *testing.T) {
	const role = "role"
	grant := []ingestion.Supposition{{Why: "what the role may do is not in the plan", Node: role, Of: ingestion.Grants,
		After: ingestion.Part{Nodes: []ontology.Node{node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})}, Edges: []ontology.Edge{edge(role, "admin", ontology.EdgeCanEscalateTo, 0.9)}}}}
	reach := []ingestion.Supposition{{Why: "its subnet is not in the plan", Node: "web", Of: ingestion.Reach, After: ingestion.Part{Nodes: []ontology.Node{node("web", ontology.LabelContainer, open)}}}}
	bucket := []ingestion.Supposition{{Why: "its policy is not in the plan", Node: "ledger", Of: ingestion.Unblocked,
		After: ingestion.Part{Nodes: []ontology.Node{node("ledger", ontology.LabelBucket, map[string]any{ontology.PropNetworkExposed: true, ontology.PropPublicAccess: true})}}}}
	named := map[string]any{ontology.PropARN: "arn:aws:iam::111122223333:role/role", ontology.PropAccount: "111122223333"}
	read := map[string]any{ontology.PropARN: named[ontology.PropARN], ontology.PropAccount: named[ontology.PropAccount], ontology.PropPoliciesRead: true}
	jewel := func(props map[string]any) map[string]any {
		out := map[string]any{ontology.PropCrownJewel: true}
		for k, v := range props {
			out[k] = v
		}
		return out
	}
	assumes := []ontology.Edge{edge("web", role, ontology.EdgeAssumes, 0.9)}
	for _, c := range []struct {
		name     string
		nodes    []ontology.Node
		edges    []ontology.Edge
		supposed []ingestion.Supposition
		listed   bool
	}{
		{name: "a role the account's own feed describes", supposed: grant, edges: assumes, nodes: []ontology.Node{node("web", ontology.LabelContainer, open), node(role, ontology.LabelIAMRole, read)}},
		// As a listing of the account's roles gives it, or two feeds that run something as it.
		{name: "a role only named", supposed: grant, edges: assumes, listed: true, nodes: []ontology.Node{node("web", ontology.LabelContainer, open), node(role, ontology.LabelIAMRole, named)}},
		{name: "a workload the graph says is closed", supposed: reach, edges: []ontology.Edge{edge("web", "admin", ontology.EdgeAssumes, 0.9)},
			nodes: []ontology.Node{node("web", ontology.LabelContainer, shut), node("admin", ontology.LabelIAMRole, jewel(nil))}},
		{name: "a workload whose exposure the graph does not say", supposed: reach, edges: []ontology.Edge{edge("web", "admin", ontology.EdgeAssumes, 0.9)}, listed: true,
			nodes: []ontology.Node{node("web", ontology.LabelContainer, map[string]any{"image": "app:1.0"}), node("admin", ontology.LabelIAMRole, jewel(nil))}},
		{name: "a bucket private with nothing blocking it", supposed: bucket, nodes: []ontology.Node{node("ledger", ontology.LabelBucket, jewel(map[string]any{ontology.PropNetworkExposed: false, "public_blocked_by": ""}))}},
		{name: "a bucket private for a block alone", supposed: bucket, listed: true,
			nodes: []ontology.Node{node("ledger", ontology.LabelBucket, jewel(map[string]any{ontology.PropNetworkExposed: false, "public_blocked_by": "bucket"}))}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := judge(t, Input{Base: graph.Snapshot{Nodes: c.nodes, Edges: c.edges}, Supposed: c.supposed})
			if len(res.Blocking) != 0 || (len(res.Outside) == 1) != c.listed || (res.Incomplete != "") != c.listed {
				t.Errorf("blocking %d, outside %q: listed, want %v", len(res.Blocking), res.Outside, c.listed)
			}
		})
	}
}

// An asset made anew is the one it takes the place of: what nobody described of the old one
// is no news of the new one, and what is new of it is.
func TestAnAssetMadeAnewIsTheOneItReplaces(t *testing.T) {
	// The old instance leads to the role, reached through a group nobody describes; the
	// change makes it anew.
	base := graph.Snapshot{Nodes: []ontology.Node{node("old", ontology.LabelVirtualMachine, shut), node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})},
		Edges: []ontology.Edge{edge("old", "admin", ontology.EdgeAssumes, 0.9)}}
	change := []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node("new", ontology.LabelVirtualMachine, shut), node("vpc", ontology.LabelVPC, stamp)},
		Edges: []ontology.Edge{edge("new", "admin", ontology.EdgeAssumes, 0.9)}}}
	reached := func(id string) ingestion.Part {
		return ingestion.Part{Nodes: []ontology.Node{node(id, ontology.LabelVirtualMachine, open)}}
	}
	same := []ingestion.Supposition{{Why: "its group is not in the plan", Before: reached("old"), After: reached("new")}}
	begun := []ingestion.Supposition{{Why: "its new group is not in the plan", After: reached("new")}}
	for _, c := range []struct {
		name     string
		supposed []ingestion.Supposition
		replaced map[string]string
		want     int
	}{
		{"in the same group", same, map[string]string{"new": "old"}, 0},
		{"in the same group, and not the one it replaces", same, nil, 1},
		{"in another group", begun, map[string]string{"new": "old"}, 1},
	} {
		if res := judge(t, Input{Base: base, Change: change, Supposed: c.supposed, Replaced: c.replaced}); len(res.Blocking) != 0 || len(res.Outside) != c.want {
			t.Errorf("%s: blocking %d, outside %q: want %d listed", c.name, len(res.Blocking), res.Outside, c.want)
		}
	}
}

// Another replica of a workload is no more news than the one it takes the place of: neither a
// link to something nobody describes, which the estate's replica has too, nor a guess about
// a route that is counted already.
func TestAnotherReplicaIsNoNewsOfWhatIsSupposed(t *testing.T) {
	const old, next, role = "Container:web-1", "Container:web-2", "IAM_Role:shared"
	admin := node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})
	dump := func(nodes []ontology.Node, edges ...ontology.Edge) []ontology.Event {
		return []ontology.Event{{Source: "k8s", Kind: ontology.KindAsset, Nodes: append(nodes, node("vpc", ontology.LabelVPC, stamp)), Edges: edges}}
	}
	hidden := edge(old, role, ontology.EdgeAssumes, 0.9)
	rollout := dump([]ontology.Node{replica(next, nil)}, edge(next, role, ontology.EdgeAssumes, 0.9))

	res := judge(t, Input{Base: graph.Snapshot{Nodes: []ontology.Node{replica(old, nil)}}, BasePending: []ontology.Edge{hidden}, Change: rollout})
	if len(res.Undescribed) != 0 || res.Incomplete != "" {
		t.Errorf("the next replica of a workload with a role nobody describes: %q, want nothing listed", res.Incomplete)
	}
	if res = judge(t, Input{Base: graph.Snapshot{Nodes: []ontology.Node{replica(old, nil)}}, Change: rollout}); len(res.Undescribed) != 1 {
		t.Errorf("a role that no replica had before: %q, want it listed", res.Incomplete)
	}

	guess := []ingestion.Supposition{{Why: "its policy is not in the report", After: ingestion.Part{Edges: []ontology.Edge{edge(next, "admin", ontology.EdgeAssumes, 0.9)}}}}
	opened := dump([]ontology.Node{replica(old, nil), replica(next, nil), admin}, edge(old, "admin", ontology.EdgeAssumes, 0.5))
	if res = judge(t, Input{Change: opened, Supposed: guess}); len(res.Blocking) != 1 || res.Incomplete != "" {
		t.Errorf("a guess about a route that is counted: %d blocking, %q, want the one route and nothing listed", len(res.Blocking), res.Incomplete)
	}
}

// A link to an asset no feed describes may hide where a route goes on, or comes from: the
// answer is not clean where the change is what makes it matter, and says which link it is, as
// far as whoever sent the change knows its other end.
func TestALinkToAnAssetNothingDescribesIsListed(t *testing.T) {
	const container, role, front = "Container:web", "IAM_Role:shared", "LoadBalancer:edge"
	nodes := func(props map[string]any) graph.Snapshot {
		return graph.Snapshot{Nodes: []ontology.Node{node(container, ontology.LabelContainer, props), node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})}}
	}
	assumes := []ontology.Edge{edge(container, role, ontology.EdgeAssumes, 0.9)}
	routed := []ontology.Edge{edge(front, container, ontology.EdgeRoutesTo, 0.9)}
	change := func(nodes []ontology.Node, edges ...ontology.Edge) []ontology.Event {
		return []ontology.Event{{Source: "k8s", Kind: ontology.KindAsset, Nodes: append(nodes, node("vpc", ontology.LabelVPC, stamp)), Edges: edges}}
	}
	web := node(container, ontology.LabelContainer, open)
	web.Name = "shop/web"
	opens := change([]ontology.Node{web})
	// Another asset the change puts in front of the workload, which it does not describe.
	fronted := change([]ontology.Node{node("lb", ontology.LabelLoadBalancer, open)}, edge("lb", container, ontology.EdgeRoutesTo, 0.9))
	const does, gets = " leads to, so what it may do is not known", ", so who gets to it is not known"
	for _, c := range []struct {
		name   string
		base   graph.Snapshot
		links  []ontology.Edge
		change []ontology.Event
		want   string
	}{
		{"a workload the change opens, whose role nothing describes", nodes(shut), assumes, opens, "the role that workload shop/web" + does},
		{"one it opens from in front, and does not describe", nodes(shut), assumes, fronted, "the role that some workload of the graph" + does},
		{"one open before the change", nodes(open), assumes, opens, ""},
		{"an open one the change gives such a role", nodes(open), nil, change([]ontology.Node{web}, assumes...), "the role that workload shop/web" + does},
		{"one the change leaves closed", nodes(shut), assumes, nil, ""},
		{"an image that waits for its scan", nodes(shut), []ontology.Edge{edge(container, "Image:app", ontology.EdgeHosts, 0.9)}, opens, ""},
		{"a workload given the account, behind what nothing describes", nodes(shut), routed,
			change([]ontology.Node{{ID: container, Label: ontology.LabelContainer, Name: "shop/web", Properties: shut}}, edge(container, "admin", ontology.EdgeAssumes, 0.9)),
			"the load balancer that leads to workload shop/web" + gets},
	} {
		res := judge(t, Input{Base: c.base, BasePending: c.links, Change: c.change})
		reason, listed := "", 0
		if c.want != "" {
			reason, listed = "described by no feed - "+c.want, 1
		}
		if len(res.Blocking) != 0 || len(res.Outside) != 0 || len(res.Undescribed) != listed || res.Incomplete != reason {
			t.Errorf("%s: blocking %d, outside %q, incomplete %q: want %q", c.name, len(res.Blocking), res.Outside, res.Incomplete, reason)
		}
	}
}

// Of an asset the change itself says that nobody describes, what is supposed of it is listed,
// and not the link that leads to it, or from it, as well: that would say the same thing twice,
// the second time as the graph's fault.
func TestALinkToWhatTheChangeSaysNobodyDescribesIsNotListedToo(t *testing.T) {
	const container, role, front = "Container:web", "IAM_Role:shared", "LoadBalancer:edge"
	admin := node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})
	web := func(props map[string]any, edges ...ontology.Edge) []ontology.Event {
		return []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node(container, ontology.LabelContainer, props), node("vpc", ontology.LabelVPC, stamp)}, Edges: edges}}
	}
	base := graph.Snapshot{Nodes: []ontology.Node{node(container, ontology.LabelContainer, shut), admin}}
	for _, c := range []struct {
		name   string
		link   ontology.Edge
		change []ontology.Event
		of     ingestion.Supposition
	}{
		{"its role", edge(container, role, ontology.EdgeAssumes, 0.9), web(open),
			ingestion.Supposition{Why: "role shared: it is defined outside the plan", Node: role, Of: ingestion.Grants, Before: grants(role), After: grants(role)}},
		{"what is in front of it", edge(front, container, ontology.EdgeRoutesTo, 0.9), web(shut, edge(container, "admin", ontology.EdgeAssumes, 0.9)),
			ingestion.Supposition{Why: "load balancer edge: it is defined outside the plan", Node: front, Of: ingestion.Reach, Before: opens(front, container), After: opens(front, container)}},
	} {
		res := judge(t, Input{Base: base, BasePending: []ontology.Edge{c.link}, Change: c.change, Supposed: []ingestion.Supposition{c.of}})
		if len(res.Blocking) != 0 || !slices.Equal(res.Outside, []string{c.of.Why}) || len(res.Undescribed) != 0 || res.Waiting != 0 {
			t.Errorf("%s: blocking %d, outside %q, described by no feed %q, waiting %d: want %q alone", c.name, len(res.Blocking), res.Outside, res.Undescribed, res.Waiting, c.of.Why)
		}
	}
}

// grants supposes that whoever takes a role holds the account.
func grants(role string) ingestion.Part {
	return ingestion.Part{Nodes: []ontology.Node{node(role, ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})},
		Edges: []ontology.Edge{edge("Container:web", role, ontology.EdgeAssumes, 0.9)}}
}

// opens supposes that the internet gets to an asset, and by it to another.
func opens(front, to string) ingestion.Part {
	return ingestion.Part{Nodes: []ontology.Node{node(front, ontology.LabelLoadBalancer, open)}, Edges: []ontology.Edge{edge(front, to, ontology.EdgeRoutesTo, 0.9)}}
}

// What an asset had for a fact is not opened by one more thing supposed of it: an administrator
// gets nothing by a policy nobody describes, and an API that is open already nothing by one more
// route. Where it had it not, or by another thing supposed of it alone, it is news.
func TestOneMoreThingSupposedOfAnAssetOpensNothingItHadAlready(t *testing.T) {
	const why = "its policy is defined elsewhere"
	account := node("account", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})
	graphOf := func(web map[string]any, edges ...ontology.Edge) graph.Snapshot {
		return graph.Snapshot{Nodes: []ontology.Node{node("web", ontology.LabelAPI, web), node("role", ontology.LabelIAMRole, nil), account},
			Edges: append([]ontology.Edge{edge("web", "role", ontology.EdgeAssumes, 0.9)}, edges...)}
	}
	admin := edge("role", "account", ontology.EdgeCanEscalateTo, 0.9)
	// The account as a policy may give it, and the API as a route of it may serve it.
	policy := func(what string) ingestion.Part {
		id := ingestion.Apart("account", what)
		return ingestion.Part{Nodes: []ontology.Node{node(id, ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true})}, Edges: []ontology.Edge{edge("role", id, ontology.EdgeCanEscalateTo, 0.9)}}
	}
	route := func(what string) ingestion.Part {
		id := ingestion.Apart("web", what)
		return ingestion.Part{Nodes: []ontology.Node{node(id, ontology.LabelAPI, open)}, Edges: []ontology.Edge{edge(id, "role", ontology.EdgeAssumes, 0.9)}}
	}
	for _, c := range []struct {
		name          string
		base          graph.Snapshot
		before, after ingestion.Part
		want          int
	}{
		{"a policy on an administrator", graphOf(open, admin), ingestion.Part{}, policy("policy b"), 0},
		{"a policy on a role that may do nothing", graphOf(open), ingestion.Part{}, policy("policy b"), 1},
		{"the same policy as before", graphOf(open), policy("policy b"), policy("policy b"), 0},
		{"a policy where another was", graphOf(open), policy("policy a"), policy("policy b"), 1},
		{"a route of an API that is open", graphOf(open, admin), ingestion.Part{}, route("GET /orders"), 0},
		{"a route of one that is closed", graphOf(shut, admin), ingestion.Part{}, route("GET /orders"), 1},
		{"a route where another was", graphOf(shut, admin), route("GET /"), route("GET /orders"), 1},
	} {
		if res := judge(t, Input{Base: c.base, Supposed: []ingestion.Supposition{{Why: why, Before: c.before, After: c.after}}}); len(res.Blocking) != 0 || len(res.Outside) != c.want {
			t.Errorf("%s: blocking %d, outside %q: want %d listed", c.name, len(res.Blocking), res.Outside, c.want)
		}
	}
}

// A way in for one session of a role, there before the change, is no news of a way in for
// another: each is judged by itself. Whoever has one may go on to another role's, so those are
// put in beside it.
func TestASessionIsJudgedByItself(t *testing.T) {
	const of = "arn:aws:sts::111122223333:assumed-role/"
	base := graph.Snapshot{Nodes: []ontology.Node{node("web", ontology.LabelVirtualMachine, open), node("ci", ontology.LabelIAMRole, nil), node("ops", ontology.LabelIAMRole, nil), node("deploy", ontology.LabelIAMRole, nil),
		node("admin", ontology.LabelIAMRole, map[string]any{ontology.PropCrownJewel: true}), node("bucket", ontology.LabelBucket, map[string]any{ontology.PropCrownJewel: true})},
		Edges: []ontology.Edge{edge("ci", "admin", ontology.EdgeCanEscalateTo, 0.9)}}
	hop := func(from, to string) ingestion.Part {
		return ingestion.Part{Edges: []ontology.Edge{edge(from, to, ontology.EdgeAssumes, 0.9)}}
	}
	let := func(why, session string, before, after ingestion.Part) ingestion.Supposition {
		return ingestion.Supposition{Why: why, By: of + session, Before: before, After: after}
	}
	var none ingestion.Part
	// The change makes ops an administrator.
	promoted := []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node("ops", ontology.LabelIAMRole, stamp)},
		Edges: []ontology.Edge{edge("ops", "admin", ontology.EdgeCanEscalateTo, 0.9)}}}
	alice, bob := let("ci lets in alice", "web/alice", hop("web", "ci"), hop("web", "ci")), let("ops lets in bob", "web/bob", hop("web", "ops"), hop("web", "ops"))
	var many, ofMany []ingestion.Supposition
	for i := range 3 * maxApart {
		many = append(many, let("", fmt.Sprint("web/b", i), hop("web", "elsewhere"), hop("web", "elsewhere")))
		ofMany = append(ofMany, let("", fmt.Sprint("r", i/2, "/", i), hop("web", "elsewhere"), hop("web", "elsewhere")))
	}
	// The bucket lets in a session of web's own role, and one of ops, all along.
	own, next := let("the bucket lets in alice", "web/alice", hop("web", "bucket"), hop("web", "bucket")), let("the bucket lets in nightly", "ops/nightly", hop("ops", "bucket"), hop("ops", "bucket"))
	toOps := let("ops lets in bob", "web/bob", none, hop("web", "ops"))
	// The change lets all of web take ops.
	given := []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node("ops", ontology.LabelIAMRole, stamp)}, Edges: hop("web", "ops").Edges}}
	third := let("the bucket lets in weekly", "deploy/weekly", hop("deploy", "bucket"), hop("deploy", "bucket"))
	for _, c := range []struct {
		name     string
		change   []ontology.Event
		supposed []ingestion.Supposition
		want     []string
	}{
		{name: "one that led there all along, and nothing else", supposed: []ingestion.Supposition{alice}},
		{name: "one let in to what the change opens, beside another that led there", change: promoted, supposed: []ingestion.Supposition{alice, bob}, want: []string{"ops lets in bob"}},
		{name: "the same one, that led there already", change: promoted, supposed: []ingestion.Supposition{alice, let("ops lets in alice", "web/alice", hop("web", "ops"), hop("web", "ops"))}},
		{name: "another comes to be let in where one was", supposed: []ingestion.Supposition{alice, let("ci lets in bob", "web/bob", none, hop("web", "ci"))}, want: []string{"ci lets in bob"}},
		{name: "or takes its place", supposed: []ingestion.Supposition{let("", "web/alice", hop("web", "ci"), none), let("ci lets in bob", "web/bob", none, hop("web", "ci"))}, want: []string{"ci lets in bob"}},
		{name: "one leads on to the next", supposed: []ingestion.Supposition{let("ops lets in bob", "web/bob", hop("web", "ops"), hop("web", "ops")), let("ci lets in nightly", "ops/nightly", none, hop("ops", "ci"))},
			want: []string{"ops lets in bob", "ci lets in nightly"}},
		{name: "one leads on to the next, where another led there already", supposed: []ingestion.Supposition{own, next, toOps}, want: []string{"ops lets in bob", "the bucket lets in nightly"}},
		{name: "one leads on to the next, where it led there already", supposed: []ingestion.Supposition{let("the bucket lets in bob", "web/bob", hop("web", "bucket"), hop("web", "bucket")), next, toOps}},
		{name: "one of many", change: promoted, supposed: append(slices.Clone(many), alice, bob), want: []string{"ops lets in bob"}},
		{name: "two lead on to the next, where one led there already", change: given, supposed: []ingestion.Supposition{own, let("deploy lets in nightly", "ops/nightly", hop("ops", "deploy"), hop("ops", "deploy")), third},
			want: []string{"deploy lets in nightly", "the bucket lets in weekly"}},
		{name: "one leads on to the next, beside those of more roles", supposed: append(slices.Clone(ofMany[:maxApart-4]), own, next, toOps), want: []string{"ops lets in bob", "the bucket lets in nightly"}},
		{name: "those of many roles", supposed: ofMany},
	} {
		t.Run(c.name, func(t *testing.T) {
			if sets := len(apart(c.supposed)); sets > 4*maxApart {
				t.Errorf("judged %d times", sets)
			}
			if res := judge(t, Input{Base: base, Change: c.change, Supposed: c.supposed}); len(res.Blocking) != 0 || !slices.Equal(res.Outside, c.want) {
				t.Errorf("blocking %d, outside %q: want %q", len(res.Blocking), res.Outside, c.want)
			}
		})
	}
}

// The ARN of a session leaves out the path of its role: where the change does not say it, the
// role is the estate's, by the path it has there.
func TestTheRoleOfASessionIsTheEstatesByName(t *testing.T) {
	const session, short, full = "arn:aws:sts::111122223333:assumed-role/Admin_0a1/alice", "arn:aws:iam::111122223333:role/Admin_0a1", "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/Admin_0a1"
	id := func(arn string) string { return ontology.NewID(ontology.LabelIAMRole, arn) }
	role := func(arn string, read bool) ontology.Node {
		n := node(id(arn), ontology.LabelIAMRole, map[string]any{ontology.PropARN: arn})
		if read {
			n.Properties[ontology.PropPoliciesRead] = true
		}
		return n
	}
	jewel := node("ledger", ontology.LabelBucket, map[string]any{ontology.PropCrownJewel: true})
	holder := node("holder", ontology.LabelVirtualMachine, open)
	const lets, who = "the ledger lets in a session", "who holds the role is not known"
	supposed := []ingestion.Supposition{
		{Why: lets, By: session, After: ingestion.Part{Nodes: []ontology.Node{{ID: id(short), Label: ontology.LabelIAMRole, Name: "Admin_0a1"}}, Edges: []ontology.Edge{edge(id(short), "ledger", ontology.EdgeHasPermission, 0.9)}}},
		{Why: who, Node: id(short), Of: ingestion.Grants, After: ingestion.Part{Nodes: []ontology.Node{holder}, Edges: []ontology.Edge{edge("holder", id(short), ontology.EdgeAssumes, 0.9)}}},
	}
	web := node("web", ontology.LabelVirtualMachine, open)
	made := []ontology.Event{{Source: "terraform", Kind: ontology.KindAsset, Nodes: []ontology.Node{node(id(short), ontology.LabelIAMRole, stamp)}}}
	for _, c := range []struct {
		name   string
		nodes  []ontology.Node
		edges  []ontology.Edge
		change []ontology.Event
		want   []string
	}{
		{name: "nobody has it", nodes: []ontology.Node{jewel}, want: []string{who, lets}},
		{name: "nothing holds it", nodes: []ontology.Node{jewel, role(full, true)}},
		{name: "the internet reaches what holds it", nodes: []ontology.Node{jewel, role(full, true), web}, edges: []ontology.Edge{edge("web", id(full), ontology.EdgeAssumes, 0.9)}, want: []string{lets}},
		{name: "the estate only names it", nodes: []ontology.Node{jewel, role(full, false)}, want: []string{who, lets}},
		{name: "another account's has the name", nodes: []ontology.Node{jewel, role("arn:aws:iam::999988887777:role/x/Admin_0a1", true)}, want: []string{who, lets}},
		{name: "the change makes one of the name", nodes: []ontology.Node{jewel, role(full, true)}, change: made, want: []string{who, lets}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if res := judge(t, Input{Base: graph.Snapshot{Nodes: c.nodes, Edges: c.edges}, Change: c.change, Supposed: supposed}); !slices.Equal(res.Outside, c.want) {
				t.Errorf("outside %q, want %q", res.Outside, c.want)
			}
		})
	}
}

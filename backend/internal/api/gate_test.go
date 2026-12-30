package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// fixture stands in for a scanner: whatever the body, it reports the events given, stamped
// with the request's commit the way the real collectors stamp theirs.
type fixture struct{ events []ontology.Event }

func (fixture) Source() string { return "fixture" }

func (f fixture) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	_, _ = io.Copy(io.Discard, r)
	out := make([]ontology.Event, len(f.events))
	for i, ev := range f.events {
		ev.Nodes = append([]ontology.Node(nil), ev.Nodes...)
		for j := range ev.Nodes {
			ev.Nodes[j].Properties = graph.MergeProps(ev.Nodes[j].Properties, opts.PRProps())
		}
		out[i] = ev
	}
	return out, nil
}

// gateAPI is the seeded estate (edge-alb → payments → payments-admin) with the gate
// enabled on a fixture scanner, and a credential to call it with.
func gateAPI(t *testing.T, change ...ontology.Event) *API {
	t.Helper()
	a := seededAPI(t).WithGate([]ingestion.Collector{fixture{events: change}}, nil)
	return a.WithAuth(auth.NewTokenStore("gate:viewer,scoped:viewer::2099-01-01:billing-api"), nil)
}

func postGate(t *testing.T, a *API, token, query string) (int, gateImpact) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/gate/impact?"+query, strings.NewReader(`{"report":"x"}`))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := serve(t, a, r)
	var out gateImpact
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", rec.Body.String(), err)
		}
	}
	return rec.Code, out
}

const gateQuery = "source=fixture&slug=acme/payments&sha=c0ffee"

// payments is rescanned and now also reaches a sensitive bucket nothing reached before.
func reachesLedger() ontology.Event {
	return ontology.Event{Source: "fixture", Kind: ontology.KindFinding,
		Nodes: []ontology.Node{
			{ID: "svc", Label: ontology.LabelContainer, Name: "payments", Properties: map[string]any{"app": "payments-api"}},
			{ID: "ledger", Label: ontology.LabelBucket, Name: "ledger", Properties: map[string]any{ontology.PropCrownJewel: true, "app": "payments-api"}},
		},
		Edges: []ontology.Edge{{Type: ontology.EdgeHasPermission, From: "svc", To: "ledger", ExploitProbability: 0.7}},
	}
}

func TestTheGateCountsTheRoutesAChangeOpens(t *testing.T) {
	a := gateAPI(t, reachesLedger())
	code, v := postGate(t, a, "gate", gateQuery)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if v.Attribution != "diff" || !v.Analysed || !v.Reachable {
		t.Fatalf("attribution=%q analysed=%v reachable=%v", v.Attribution, v.Analysed, v.Reachable)
	}
	if v.CriticalPaths != 1 || v.Paths[0].Change != "introduced" || v.Paths[0].Nodes[len(v.Paths[0].Nodes)-1].Name != "ledger" {
		t.Fatalf("paths = %+v, want the one new route to the ledger", v.Paths)
	}
	// The route to payments-admin runs through the rescanned container but was there
	// before: the per-commit rule counted it, the comparison does not.
	if v.Preexisting != 1 {
		t.Errorf("preexisting = %d, want the route to payments-admin", v.Preexisting)
	}
}

// A dry run: the report is never written into the live graph.
func TestTheGateWritesNothing(t *testing.T) {
	a := gateAPI(t, reachesLedger())
	store, err := a.manager.For(context.Background(), graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := store.Snapshot(context.Background())
	if code, _ := postGate(t, a, "gate", gateQuery); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	after, _ := store.Snapshot(context.Background())
	if len(after.Nodes) != len(before.Nodes) || len(after.Edges) != len(before.Edges) {
		t.Fatalf("the live graph changed: %d/%d nodes, %d/%d edges", len(before.Nodes), len(after.Nodes), len(before.Edges), len(after.Edges))
	}
	for _, n := range after.Nodes {
		if ontology.StampedWith(n.Properties, "acme/payments", "c0ffee") {
			t.Errorf("node %s in the live graph carries the commit", n.ID)
		}
	}
}

// A caller scoped to other applications still gets the right count - leaving the route
// out would answer clean - but not the names of assets it may not read.
func TestTheGateRedactsRoutesOutsideTheCallersApplications(t *testing.T) {
	a := gateAPI(t, reachesLedger())
	code, v := postGate(t, a, "scoped", gateQuery)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if v.CriticalPaths != 1 || !v.Paths[0].Redacted || len(v.Paths[0].Nodes) != 0 || v.Paths[0].ID != "" {
		t.Errorf("paths = %+v, want one counted, unnamed route", v.Paths)
	}
}

func TestTheGateRefusesAnonymousAndMalformedCalls(t *testing.T) {
	anon, err := auth.NewAnonymous(auth.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	log := &capRecorder{}
	public := seededAPI(t).WithGate([]ingestion.Collector{fixture{events: []ontology.Event{reachesLedger()}}}, nil).
		WithAuth(auth.Chain{auth.NewTokenStore("gate:viewer"), anon}, log)
	if code, _ := postGate(t, public, "", gateQuery); code != http.StatusForbidden {
		t.Errorf("anonymous caller on a public instance: status %d, want 403", code)
	}
	if r := log.last(t, "auth.deny"); r.Fields["reason"] != "anonymous_gate" {
		t.Errorf("the refusal was recorded as %+v", r)
	}
	if code, _ := postGate(t, public, "gate", gateQuery); code != http.StatusOK {
		t.Errorf("signed-in caller on a public instance: status %d, want 200", code)
	}
	a := gateAPI(t, reachesLedger())
	if code, _ := postGate(t, a, "", gateQuery); code != http.StatusUnauthorized {
		t.Errorf("no credential: status %d, want 401", code)
	}
	if code, _ := postGate(t, a, "gate", "source=nope&slug=acme/payments&sha=c0ffee"); code != http.StatusNotFound {
		t.Errorf("unknown collector: status %d, want 404", code)
	}
	if code, _ := postGate(t, a, "gate", "source=fixture&slug=acme/payments"); code != http.StatusBadRequest {
		t.Errorf("no sha: status %d, want 400", code)
	}
	if code, _ := postGate(t, seededAPI(t).WithAuth(auth.NewTokenStore("gate:viewer"), nil), "gate", gateQuery); code != http.StatusNotFound {
		t.Errorf("gate not enabled: status %d, want 404", code)
	}
}

// changeFixture stands in for a change report - a Terraform plan: the state it starts
// from, the state it leads to, stamped, what it leaves unknown and what it supposes.
type changeFixture struct {
	before, after []ontology.Event
	unknown       []string
	settled       []string
	supposed      []ingestion.Supposition
	replaced      map[string]string
}

func (changeFixture) Source() string { return "plan" }

func (f changeFixture) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	ch, err := f.ParseChange(r, opts)
	return ch.After, err
}

func (f changeFixture) ParseChangeContext(_ context.Context, r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	return f.ParseChange(r, opts)
}

func (f changeFixture) ParseChange(r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	after, err := fixture{events: f.after}.Parse(r, opts)
	return ingestion.Change{Before: f.before, After: after, Unknown: f.unknown, Settled: f.settled, Supposed: f.supposed, Replaced: f.replaced}, err
}

// A route the plan's starting state already has: a plan describes its resources as they
// are, and the comparison starts from that description - a route there before the plan
// is not the plan's, even when the engine had never seen those resources.
func TestTheGateStartsFromWhatAChangeReportSaysIsThere(t *testing.T) {
	route := ontology.Event{Source: "plan", Kind: ontology.KindRelationship,
		Nodes: []ontology.Node{
			{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "web-1", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{{Type: ontology.EdgeConnectsTo, From: "vm", To: "db", ExploitProbability: 0.8}},
	}
	a := seededAPI(t).WithGate([]ingestion.Collector{changeFixture{before: []ontology.Event{route}, after: []ontology.Event{route}}}, nil).
		WithAuth(auth.NewTokenStore("gate:viewer"), nil)
	code, v := postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if len(v.Paths) != 0 || v.Preexisting == 0 {
		t.Errorf("paths=%d preexisting=%d: the route was there before the plan", len(v.Paths), v.Preexisting)
	}

	// The same report with what it cannot know until apply: still no route, and the answer
	// says why it is not a clean one.
	a = seededAPI(t).WithGate([]ingestion.Collector{changeFixture{before: []ontology.Event{route}, after: []ontology.Event{route},
		unknown: []string{"aws_s3_bucket_policy.exports: the policy of bucket exports is known only after apply"}}}, nil).
		WithAuth(auth.NewTokenStore("gate:viewer"), nil)
	_, v = postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee")
	if !strings.Contains(v.Incomplete, "known only after apply") || !strings.Contains(v.Incomplete, "exports") {
		t.Errorf("incomplete = %q", v.Incomplete)
	}
}

// What a plan names and does not describe, the server's graph may: it settles what it
// describes, and the rest is listed - no route is counted for it.
func TestTheGateJudgesWhatAChangeReportSupposes(t *testing.T) {
	jewel := ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}}
	vm := func(id string, open bool) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelVirtualMachine, Name: "web-1", Properties: map[string]any{ontology.PropNetworkExposed: open, ontology.PropInternetExposed: open}}
	}
	state := func(id string) []ontology.Event {
		return []ontology.Event{{Source: "plan", Kind: ontology.KindRelationship, Nodes: []ontology.Node{vm(id, false), jewel},
			Edges: []ontology.Edge{{Type: ontology.EdgeConnectsTo, From: id, To: "db", ExploitProbability: 0.8}}}}
	}
	open := func(id string) ingestion.Part { return ingestion.Part{Nodes: []ontology.Node{vm(id, true)}} }
	const why = "web-1: its security group is defined outside the plan"
	for _, c := range []struct {
		name   string
		change changeFixture
		listed bool
	}{
		{"what nothing describes", changeFixture{before: state("vm"), after: state("vm"), supposed: []ingestion.Supposition{{Why: why, After: open("vm")}}}, true},
		{"so before the plan", changeFixture{before: state("vm"), after: state("vm"), supposed: []ingestion.Supposition{{Why: why, Before: open("vm"), After: open("vm")}}}, false},
		{"what the graph describes", changeFixture{before: state("vm"), after: state("vm"),
			supposed: []ingestion.Supposition{{Why: why, Node: "svc", Of: ingestion.Content, After: open("vm")}}}, false},
		{"so before the plan of the one it makes anew", changeFixture{before: state("vm"), after: state("vm-2"), replaced: map[string]string{"vm-2": "vm"},
			supposed: []ingestion.Supposition{{Why: why, Before: open("vm"), After: open("vm-2")}}}, false},
	} {
		a := seededAPI(t).WithGate([]ingestion.Collector{c.change}, nil).WithAuth(auth.NewTokenStore("gate:viewer"), nil)
		code, v := postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee")
		if code != http.StatusOK || len(v.Paths) != 0 || strings.Contains(v.Incomplete, why) != c.listed || (v.Incomplete != "") != c.listed {
			t.Errorf("%s: status %d, %d paths, incomplete %q: listed, want %v", c.name, code, len(v.Paths), v.Incomplete, c.listed)
		}
	}
	// What is supposed is of the vocabulary like the rest.
	bad := changeFixture{after: state("vm"), supposed: []ingestion.Supposition{{Why: why, After: ingestion.Part{Nodes: []ontology.Node{{ID: "x", Label: "Nonsense"}}}}}}
	a := seededAPI(t).WithGate([]ingestion.Collector{bad}, nil).WithAuth(auth.NewTokenStore("gate:viewer"), nil)
	if code, _ := postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee"); code != http.StatusBadRequest {
		t.Errorf("a supposition outside the ontology: status %d, want 400", code)
	}
}

// The graph says the internet does not get to an asset the plan leaves as it was: that is
// believed over the plan's own reading of it, which rests on what it describes.
func TestTheGateLeavesToTheGraphWhatAPlanDoesNotTouch(t *testing.T) {
	vm := func(props map[string]any) ontology.Node {
		return ontology.Node{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "web-1", Properties: props}
	}
	plan := func(edges ...ontology.Edge) []ontology.Event {
		return []ontology.Event{{Source: "plan", Kind: ontology.KindRelationship, Edges: edges, Nodes: []ontology.Node{
			vm(map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}),
			{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}}}}}
	}
	change := changeFixture{before: plan(), after: plan(ontology.Edge{Type: ontology.EdgeConnectsTo, From: "vm", To: "db", ExploitProbability: 0.8}), settled: []string{"vm"}}
	for _, c := range []struct {
		name  string
		graph []ontology.Node
		paths int
	}{
		{"closed in the graph", []ontology.Node{vm(map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false})}, 0},
		{"not in the graph", nil, 1},
	} {
		a := seededAPI(t).WithGate([]ingestion.Collector{change}, nil).WithAuth(auth.NewTokenStore("gate:viewer"), nil)
		store, ok := a.manager.Lookup(graph.DefaultTenant)
		if !ok {
			t.Fatal("no graph for the default tenant")
		}
		if err := store.UpsertBatch(context.Background(), c.graph, nil); err != nil {
			t.Fatal(err)
		}
		if code, v := postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee"); code != http.StatusOK || len(v.Paths) != c.paths {
			t.Errorf("%s: status %d, %d paths, want %d", c.name, code, len(v.Paths), c.paths)
		}
	}
}

// An edge of the graph that waits for an asset no feed has described lands with the change
// that brings it, and the route it completes is the change's.
func TestTheGateLandsTheEdgesThatWaitForWhatAChangeBrings(t *testing.T) {
	change := changeFixture{after: []ontology.Event{{Source: "plan", Kind: ontology.KindRelationship,
		Nodes: []ontology.Node{{ID: "ledger", Label: ontology.LabelBucket, Name: "ledger", Properties: map[string]any{ontology.PropCrownJewel: true}}}}}}
	for _, waits := range []bool{false, true} {
		a := seededAPI(t).WithGate([]ingestion.Collector{change}, nil).WithAuth(auth.NewTokenStore("gate:viewer"), nil)
		if waits {
			store, ok := a.manager.Lookup(graph.DefaultTenant)
			if !ok {
				t.Fatal("no graph for the default tenant")
			}
			if err := store.UpsertBatch(context.Background(), nil, []ontology.Edge{{Type: ontology.EdgeHasPermission, From: "svc", To: "ledger", ExploitProbability: 0.7}}); err != nil {
				t.Fatal(err)
			}
		}
		if code, v := postGate(t, a, "gate", "source=plan&slug=acme/infra&sha=c0ffee"); code != http.StatusOK || (len(v.Paths) == 1) != waits {
			t.Errorf("an edge waits: %v: status %d, %d paths", waits, code, len(v.Paths))
		}
	}
}

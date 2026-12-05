package graphcopy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func stamped(ts int64, kv ...any) map[string]any {
	p := map[string]any{ontology.PropLastSeen: ts}
	for i := 0; i+1 < len(kv); i += 2 {
		p[kv[i].(string)] = kv[i+1]
	}
	return p
}

func guess(ts int64) map[string]any {
	return stamped(ts, ontology.PropResolutionMethod, "name")
}

func nodeByID(nodes []ontology.Node) map[string]ontology.Node {
	out := map[string]ontology.Node{}
	for _, n := range nodes {
		out[n.ID] = n
	}
	return out
}

func edgeByName(edges []ontology.Edge) map[string]ontology.Edge {
	out := map[string]ontology.Edge{}
	for _, e := range edges {
		out[e.From+"-"+string(e.Type)+"->"+e.To] = e
	}
	return out
}

// AGE keeps a vertex per label, so a node written under two labels comes out of it twice.
// The copies become one node, merged as the writes of one node merge, oldest first:
// whatever order AGE handed them over in.
func TestNormalizeMergesTheCopiesOfANodeOldestFirst(t *testing.T) {
	d := graph.Dump{Provenance: true, Nodes: []ontology.Node{
		{ID: "n1", Label: ontology.LabelVirtualMachine, Properties: stamped(20, "b", "new")},
		{ID: "n1", Label: ontology.LabelContainer, Name: "web", Properties: map[string]any{"a": "kept", "b": "old", ontology.PropLastSeen: float64(10)}},
		{ID: "n2", Label: ontology.LabelDatabase, Name: "db"},
		// An unstamped copy is the oldest one.
		{ID: "n3", Label: ontology.LabelDatabase, Name: "newest", Properties: stamped(5)},
		{ID: "n3", Label: ontology.LabelBucket, Name: "oldest"},
	}}
	out, r := normalize(d, time.Now())

	if len(out.Nodes) != 3 || r.Nodes != 3 || r.MergedNodes != 2 {
		t.Fatalf("got %d nodes (result %d, merged %d), want 3 with 2 merged: %+v", len(out.Nodes), r.Nodes, r.MergedNodes, out.Nodes)
	}
	byID := nodeByID(out.Nodes)
	n1 := byID["n1"]
	if n1.Label != ontology.LabelVirtualMachine || n1.Name != "web" {
		t.Errorf("n1 = %s %q, want the newest label and the last name written (VirtualMachine \"web\")", n1.Label, n1.Name)
	}
	if n1.Properties["a"] != "kept" || n1.Properties["b"] != "new" || n1.Properties[ontology.PropLastSeen] != int64(20) {
		t.Errorf("n1 properties = %v, want every key kept, the newest value of each and the newest stamp", n1.Properties)
	}
	if n3 := byID["n3"]; n3.Label != ontology.LabelDatabase || n3.Name != "newest" {
		t.Errorf("n3 = %s %q, want the stamped copy to win over the unstamped one", n3.Label, n3.Name)
	}
}

// Of an edge's copies the one the store would have kept stands - a guess never replaces
// a fact - with the newest stamp of them all, and the dump is not changed doing it.
func TestNormalizeKeepsTheEdgeTheStoreWouldHaveKept(t *testing.T) {
	var nodes []ontology.Node
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		nodes = append(nodes, ontology.Node{ID: id, Label: ontology.LabelVirtualMachine})
	}
	fact := ontology.Edge{From: "a", To: "b", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.9, Properties: stamped(10)}
	d := graph.Dump{Provenance: true, Nodes: nodes, Edges: []ontology.Edge{
		// A newer guess over an older fact: the fact stands, stamped as the guess was.
		{From: "a", To: "b", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.45, Properties: guess(20)},
		fact,
		// A newer fact over an older guess: the fact.
		{From: "b", To: "c", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.45, Properties: guess(10)},
		{From: "b", To: "c", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.7, Properties: stamped(20)},
		// Two facts, or two guesses: the newer.
		{From: "c", To: "d", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.6, Properties: stamped(20)},
		{From: "c", To: "d", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.3, Properties: stamped(10)},
		{From: "d", To: "e", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.2, Properties: guess(10)},
		{From: "d", To: "e", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.4, Properties: guess(20)},
		// One copy of another type between the same ends is another edge.
		{From: "a", To: "b", Type: ontology.EdgeHosts, ExploitProbability: 0.5},
	}}
	out, r := normalize(d, time.Now())

	if len(out.Edges) != 5 || r.MergedEdges != 4 {
		t.Fatalf("got %d edges, %d merged, want 5 with 4 merged: %+v", len(out.Edges), r.MergedEdges, out.Edges)
	}
	got := edgeByName(out.Edges)
	for name, want := range map[string]struct {
		p     float64
		stamp int64
		guess bool
	}{
		"a-CONNECTS_TO->b": {0.9, 20, false},
		"b-CONNECTS_TO->c": {0.7, 20, false},
		"c-CONNECTS_TO->d": {0.6, 20, false},
		"d-CONNECTS_TO->e": {0.4, 20, true},
	} {
		e := got[name]
		if e.ExploitProbability != want.p || e.Properties[ontology.PropLastSeen] != want.stamp || graph.Inferred(e) != want.guess {
			t.Errorf("%s = p %v %v, want p %v stamped %d (a guess: %v)", name, e.ExploitProbability, e.Properties, want.p, want.stamp, want.guess)
		}
	}
	if fact.Properties[ontology.PropLastSeen] != int64(10) {
		t.Errorf("the dumped fact was restamped in place: %v", fact.Properties)
	}
}

// What lies outside the ontology, or hangs off a node that does, is left out: the write
// path refuses it too.
func TestNormalizeDropsWhatTheWritePathWould(t *testing.T) {
	d := graph.Dump{Provenance: true,
		Nodes: []ontology.Node{
			{ID: "a", Label: ontology.LabelVirtualMachine},
			{ID: "b", Label: ontology.LabelDatabase},
			{ID: "x", Label: "Bogus"},
		},
		Edges: []ontology.Edge{
			{From: "a", To: "b", Type: ontology.EdgeConnectsTo},
			{From: "a", To: "x", Type: ontology.EdgeConnectsTo},
			{From: "a", To: "b", Type: "LIKES"},
		},
		Parked: []graph.ParkedEdge{
			{Edge: ontology.Edge{From: "a", To: "ghost", Type: ontology.EdgeConnectsTo}},
			{Edge: ontology.Edge{From: "a", To: "ghost", Type: "LIKES"}},
		},
	}
	out, r := normalize(d, time.Now())
	if r.Dropped != 4 {
		t.Errorf("dropped %d, want 4: the Bogus node, the edge to it, and the two LIKES", r.Dropped)
	}
	if len(out.Nodes) != 2 || len(out.Edges) != 1 || len(out.Parked) != 1 {
		t.Errorf("kept %d nodes, %d edges, %d parked, want 2, 1, 1", len(out.Nodes), len(out.Edges), len(out.Parked))
	}
	if r.Nodes != 2 || r.Edges != 1 || r.Parked != 1 {
		t.Errorf("result counts %d/%d/%d, want 2/1/1", r.Nodes, r.Edges, r.Parked)
	}
}

// A graph that kept no provenance gives every element the origin nobody recorded, as the
// AGE store does the first time it keeps any; one that kept some is copied as it is.
func TestNormalizeGivesTheLegacyOriginWhereAGEKeptNone(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 123456789, time.FixedZone("CET", 3600))
	d := graph.Dump{
		Nodes:  []ontology.Node{{ID: "a", Label: ontology.LabelVirtualMachine}, {ID: "b", Label: ontology.LabelDatabase}},
		Edges:  []ontology.Edge{{From: "a", To: "b", Type: ontology.EdgeConnectsTo}},
		Parked: []graph.ParkedEdge{{Edge: ontology.Edge{From: "a", To: "ghost", Type: ontology.EdgeHosts}}},
	}
	out, r := normalize(d, now)
	if !r.Legacy || !out.Provenance {
		t.Fatalf("legacy %v, provenance %v: want both set", r.Legacy, out.Provenance)
	}
	seen := now.UTC().Truncate(time.Microsecond)
	want := map[graph.OriginRecord]bool{
		{Kind: "n", A: "a", Seen: seen}:                                             true,
		{Kind: "n", A: "b", Seen: seen}:                                             true,
		{Kind: "e", A: string(ontology.EdgeConnectsTo), B: "a", C: "b", Seen: seen}: true,
		{Kind: "e", A: string(ontology.EdgeHosts), B: "a", C: "ghost", Seen: seen}:  true,
	}
	if len(out.Origins) != len(want) || r.Origins != len(want) {
		t.Fatalf("origins = %+v, want %d", out.Origins, len(want))
	}
	for _, o := range out.Origins {
		if !want[o] {
			t.Errorf("unexpected origin %+v", o)
		}
	}

	kept := []graph.OriginRecord{{Kind: "n", A: "a", Source: "aws", Scope: "acct", Seen: seen}}
	out, r = normalize(graph.Dump{Provenance: true, Nodes: d.Nodes, Origins: kept}, now)
	if r.Legacy || len(out.Origins) != 1 || out.Origins[0] != kept[0] {
		t.Errorf("a graph with provenance: legacy %v, origins %+v, want its own origins only", r.Legacy, out.Origins)
	}
}

func sample() graph.Dump {
	at := time.Date(2026, 12, 1, 8, 0, 0, 1000, time.UTC)
	return graph.Dump{
		Provenance: true, Version: 7, RemovalEpoch: 3,
		Nodes: []ontology.Node{
			{ID: "a", Label: ontology.LabelVirtualMachine, Name: "vm", Properties: stamped(10, "n", int64(3), "tags", []any{"x", "y"})},
			{ID: "b", Label: ontology.LabelDatabase, Name: "db"},
		},
		Edges:   []ontology.Edge{{From: "a", To: "b", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.5, Properties: stamped(10)}},
		Parked:  []graph.ParkedEdge{{Edge: ontology.Edge{From: "a", To: "ghost", Type: ontology.EdgeHosts, ExploitProbability: 0.2, Properties: stamped(9)}, ParkedAt: at}},
		Origins: []graph.OriginRecord{{Kind: "n", A: "a", Source: "aws", Scope: "acct", Seen: at}},
	}
}

// What a store reads back is the same graph whatever type it gives a number back as, and
// whether it gives an empty property map back as nil.
func TestCompareAcceptsTheSameGraphReadBack(t *testing.T) {
	want := sample()
	got := sample()
	got.Version, got.RemovalEpoch = 8, 4
	got.Nodes[0].Properties = stamped(10, "n", float64(3), "tags", []any{"x", "y"})
	got.Nodes[1].Properties = map[string]any{}
	got.Edges[0].Properties = map[string]any{ontology.PropLastSeen: float64(10)}
	got.Parked[0].ParkedAt = got.Parked[0].ParkedAt.In(time.FixedZone("CET", 3600))
	if err := compare(want, got); err != nil {
		t.Fatalf("compare = %v, want the same graph", err)
	}
}

func TestCompareNamesWhatDiffers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*graph.Dump)
		want   string
	}{
		{"a node missing", func(d *graph.Dump) { d.Nodes = d.Nodes[:1] }, `node "b" is missing`},
		{"another label", func(d *graph.Dump) { d.Nodes[1].Label = ontology.LabelBucket }, `node "b" is Bucket`},
		{"a property", func(d *graph.Dump) { d.Nodes[0].Properties["n"] = int64(4) }, `node "a" is`},
		{"a stamp", func(d *graph.Dump) { d.Nodes[0].Properties[ontology.PropLastSeen] = int64(11) }, `node "a" is`},
		{"an edge more", func(d *graph.Dump) {
			d.Edges = append(d.Edges, ontology.Edge{From: "b", To: "a", Type: ontology.EdgeConnectsTo})
		}, `edge "b"-CONNECTS_TO->"a" was not in the AGE graph`},
		{"a probability", func(d *graph.Dump) { d.Edges[0].ExploitProbability = 0.6 }, "p=0.6"},
		{"parked later", func(d *graph.Dump) { d.Parked[0].ParkedAt = d.Parked[0].ParkedAt.Add(time.Microsecond) }, "parked edge"},
		{"an origin seen later", func(d *graph.Dump) { d.Origins[0].Seen = d.Origins[0].Seen.Add(time.Second) }, "origin"},
		{"an origin of another scope", func(d *graph.Dump) { d.Origins[0].Scope = "other" }, "origin"},
		{"the version not moved", func(d *graph.Dump) { d.Version = 7 }, "version 7, want one past 7"},
		{"the epoch not moved", func(d *graph.Dump) { d.RemovalEpoch = 3 }, "removal epoch 3, want one past 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sample()
			got.Version, got.RemovalEpoch = 8, 4
			tc.change(&got)
			err := compare(sample(), got)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("compare = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

// A graph that differs everywhere is named by its first few differences, not all of them.
func TestCompareNamesAFewDifferences(t *testing.T) {
	want := sample()
	for i := range 20 {
		want.Nodes = append(want.Nodes, ontology.Node{ID: string(rune('c' + i)), Label: ontology.LabelBucket})
	}
	err := compare(want, graph.Dump{Version: 8, RemovalEpoch: 4})
	if err == nil {
		t.Fatal("an empty graph compared equal to a full one")
	}
	if n := strings.Count(err.Error(), "; ") + 1; n != 5 {
		t.Errorf("named %d differences, want 5: %v", n, err)
	}
}

type fakeSource struct {
	d   graph.Dump
	err error
}

func (f fakeSource) Dump(_ context.Context, fn func(graph.Dump) error) error {
	if f.err != nil {
		return f.err
	}
	return fn(f.d)
}

// fakeTarget loads into nothing: it reads back what it was given, its counters moved on,
// changed by readBack if set, and keeps it if check passes and it was asked to commit.
type fakeTarget struct {
	given    graph.Dump
	commit   bool
	kept     bool
	readBack func(*graph.Dump)
}

func (f *fakeTarget) Load(_ context.Context, d graph.Dump, check func(graph.Dump) error, commit bool) error {
	f.given, f.commit = d, commit
	back := d
	back.Nodes = append([]ontology.Node(nil), d.Nodes...)
	back.Version, back.RemovalEpoch = d.Version+1, d.RemovalEpoch+1
	if f.readBack != nil {
		f.readBack(&back)
	}
	if err := check(back); err != nil {
		return err
	}
	f.kept = commit
	return nil
}

func TestCopy(t *testing.T) {
	src := sample()
	src.Nodes = append(src.Nodes, ontology.Node{ID: "a", Label: ontology.LabelContainer, Properties: stamped(5)})

	t.Run("commit", func(t *testing.T) {
		to := &fakeTarget{}
		res, err := Copy(context.Background(), fakeSource{d: src}, to, true)
		if err != nil {
			t.Fatal(err)
		}
		if !to.commit || !to.kept || !res.Committed {
			t.Errorf("commit asked %v, kept %v, result %v: want the copy kept", to.commit, to.kept, res.Committed)
		}
		if res.Nodes != 2 || res.MergedNodes != 1 || len(to.given.Nodes) != 2 || res.Version != 8 {
			t.Errorf("result %+v, loaded %d nodes: want 2 nodes, 1 merged, version 8", res, len(to.given.Nodes))
		}
	})
	t.Run("dry run", func(t *testing.T) {
		to := &fakeTarget{}
		res, err := Copy(context.Background(), fakeSource{d: src}, to, false)
		if err != nil {
			t.Fatal(err)
		}
		if to.commit || to.kept || res.Committed {
			t.Errorf("commit asked %v, kept %v, result %v: want nothing kept", to.commit, to.kept, res.Committed)
		}
		if res.Nodes != 2 || res.Version != 8 {
			t.Errorf("result %+v: want what the copy would have carried", res)
		}
	})
	t.Run("a copy that reads back otherwise", func(t *testing.T) {
		to := &fakeTarget{readBack: func(d *graph.Dump) { d.Nodes = d.Nodes[1:] }}
		res, err := Copy(context.Background(), fakeSource{d: src}, to, true)
		if err == nil || !strings.Contains(err.Error(), "nothing was written") || !strings.Contains(err.Error(), "is missing") {
			t.Fatalf("Copy = %v, want the mismatch named and refused", err)
		}
		if to.kept || res != (Result{}) {
			t.Errorf("kept %v, result %+v: want nothing kept and no result", to.kept, res)
		}
	})
	t.Run("a source that cannot be read", func(t *testing.T) {
		boom := errors.New("boom")
		to := &fakeTarget{}
		if _, err := Copy(context.Background(), fakeSource{err: boom}, to, true); !errors.Is(err, boom) {
			t.Errorf("Copy = %v, want %v", err, boom)
		}
		if to.kept {
			t.Error("a copy was kept from a source that could not be read")
		}
	})
}

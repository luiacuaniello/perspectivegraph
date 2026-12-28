package graph_test

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// orderedStore drives a store with events the bus received at a given minute.
type orderedStore struct {
	t     *testing.T
	s     graph.Store
	start time.Time
}

func newOrderedStore(t *testing.T, s graph.Store) orderedStore {
	return orderedStore{t: t, s: s, start: time.Now().Add(-time.Hour)}
}

func (o orderedStore) at(minute int) time.Time {
	return o.start.Add(time.Duration(minute) * time.Minute)
}

func (o orderedStore) apply(ev ontology.Event) {
	o.t.Helper()
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = ev.Received
	}
	if err := graph.ApplyEvent(context.Background(), o.s, ev); err != nil {
		o.t.Fatalf("apply: %v", err)
	}
}

func (o orderedStore) sweep(source, scope string, taken time.Time) graph.SweepStats {
	o.t.Helper()
	stats, err := o.s.(graph.Sweeper).Sweep(context.Background(), source, scope, taken)
	if err != nil {
		o.t.Fatalf("sweep: %v", err)
	}
	return stats
}

func (o orderedStore) read() (map[string]ontology.Node, map[string]ontology.Edge) {
	o.t.Helper()
	snap, err := o.s.Snapshot(context.Background())
	if err != nil {
		o.t.Fatalf("snapshot: %v", err)
	}
	edges := map[string]ontology.Edge{}
	for _, e := range snap.Edges {
		edges[e.From+"->"+e.To] = e
	}
	return snap.NodeByID(), edges
}

// A message the store could not take is tried again on a clock of its own, so an older
// report can land after a newer one. It must not undo what the same source has said since -
// and it must not be thrown away either: what nobody has said since is still news.
func assertAnOlderReportComesSecond(t *testing.T, s graph.Store) {
	t.Helper()
	o := newOrderedStore(t, s)
	vm := func(props map[string]any) []ontology.Node {
		return []ontology.Node{{ID: "ord-vm", Label: ontology.LabelVirtualMachine, Name: "vm", Properties: props},
			{ID: "ord-db", Label: ontology.LabelDatabase, Name: "db"}}
	}
	reaches := func(p float64) []ontology.Edge {
		return []ontology.Edge{{Type: ontology.EdgeConnectsTo, From: "ord-vm", To: "ord-db", ExploitProbability: p}}
	}

	o.apply(ontology.Event{Source: "ord-a", Received: o.at(10), Nodes: vm(map[string]any{"open": false, "ports": "443"}), Edges: reaches(0.2)})
	o.apply(ontology.Event{Source: "ord-a", Received: o.at(5), Nodes: vm(map[string]any{"open": true, "zone": "eu-1a"}), Edges: reaches(0.9)})
	nodes, edges := o.read()
	got := nodes["ord-vm"]
	if got.Properties["open"] != false {
		t.Errorf("open = %v: the report of minute 5 was written over the one of minute 10", got.Properties["open"])
	}
	if got.Properties["ports"] != "443" || got.Properties["zone"] != "eu-1a" || got.Name != "vm" {
		t.Errorf("node = %+v: want what only one of the two reports said, from each", got)
	}
	if ls, _ := graph.LastSeen(got.Properties); ls != o.at(10).Unix() {
		t.Errorf("last_seen = %d, want the newer report's %d", ls, o.at(10).Unix())
	}
	if p := edges["ord-vm->ord-db"].ExploitProbability; p != 0.2 {
		t.Errorf("edge p = %v, want the newer report's 0.2", p)
	}

	// The order is kept for each source on its own: what another one says of the asset for
	// the first time is not late, whenever it was received.
	o.apply(ontology.Event{Source: "ord-b", Received: o.at(1), Nodes: vm(map[string]any{"owner": "team-b"})})
	// Nor is a second message of the same moment: a large report comes in several.
	o.apply(ontology.Event{Source: "ord-a", Received: o.at(10), Nodes: vm(map[string]any{"ports": "443,8443"})})
	nodes, _ = o.read()
	if got := nodes["ord-vm"].Properties; got["owner"] != "team-b" || got["ports"] != "443,8443" {
		t.Errorf("properties = %v: want the other source's owner, and the ports of the second message", got)
	}

	// A clock that was an hour ahead when it wrote must not keep the asset from being
	// described until that hour has passed.
	o.apply(ontology.Event{Source: "ord-a", Received: time.Now().Add(time.Hour), Nodes: vm(map[string]any{"open": true})})
	o.apply(ontology.Event{Source: "ord-a", Received: o.at(20), Nodes: vm(map[string]any{"open": false})})
	nodes, _ = o.read()
	if nodes["ord-vm"].Properties["open"] != false {
		t.Error("a time ahead of the clock froze the asset: a report received after it was ignored")
	}

	// What a newer snapshot left out does not come back with an older one, read in full or
	// in part, once the omissions have been applied.
	scan := func(minute int, partial bool, ids ...string) {
		t.Helper()
		ev := ontology.Event{Source: "ord-scan", Received: o.at(minute)}
		if partial {
			ev.PartialOf = "account:ord"
		} else {
			ev.Snapshot = &ontology.Snapshot{Scope: "account:ord", Taken: o.at(minute)}
		}
		for _, id := range ids {
			ev.Nodes = append(ev.Nodes, ontology.Node{ID: id, Label: ontology.LabelVirtualMachine, Name: id})
		}
		o.apply(ev)
	}
	scan(1, false, "ord-kept", "ord-gone")
	scan(9, false, "ord-kept")
	if stats := o.sweep("ord-scan", "account:ord", o.at(9)); stats.Nodes != 1 {
		t.Errorf("sweep = %+v, want one node gone", stats)
	}
	scan(4, false, "ord-kept", "ord-gone")
	scan(5, true, "ord-kept", "ord-gone")
	nodes, _ = o.read()
	if _, back := nodes["ord-gone"]; back {
		t.Error("an older report brought back what a newer snapshot had left out")
	}
	if _, ok := nodes["ord-kept"]; !ok {
		t.Error("the asset the newer snapshot lists is gone")
	}
	scan(12, false, "ord-kept", "ord-gone")
	if nodes, _ = o.read(); nodes["ord-gone"].ID == "" {
		t.Error("a snapshot newer than the one applied must be able to bring an asset back")
	}
}

// A read of a scope that failed in part takes nothing away, and the next complete one takes
// what it left: without that, one refused call made everything the read had listed stay for
// good.
func assertAPartialReadIsRetractedByTheNextFullOne(t *testing.T, s graph.Store) {
	t.Helper()
	o := newOrderedStore(t, s)
	const scope = "aws:part/eu-1"
	read := func(source string, minute int, partial bool, ids ...string) {
		t.Helper()
		ev := ontology.Event{Source: source, Received: o.at(minute)}
		if partial {
			ev.PartialOf = scope
		} else {
			ev.Snapshot = &ontology.Snapshot{Scope: scope, Taken: o.at(minute)}
		}
		for i, id := range ids {
			ev.Nodes = append(ev.Nodes, ontology.Node{ID: id, Label: ontology.LabelVirtualMachine, Name: id})
			if i > 0 {
				ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeConnectsTo, From: ids[0], To: id, ExploitProbability: 0.5})
			}
		}
		o.apply(ev)
	}
	want := func(when string, ids ...string) {
		t.Helper()
		nodes, edges := o.read()
		for _, id := range []string{"part-a", "part-b", "part-c", "part-d"} {
			listed := false
			for _, w := range ids {
				listed = listed || w == id
			}
			if _, there := nodes[id]; there != listed {
				t.Errorf("%s: %s in the graph = %v, want %v", when, id, there, listed)
			}
			if _, there := edges["part-a->"+id]; id != "part-a" && there != listed {
				t.Errorf("%s: the edge to %s in the graph = %v, want %v", when, id, there, listed)
			}
		}
	}

	read("part-src", 1, false, "part-a", "part-b", "part-c", "part-d")
	o.sweep("part-src", scope, o.at(1))
	read("part-src", 2, true, "part-a", "part-b", "part-c")
	want("after a read in part, which lists three of four", "part-a", "part-b", "part-c", "part-d")

	// b is only in the failed read's list by now, c is another source's too, and d was in
	// neither: all three were left out of the complete one.
	read("part-other", 2, true, "part-a", "part-c")
	read("part-src", 3, false, "part-a")
	stats := o.sweep("part-src", scope, o.at(3))
	want("after the next read in full", "part-a", "part-c")
	if stats.Nodes != 2 || stats.Edges != 2 {
		t.Errorf("sweep = %+v, want two nodes and two edges, each counted once", stats)
	}

	// A read in part that came after the snapshot was taken is newer than it.
	read("part-src", 6, true, "part-a", "part-b")
	o.sweep("part-src", scope, o.at(5))
	want("after the sweep of a snapshot taken before the read in part", "part-a", "part-b", "part-c")
}

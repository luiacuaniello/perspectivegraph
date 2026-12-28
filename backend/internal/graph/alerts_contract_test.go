package graph_test

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// An alert says what happened at one moment, and nobody says that it is over. It counts as
// live for a window from when it fired, and what is known of it stays after that.
func assertAnAlertCountsForAWhile(t *testing.T, s graph.Store) {
	t.Helper()
	defer graph.SetAlertWindow(graph.DefaultAlertWindow)
	ctx := context.Background()
	o := newOrderedStore(t, s)
	pod := func(props map[string]any) ontology.Node {
		return ontology.Node{ID: "alert-pod", Label: ontology.LabelContainer, Name: "pod", Properties: props}
	}
	alert := func(received int, fired, rule string) {
		t.Helper()
		o.apply(ontology.Event{Source: "alert-falco", Received: o.at(received), Nodes: []ontology.Node{pod(map[string]any{
			ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: fired, ontology.PropRuntimeRule: rule})}})
	}
	falcoTime := func(minute int) string { return o.at(minute).In(time.FixedZone("", 7200)).Format(time.RFC3339Nano) }
	want := func(when string, live bool, fired time.Time, rule string) {
		t.Helper()
		snap, err := s.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		delta, err := s.(graph.DeltaStore).SnapshotSince(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		for read, nodes := range map[string]map[string]ontology.Node{"a snapshot": snap.NodeByID(), "a delta": graph.Snapshot{Nodes: delta.Nodes}.NodeByID()} {
			n := nodes["alert-pod"]
			at := fired.UTC().Format(time.RFC3339)
			if n.Bool(ontology.PropRuntimeAlert) != live || n.Properties[ontology.PropRuntimeAlertAt] != at || n.Properties[ontology.PropRuntimeRule] != rule {
				t.Errorf("%s, in %s: live %v, rule %v at %v; want live %v, rule %s at %s", when, read, n.Bool(ontology.PropRuntimeAlert),
					n.Properties[ontology.PropRuntimeRule], n.Properties[ontology.PropRuntimeAlertAt], live, rule, at)
			}
		}
		var end time.Time
		if live {
			end = fired.Truncate(time.Second).Add(graph.DefaultAlertWindow)
		}
		if got := graph.NextAlertEnd(snap.Nodes); !got.Equal(end) {
			t.Errorf("%s: the first live alert ends at %v, want %v", when, got, end)
		}
	}

	alert(10, falcoTime(5), "shell")
	want("an alert of an hour ago", true, o.at(5), "shell")
	graph.SetAlertWindow(30 * time.Minute)
	want("past its window", false, o.at(5), "shell")
	graph.SetAlertWindow(graph.DefaultAlertWindow)

	// By its own time, not by when it got here.
	alert(20, falcoTime(2), "older")
	want("an older alert came after it", true, o.at(5), "shell")
	alert(30, falcoTime(25), "newer")
	want("a newer one", true, o.at(25), "newer")
	o.apply(ontology.Event{Source: "alert-k8s", Received: o.at(35), Nodes: []ontology.Node{pod(map[string]any{"k8s_kind": "Pod"})}})
	want("another source describes the asset", true, o.at(25), "newer")
	alert(40, "", "undated")
	want("one that does not say when", true, o.at(40), "undated")
	alert(45, o.at(600).Format(time.RFC3339), "ahead")
	want("one from a clock that is ahead", true, o.at(45), "ahead")

	// What an alert does not say of itself is not taken from the one before it.
	o.apply(ontology.Event{Source: "alert-falco", Received: o.at(50), Nodes: []ontology.Node{pod(map[string]any{
		ontology.PropRuntimeAlert: true, ontology.PropRuntimeRule: "bare", "proc_cmdline": "sh"})}})
	alert(55, "", "last")
	nodes, _ := o.read()
	if got := nodes["alert-pod"].Properties["proc_cmdline"]; got != "" {
		t.Errorf("the command line of the alert before stands beside the last one: %v", got)
	}

	// One stored before its time was kept: how old it is cannot be told.
	if err := s.UpsertNode(ctx, ontology.Node{ID: "alert-pod", Label: ontology.LabelContainer, Name: "pod",
		Properties: map[string]any{ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: "", ontology.PropRuntimeRule: "undated"}}); err != nil {
		t.Fatal(err)
	}
	if nodes, _ = o.read(); nodes["alert-pod"].Bool(ontology.PropRuntimeAlert) || nodes["alert-pod"].Properties[ontology.PropRuntimeRule] != "undated" {
		t.Errorf("an alert with no time: %v, want it not live and its rule kept", nodes["alert-pod"].Properties)
	}
}

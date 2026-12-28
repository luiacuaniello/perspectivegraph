package falco

import (
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func TestParseAlerts(t *testing.T) {
	f, err := os.Open("../../../testdata/falco-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	events, err := New().Parse(f, ingestion.Options{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ev := events[0]
	if ev.Kind != ontology.KindRuntime {
		t.Errorf("kind = %s, want runtime", ev.Kind)
	}

	// Two alerts on the same container collapse to one node...
	if len(ev.Nodes) != 1 {
		t.Fatalf("expected 1 container node, got %d", len(ev.Nodes))
	}
	n := ev.Nodes[0]
	if !n.Bool(ontology.PropRuntimeAlert) {
		t.Error("node should carry runtime_alert=true")
	}
	// ...keeping, of two that fired together, the more severe (Critical over Warning).
	if got := n.Properties[ontology.PropRuntimePriority]; got != "Critical" {
		t.Errorf("priority = %v, want Critical", got)
	}
	if got, _ := n.Properties[ontology.PropRuntimeRule].(string); !strings.Contains(got, "shell") {
		t.Errorf("rule = %v, want the shell rule", got)
	}

	// Its id must be the one the Kubernetes dump gives the pod, namespace/pod, so the
	// runtime alert lands on the node the dump describes. This used to expect the
	// container's own name - an id no other collector produces - and passed while no
	// alert ever reached a discovered workload; identity_test.go runs the two together.
	if want := ontology.NewID(ontology.LabelContainer, "prod/payments-7d9c8f"); n.ID != want {
		t.Errorf("container id = %s, want %s", n.ID, want)
	}
	if n.Name != "payments-7d9c8f" || n.Properties["container_name"] != "payments" {
		t.Errorf("node named %q (container %v), want the pod's name with the container kept as a property",
			n.Name, n.Properties["container_name"])
	}
}

// Outside Kubernetes there is no pod to key on, and the container's name is the id.
func TestAContainerOutsideKubernetesKeepsItsName(t *testing.T) {
	events, err := New().Parse(strings.NewReader(
		`{"rule":"r","priority":"Warning","output_fields":{"container.name":"web"}}`), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := events[0].Nodes[0]; n.ID != ontology.NewID(ontology.LabelContainer, "web") || n.Name != "web" {
		t.Errorf("node = %s %q, want the container's own name", n.ID, n.Name)
	}
}

// An alert of what runs in no container is of the machine, and Falco says beside it which. All
// machines were one container, "host". A container somebody named host is a container.
func TestAnAlertOfAMachineIsOnThatMachine(t *testing.T) {
	alert := func(hostname, fields string) string {
		return `{"hostname":"` + hostname + `","rule":"r","priority":"Error","output_fields":{` + fields + `}}`
	}
	const host = `"container.id":"host","container.name":"host"`
	var notes ingestion.Notes
	events, err := New().Parse(strings.NewReader(alert("node-a", host)+alert("node-b", `"container.id":"host"`)+alert("node-a", host)+
		alert("node-a", `"container.id":"3f1c2a9b7d10","container.name":"host"`)), ingestion.Options{Cluster: "prod", Notes: &notes})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, n := range events[0].Nodes {
		if !n.Bool(ontology.PropRuntimeAlert) {
			t.Errorf("%s carries no alert: %v", n.Name, n.Properties)
		}
		got[n.ID] = string(n.Label) + " " + n.Name
	}
	want := map[string]string{
		ingestion.KubeID(ontology.LabelVirtualMachine, "prod", "node-a"): "VirtualMachine node-a",
		ingestion.KubeID(ontology.LabelVirtualMachine, "prod", "node-b"): "VirtualMachine node-b",
		ontology.NewID(ontology.LabelContainer, "host"):                  "Container host",
	}
	if !maps.Equal(got, want) || notes.Warnings != nil {
		t.Errorf("the alerts are on %v, with the remarks %q; want %v and none", got, notes.Warnings, want)
	}

	// Without the name there is nothing better than before, and the answer says so.
	events, err = New().Parse(strings.NewReader(alert("", host)+alert("", host)), ingestion.Options{Notes: &notes})
	if err != nil {
		t.Fatal(err)
	}
	if n := events[0].Nodes; len(n) != 1 || n[0].Name != "host" || len(notes.Warnings) != 1 || !strings.HasPrefix(notes.Warnings[0], "2 alert(s) of a machine do not say which") {
		t.Errorf("the alerts are on %v, with the remarks %q; want one node, host, and a remark on the two", n, notes.Warnings)
	}
}

func TestParseNDJSON(t *testing.T) {
	nd := `{"rule":"r1","priority":"Warning","output_fields":{"container.name":"a"}}
{"rule":"r2","priority":"Critical","output_fields":{"container.name":"b"}}`
	events, err := New().Parse(strings.NewReader(nd), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events[0].Nodes) != 2 {
		t.Fatalf("expected 2 container nodes from NDJSON, got %d", len(events[0].Nodes))
	}
}

// A single pretty-printed alert (multi-line JSON) must decode like a compact one.
func TestParsePrettyPrintedAlert(t *testing.T) {
	pretty := `{
  "rule": "Terminal shell in container",
  "priority": "Notice",
  "output_fields": {
    "container.name": "payments"
  }
}`
	events, err := New().Parse(strings.NewReader(pretty), ingestion.Options{})
	if err != nil {
		t.Fatalf("pretty-printed alert rejected: %v", err)
	}
	if len(events) == 0 || len(events[0].Nodes) != 1 {
		t.Fatalf("expected 1 container node from pretty-printed alert, got %+v", events)
	}
}

// Falco also logs: its levels Informational and Debug are for that, and mark nothing.
func TestOnlyAnAlertFromNoticeOnMarksItsContainer(t *testing.T) {
	for priority, marks := range map[string]bool{"Debug": false, "Informational": false, "INFO": false,
		"Notice": true, "Warning": true, "Emergency": true} {
		events, err := New().Parse(strings.NewReader(
			`{"rule":"r","priority":"`+priority+`","output_fields":{"container.name":"web","container.image":"web:1"}}`), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		n := events[0].Nodes[0]
		if _, says := n.Properties[ontology.PropRuntimeRule]; n.Bool(ontology.PropRuntimeAlert) != marks || says != marks {
			t.Errorf("%s: %v, want an alert: %v", priority, n.Properties, marks)
		}
		if n.Properties[ontology.PropImageRef] != "web:1" {
			t.Errorf("%s: the container it names is described either way, got %v", priority, n.Properties)
		}
	}
}

// Of several alerts on one container the latest is kept, whatever their order in the report,
// and its time goes with it: it says for how long it counts.
func TestTheLatestAlertOnAContainerIsKept(t *testing.T) {
	alert := func(rule, priority, at string) string {
		return `{"rule":"` + rule + `","priority":"` + priority + `","time":"` + at + `","output_fields":{"container.name":"web"}}`
	}
	first := alert("first", "Critical", "2026-12-28T10:00:00.123456789Z")
	last := alert("last", "Warning", "2026-12-28T14:05:00+02:00") // 12:05 UTC
	debug := alert("log", "Debug", "2026-12-28T15:00:00Z")
	undated := alert("undated", "Notice", "")
	for _, c := range []struct{ report, rule, at string }{
		{first + last, "last", "2026-12-28T14:05:00+02:00"},
		{last + first + debug, "last", "2026-12-28T14:05:00+02:00"},
		{debug + first, "first", "2026-12-28T10:00:00.123456789Z"},
		{undated + last, "undated", ""}, // it fired as it was sent
	} {
		events, err := New().Parse(strings.NewReader(c.report), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if p := events[0].Nodes[0].Properties; p[ontology.PropRuntimeRule] != c.rule || p[ontology.PropRuntimeAlertAt] != c.at {
			t.Errorf("%s: kept %v at %v, want %s at %s", c.report, p[ontology.PropRuntimeRule], p[ontology.PropRuntimeAlertAt], c.rule, c.at)
		}
	}
}

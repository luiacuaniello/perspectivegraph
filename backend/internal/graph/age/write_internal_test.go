package age

import (
	"reflect"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The refresh is a quarter of the TTL, so a stamp lags the truth by a fraction of what the
// pruner waits, at most an hour; with pruning off, an hour.
func TestStampRefresh(t *testing.T) {
	for ttl, want := range map[time.Duration]time.Duration{
		0:                  time.Hour,
		-time.Minute:       time.Hour,
		time.Hour:          15 * time.Minute,
		2 * time.Hour:      30 * time.Minute,
		4 * time.Hour:      time.Hour,
		7 * 24 * time.Hour: time.Hour,
	} {
		if got := StampRefresh(ttl); got != want {
			t.Errorf("StampRefresh(%v) = %v, want %v", ttl, got, want)
		}
	}
	var s Store
	s.SetStampRefresh(-time.Second)
	if s.refresh() != 0 {
		t.Errorf("a negative refresh is stored as %v, want 0", s.refresh())
	}
}

func mustProps(t *testing.T, m map[string]any) props {
	t.Helper()
	p, err := renderProps(m)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Two writes of one element in a batch merge as two `SET +=` in a row did: the second's
// keys win, a key it removes is removed whatever the first set, and a key it sets again
// after the first removed it is set.
func TestOverlayIsTwoMergesInARow(t *testing.T) {
	first := mustProps(t, map[string]any{"a": 1, "b": "x", "c": nil})
	second := mustProps(t, map[string]any{"b": "y", "a": nil, "c": true})
	got := first.overlay(second)
	if want := (map[string]string{"b": `"y"`, "c": "true"}); !reflect.DeepEqual(got.set, want) {
		t.Errorf("set = %v, want %v", got.set, want)
	}
	if want := []string{"a"}; !reflect.DeepEqual(got.remove, want) {
		t.Errorf("remove = %v, want %v", got.remove, want)
	}
	if got.mapText() != `{"b": "y", "c": true}` {
		t.Errorf("mapText = %s", got.mapText())
	}
	if removeText(got.remove) != `["a"]` || removeText(nil) != "[]" {
		t.Errorf("removeText = %s / %s", removeText(got.remove), removeText(nil))
	}
	kept := got.without([]string{"c", "a"})
	if len(kept.set) != 1 || len(kept.remove) != 0 {
		t.Errorf("without kept %+v", kept)
	}
}

// classify decides what a write does to a stored row, and a wrong "unchanged" loses a
// write: every way a row can differ must read as a change.
func TestClassify(t *testing.T) {
	const hour = time.Hour
	stored := `{"id": "n1", "name": "web", "port": 443, "seen_at": 1700000000.0, "last_seen": 1700000000, "tags": ["a", "b"], "on": true}`
	for _, c := range []struct {
		name    string
		write   map[string]any
		drop    []string
		refresh time.Duration
		want    change
	}{
		{"the same values", map[string]any{"name": "web", "port": 443}, nil, hour, unchanged},
		{"a number written as a float", map[string]any{"port": 443.0, "seen_at": int64(1_700_000_000)}, nil, hour, unchanged},
		{"a float AGE printed with a .0", map[string]any{"seen_at": 1.7e9}, nil, hour, unchanged},
		{"nothing at all", map[string]any{}, nil, hour, unchanged},
		{"a list and a bool, equal", map[string]any{"on": true}, nil, hour, unchanged},
		{"a value changed", map[string]any{"name": "api"}, nil, hour, modified},
		{"a number changed", map[string]any{"port": 444}, nil, hour, modified},
		{"a type changed", map[string]any{"port": "443"}, nil, hour, modified},
		{"a key added", map[string]any{"region": "eu"}, nil, hour, modified},
		{"a stored key removed", map[string]any{"port": nil}, nil, hour, modified},
		{"an absent key removed", map[string]any{"region": nil}, nil, hour, unchanged},
		{"a guess label dropped", map[string]any{}, []string{"on"}, hour, modified},
		{"an absent guess label dropped", map[string]any{}, []string{"resolution_method"}, hour, unchanged},
		{"the same stamp", map[string]any{ontology.PropLastSeen: int64(1_700_000_000)}, nil, hour, unchanged},
		{"a stamp younger than the refresh", map[string]any{ontology.PropLastSeen: int64(1_700_000_000 + 600)}, nil, hour, unchanged},
		{"a stamp as old as the refresh", map[string]any{ontology.PropLastSeen: int64(1_700_000_000 + 3600)}, nil, hour, stampOnly},
		{"any new stamp, with no refresh", map[string]any{ontology.PropLastSeen: int64(1_700_000_001)}, nil, 0, stampOnly},
		{"a stamp and a value", map[string]any{ontology.PropLastSeen: int64(1_700_000_001), "port": 80}, nil, hour, modified},
	} {
		if got := classify(stored, mustProps(t, c.write), c.drop, c.refresh); got != c.want {
			t.Errorf("%s: classify = %v, want %v", c.name, got, c.want)
		}
	}
	// A row with no stamp gets one: it would never be pruned otherwise.
	if got := classify(`{"id": "n1"}`, mustProps(t, map[string]any{ontology.PropLastSeen: int64(1)}), nil, hour); got != stampOnly {
		t.Errorf("an unstamped row: classify = %v, want stampOnly", got)
	}
	// What JSON cannot read is taken as changed: a write made for nothing, never one lost.
	for _, raw := range []string{`{"n": 1::numeric}`, `{"x": NaN}`, `not a map`, `[1]`} {
		if got := classify(raw, mustProps(t, map[string]any{"n": 1}), nil, hour); got != modified {
			t.Errorf("classify(%s) = %v, want modified", raw, got)
		}
	}
}

// A vertex listed twice in a batch is one write, merged in order; an empty name is not
// written, so a stub never erases the stored one; a label off the ontology fails the batch.
func TestPrepareVertices(t *testing.T) {
	labels, err := prepareVertices([]ontology.Node{
		{ID: "a", Label: ontology.LabelContainer, Name: "first", Properties: map[string]any{"x": 1, "y": 2}},
		{ID: "b", Label: ontology.LabelBucket},
		{ID: "a", Label: ontology.LabelContainer, Properties: map[string]any{"x": 3, "y": nil}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 || labels[0].label != ontology.LabelContainer || len(labels[0].vertices) != 1 {
		t.Fatalf("grouped as %+v", labels)
	}
	a := labels[0].vertices[0].props
	if a.mapText() != `{"name": "first", "x": 3}` || !reflect.DeepEqual(a.remove, []string{"y"}) {
		t.Errorf("a merged as %s, removing %v", a.mapText(), a.remove)
	}
	if b := labels[1].vertices[0].props; b.mapText() != "{}" {
		t.Errorf("a nameless stub writes %s", b.mapText())
	}
	if _, err := prepareVertices([]ontology.Node{{ID: "x", Label: "Nope"}}); err == nil {
		t.Error("an unknown label was accepted")
	}
}

// An edge's probability is clamped as it always was; a guess carries its stamp apart, the
// one thing it may write over a fact; a type off the ontology fails the batch.
func TestPrepareEdge(t *testing.T) {
	h, err := prepareEdge(ontology.Edge{Type: ontology.EdgeAssumes, From: "a", To: "b", ExploitProbability: 0,
		Properties: map[string]any{ontology.PropResolutionMethod: "name", ontology.PropLastSeen: int64(42)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !h.inferred || h.props.set["p"] != "0.01" || h.stamp.mapText() != `{"last_seen": 42}` {
		t.Errorf("a guess prepared as %+v / %s", h, h.stamp.mapText())
	}
	at := time.Unix(7, 0)
	h, err = prepareEdge(ontology.Edge{Type: ontology.EdgeAssumes, From: "a", To: "b", ExploitProbability: 3}, &at)
	if err != nil {
		t.Fatal(err)
	}
	if h.inferred || h.props.set["p"] != "1" || len(h.stamp.set) != 0 || h.at != &at {
		t.Errorf("a fact prepared as %+v", h)
	}
	if _, err := prepareEdge(ontology.Edge{Type: "NOPE", From: "a", To: "b"}, nil); err == nil {
		t.Error("an unknown edge type was accepted")
	}
}

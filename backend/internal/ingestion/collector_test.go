package ingestion

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func asset(id string, props map[string]any) ontology.Node {
	return ontology.Node{ID: id, Label: ontology.LabelContainer, Name: id, Properties: props}
}

func reading(nodes ...ontology.Node) []ontology.Event { return []ontology.Event{{Nodes: nodes}} }

func exposed(is bool) map[string]any {
	return map[string]any{ontology.PropNetworkExposed: is, ontology.PropExposure: "as read", "team": "web"}
}

// What an estate says of an asset settles what is asked of it, and nothing else: a role an
// identity provider lists says nothing of what the role may do, nor an address of who gets to it.
func TestDescribes(t *testing.T) {
	for _, c := range []struct {
		name  string
		props map[string]any
		of    Aspect
		want  bool
	}{
		{"an open asset, of its reach", exposed(true), Reach, true},
		{"a closed asset, of its reach", exposed(false), Reach, true},
		{"an asset by its address, of its reach", map[string]any{"private_ip": "10.0.0.1"}, Reach, false},
		{"a role whose policies were read, of what it may do", map[string]any{ontology.PropPoliciesRead: true}, Grants, true},
		{"an administrator, of what it may do", map[string]any{"admin": true}, Grants, true},
		{"a role by its ARN, of what it may do", map[string]any{ontology.PropARN: "arn:aws:iam::123456789012:role/app"}, Grants, false},
		{"a role that is no administrator, of what it may do", map[string]any{"admin": false}, Grants, false},
		{"a store with nothing said of it, of what it holds", nil, Content, false},
		{"a store by its name, of what it holds", map[string]any{"bucket": "exports"}, Content, true},
		{"a store no block closes, of who gets to it without one", map[string]any{ontology.PropNetworkExposed: false, "public_blocked_by": ""}, Unblocked, true},
		{"a store a block closes, of who gets to it without one", map[string]any{ontology.PropNetworkExposed: false, "public_blocked_by": "account"}, Unblocked, false},
		{"a store whose block is not said, of who gets to it without one", map[string]any{ontology.PropNetworkExposed: false}, Unblocked, false},
		{"a store whose reach is not said, of who gets to it without a block", map[string]any{"public_blocked_by": ""}, Unblocked, false},
	} {
		if got := Describes(asset("a", c.props), c.of); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// An asset taken for one thing alone keeps its name: Whole gives it back, with what it was
// taken for.
func TestApartIsUndoneByWhole(t *testing.T) {
	if asset, what := Whole(Apart("role:app", "policy x")); asset != "role:app" || what != "policy x" {
		t.Errorf("Whole(Apart) = %q, %q", asset, what)
	}
	if asset, what := Whole("role:app"); asset != "role:app" || what != "" {
		t.Errorf("Whole of an id nobody took apart = %q, %q", asset, what)
	}
	if Apart("a", "x") == Apart("a", "y") {
		t.Error("two things supposed of an asset share an id")
	}
}

// What a change says of an asset's reach is left to the estate where the change does not
// settle it and the estate says it, open or closed; what it says besides stays.
func TestLeaveToEstate(t *testing.T) {
	estate := map[string]ontology.Node{
		"open":   asset("open", exposed(true)),
		"shut":   asset("shut", exposed(false)),
		"merely": asset("merely", map[string]any{"private_ip": "10.0.0.1"}),
		"other":  asset("other", exposed(true)),
	}
	lookup := func(id string) (ontology.Node, bool) { n, ok := estate[id]; return n, ok }
	given := reading(asset("open", exposed(false)), asset("shut", exposed(true)), asset("merely", exposed(false)), asset("absent", exposed(false)), asset("other", exposed(false)))
	was := maps.Clone(given[0].Nodes[0].Properties)

	left := LeaveToEstate(given, []string{"open", "shut", "merely", "absent"}, lookup)
	for _, n := range left[0].Nodes {
		_, says := n.Properties[ontology.PropNetworkExposed]
		_, how := n.Properties[ontology.PropExposure]
		if want := n.ID != "open" && n.ID != "shut"; says != want || how != want {
			t.Errorf("%s keeps what the change says of its reach: %v %v, want %v", n.ID, says, how, want)
		}
		if n.Properties["team"] != "web" {
			t.Errorf("%s loses what the change says besides: %v", n.ID, n.Properties)
		}
	}
	if !reflect.DeepEqual(given[0].Nodes[0].Properties, was) {
		t.Errorf("the events given were changed: %v", given[0].Nodes[0].Properties)
	}
}

// A guess of how things stand gives way to an estate that says how they do: an edge of the
// same kind, from the same asset, wherever it leads.
func TestUnguessed(t *testing.T) {
	assumes := func(from, to string) ontology.Edge {
		return ontology.Edge{Type: ontology.EdgeAssumes, From: from, To: to}
	}
	guess, known := assumes("api", "old"), assumes("worker", "app")
	change := Change{
		Before:   []ontology.Event{{Edges: []ontology.Edge{guess, known}}},
		Supposed: []Supposition{{Why: "guessed", Before: Part{Guessed: []ontology.Edge{guess}}}, {Why: "of another thing"}},
	}
	for _, c := range []struct {
		name   string
		estate []ontology.Edge
		stays  bool
	}{
		{"nothing said", nil, true},
		{"the same", []ontology.Edge{guess}, false},
		{"another", []ontology.Edge{assumes("api", "admin")}, false},
		{"of another asset", []ontology.Edge{assumes("worker", "app")}, true},
		{"an edge of another kind", []ontology.Edge{{Type: ontology.EdgeRoutesTo, From: "api", To: "old"}}, true},
	} {
		got := Unguessed(change, c.estate)
		if stays := slices.Contains(edgeIDs(got.Before[0].Edges), "api>old"); stays != c.stays {
			t.Errorf("%s: the guessed edge stays %v, want %v", c.name, stays, c.stays)
		}
		if !slices.Contains(edgeIDs(got.Before[0].Edges), "worker>app") {
			t.Errorf("%s: an edge nobody guessed is gone", c.name)
		}
		if want := map[bool]int{true: 2, false: 1}[c.stays]; len(got.Supposed) != want {
			t.Errorf("%s: %d suppositions, want %d", c.name, len(got.Supposed), want)
		}
		if len(change.Before[0].Edges) != 2 || len(change.Supposed) != 2 {
			t.Fatalf("%s: the change given was changed", c.name)
		}
	}
}

func edgeIDs(edges []ontology.Edge) (out []string) {
	for _, e := range edges {
		out = append(out, e.From+">"+e.To)
	}
	return out
}

// The changes of one run say of an asset what one of them all would: it is open where any
// says so. One that takes a block off it says it was closed until then, whatever the others
// say that do not know of the block.
func TestTogether(t *testing.T) {
	closed, open := reading(asset("a", exposed(false))), reading(asset("a", exposed(true)))
	unblocks := []Supposition{{Why: "its block taken off", Node: "a", Of: Unblocked}}
	says := func(events []ontology.Event) (out []any) { // of a's reach, in order
		for _, ev := range events {
			for _, n := range ev.Nodes {
				if is, said := n.Properties[ontology.PropNetworkExposed]; said {
					out = append(out, is)
				}
			}
		}
		return out
	}
	for _, c := range []struct {
		name          string
		changes       []Change
		before, after []any
	}{
		{"one opens it", []Change{{Before: closed, After: closed}, {Before: closed, After: open}}, []any{false, false}, []any{true}},
		{"one opens it, first", []Change{{Before: closed, After: open}, {Before: closed, After: closed}}, []any{false, false}, []any{true}},
		{"one knew it open", []Change{{Before: open, After: open}, {Before: closed, After: closed}}, []any{true}, []any{true}},
		{"both leave it closed", []Change{{Before: closed, After: closed}, {Before: closed, After: closed}}, []any{false, false}, []any{false, false}},
		{"both have it open", []Change{{Before: open, After: open}, {Before: open, After: open}}, []any{true, true}, []any{true, true}},
		// Nothing then says it was open, which is to say it was not.
		{"one takes its block off", []Change{{Before: closed, After: closed, Supposed: unblocks}, {Before: open, After: open}}, nil, []any{true}},
		{"a block one takes off is no news to itself", []Change{{Before: open, After: open, Supposed: unblocks}, {}}, []any{true}, []any{true}},
	} {
		got := Together(c.changes)
		if before, after := says(got.Before), says(got.After); !reflect.DeepEqual(before, c.before) || !reflect.DeepEqual(after, c.after) {
			t.Errorf("%s: before %v, after %v; want %v, %v", c.name, before, after, c.before, c.after)
		}
	}

	both := Together([]Change{
		{Unknown: []string{"u1"}, Outside: []string{"o1"}, Supposed: []Supposition{{Why: "s1"}}, Replaced: map[string]string{"r1": "n1"}},
		{Unknown: []string{"u2"}, Outside: []string{"o2"}, Supposed: []Supposition{{Why: "s2"}}, Replaced: map[string]string{"r2": "n2"}},
	})
	if !slices.Equal(both.Unknown, []string{"u1", "u2"}) || !slices.Equal(both.Outside, []string{"o1", "o2"}) || len(both.Supposed) != 2 ||
		!maps.Equal(both.Replaced, map[string]string{"r1": "n1", "r2": "n2"}) {
		t.Errorf("what one of two changes says is lost: %+v", both)
	}
	alone := Change{Account: "123456789012", Settled: []string{"a"}, Before: closed, After: open}
	if got := Together([]Change{alone}); !reflect.DeepEqual(got, alone) {
		t.Errorf("one change alone is not itself: %+v", got)
	}
}

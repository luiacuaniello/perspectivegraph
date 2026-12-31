package analyzer

import (
	"testing"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// That no path is open is an all-clear only after a search: with something to look for, a place
// to start from and a pass that looked. Otherwise the reason is given, the one that asks for
// something to be done first.
func TestNoPathIsAnAllClearOnlyAfterASearch(t *testing.T) {
	node := func(id string, props ...string) ontology.Node {
		n := ontology.Node{ID: id, Name: id, Properties: map[string]any{}}
		for _, p := range props {
			n.Properties[p] = true
		}
		return n
	}
	lb, web := node("lb", ontology.PropInternetExposed), node("web")
	db := node("db", ontology.PropCrownJewel)
	open := node("open", ontology.PropCrownJewel, ontology.PropInternetExposed)
	searched := func(ids ...string) (r RiskSimulation) {
		for _, id := range ids {
			r.CrownJewels = append(r.CrownJewels, CrownJewelRisk{ID: id})
		}
		return r
	}
	leadTo := func(n ontology.Node) []AttackPath { return []AttackPath{{Nodes: []ontology.Node{lb, n}}} }
	const (
		public     = "1 sensitive asset(s) can be reached from the internet directly, without any path (see the policy violations)"
		noTarget   = "no asset is marked sensitive, so there was nothing to search a path to"
		noEntry    = "no asset is an entry point, as far as the engine knows, so there was nowhere to search a path from"
		unfinished = "the analysis of the sensitive assets and entry points has not finished yet"
		unlisted   = "1 sensitive asset(s) that this access may see can be reached by a path that goes through none of its applications"
	)
	for _, c := range []struct {
		name    string
		nodes   []ontology.Node
		risk    RiskSimulation
		others  []AttackPath
		limited bool
		want    string
	}{
		{"searched, and none found", []ontology.Node{lb, web, db}, searched("db"), nil, false, ""},
		{"searched, for a part of the graph", []ontology.Node{lb, web, db}, searched("db", "other"), nil, true, ""},
		{"nothing read", nil, RiskSimulation{}, nil, false, "no asset has been read yet"},
		{"nothing sensitive", []ontology.Node{lb, web}, RiskSimulation{}, nil, false, noTarget},
		{"no way in", []ontology.Node{web, db}, RiskSimulation{}, nil, false, noEntry},
		{"neither", []ontology.Node{web}, RiskSimulation{}, nil, false, noTarget},
		{"a public sensitive asset, alone", []ontology.Node{open}, searched("open"), nil, false, public},
		{"a public sensitive asset beside one that was searched for", []ontology.Node{lb, db, open}, searched("db", "open"), nil, false, public},
		{"marked after the last pass", []ontology.Node{lb, web, db}, RiskSimulation{}, nil, false, unfinished},
		{"leaked credentials are a way in", []ontology.Node{node("ci", ontology.PropCredentialExposed), db}, searched("db"), nil, false, ""},

		{"nothing sensitive in the part", []ontology.Node{lb, web}, searched("other"), nil, true,
			"no asset that this access may see is marked sensitive, so there was nothing to search a path to"},
		{"no way in to the part", []ontology.Node{web, db}, searched("db"), nil, true,
			"no asset that this access may see is an entry point, as far as the engine knows, so there was nowhere to search a path from"},
		{"a public sensitive asset in the part", []ontology.Node{open}, searched("open"), nil, true,
			"1 sensitive asset(s) that this access may see can be reached from the internet directly, without any path"},
		{"the pass searched for others only", []ontology.Node{lb, db}, searched("other"), nil, true,
			"the analysis of the sensitive assets and entry points that this access may see has not finished yet"},
		{"a path of others leads to one in the part", []ontology.Node{lb, web, db}, searched("db"), leadTo(db), true, unlisted},
		{"a path of others leads to a public one", []ontology.Node{open}, searched("open"), leadTo(open), true,
			"1 sensitive asset(s) that this access may see can be reached from the internet directly, without any path"},
		{"a path of others leads elsewhere", []ontology.Node{lb, web, db}, searched("db", "other"), leadTo(node("other", ontology.PropCrownJewel)), true, ""},
	} {
		if got := NotAllClear(c.nodes, c.others, c.risk, c.limited); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

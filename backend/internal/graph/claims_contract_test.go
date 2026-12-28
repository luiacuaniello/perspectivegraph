package graph_test

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Several sources can say one thing of an asset. Each takes back what it said itself, and
// what another one says stands.
func assertASourceTakesBackOnlyWhatItSaid(t *testing.T, s graph.Store) {
	t.Helper()
	o := newOrderedStore(t, s)
	o.start = o.start.Add(-6 * time.Hour) // a minute for each report, and all of them in the past
	minute := 0
	say := func(source, id string, props map[string]any) {
		t.Helper()
		minute++
		o.apply(ontology.Event{Source: source, Received: o.at(minute),
			Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket, Name: id, Properties: props}}})
	}
	node := func(id string) ontology.Node {
		t.Helper()
		nodes, _ := o.read()
		// An incremental read must hand out the same node as a full one.
		d, err := s.(graph.DeltaStore).SnapshotSince(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range d.Nodes {
			if n.ID == id {
				for _, key := range append(flags, ontology.PropCrownJewel, ontology.PropCrownJewelBasis) {
					if n.Properties[key] != nodes[id].Properties[key] {
						t.Errorf("%s of %s is %v in a delta and %v in a snapshot", key, id, n.Properties[key], nodes[id].Properties[key])
					}
				}
				return nodes[id]
			}
		}
		t.Fatalf("%s is not in the graph", id)
		return ontology.Node{}
	}

	for _, flag := range flags {
		id := "claim-" + flag
		want := func(when string, holds bool) {
			t.Helper()
			if got := node(id).Bool(flag); got != holds {
				t.Errorf("%s, %s: %v, want %v", flag, when, got, holds)
			}
		}
		say("claim-a", id, map[string]any{flag: true})
		say("claim-b", id, map[string]any{flag: false})
		want("one source says so and another does not", true)
		say("claim-b", id, map[string]any{flag: true})
		say("claim-a", id, map[string]any{flag: false})
		want("the first took it back and the other says it now", true)
		say("claim-a", id, nil)
		// A pull request describes a change that may never be merged. What it adds counts
		// for the merge gate, and what it would close is still open.
		push := func(sha string, says bool) {
			t.Helper()
			say("claim-b", id, map[string]any{flag: says, ontology.PropCommitSHA: sha})
		}
		push("c0ffee", false)
		want("a pull request would take it back", true)
		say("claim-b", id, map[string]any{flag: false})
		want("both took it back", false)
		push("c0ffee", true)
		want("a pull request opens it", true)
		say("claim-b", id, map[string]any{flag: false})
		want("what runs is closed, and the pull request is still open", true)
		push("c0ffee2", false)
		want("its second push closes it", false)
		push("c0ffee3", true)
		push("c0ffee4", false)
		want("another push took back what the one before it said", false)
		push("c0ffee5", true)
		say("claim-a", id, map[string]any{ontology.PropCommitSHA: "beef"})
		want("another pull request, which says nothing of it", true)
		say("claim-b", id, map[string]any{flag: true})
		say("claim-b", id, map[string]any{flag: false})
		want("it was merged, ran, and was closed by hand", false)
		push("c0ffee6", true)
		minute++
		o.apply(ontology.Event{Source: "claim-b", Received: o.at(minute), Merged: true, Nodes: []ontology.Node{{ID: id,
			Label: ontology.LabelBucket, Properties: map[string]any{flag: true, ontology.PropCommitSHA: "c0ffee6"}}}})
		want("the merge opens it", true)
		say("claim-b", id, map[string]any{flag: false})
		want("the merge opened it, and it was closed since", false)
		say("claim-b", id, map[string]any{flag: true, ontology.PropPRNumber: 1000000})
		want("a pull request with a number and no commit", true)
		say("claim-b", id, map[string]any{flag: false, ontology.PropPRNumber: 1000000})
		want("its next push closes it", false)

		// Each pull request has its own word, and only its own answer takes it back.
		change := func(source string, number int, answer ...bool) map[string]any {
			t.Helper()
			props := map[string]any{ontology.PropPRNumber: number, ontology.PropCommitSHA: fmt.Sprint("c0de", number)}
			for _, says := range answer {
				props[flag] = says
			}
			if source != "" {
				say(source, id, props)
			}
			return props
		}
		change("claim-b", 1, true)
		change("claim-a", 2)
		want("another one, which another source reads and does not know of the flag", true)
		change("claim-b", 2, false)
		want("another one is without it", true)
		change("claim-a", 1, false)
		want("another source does not see it", true)
		change("claim-b", 2, true)
		change("claim-b", 1, false)
		want("the first of two is closed", true)
		change("claim-b", 2, false)
		want("the second too", false)
		// The pipeline of the main branch has a commit and no number.
		change("claim-b", 1, true)
		push("main1", false)
		want("the main branch is without it, and the pull request is open", true)
		push("main2", true)
		push("main3", false)
		want("it was merged, and closed in the main branch", false)
		change("claim-b", 1, true)
		push("c0ffee8", true)
		say("claim-a", id, map[string]any{flag: true})
		say("claim-a", id, map[string]any{flag: false})
		want("another source saw it run, and closed", false)
		// An asset that a change only refers to has no stamp of its own.
		refers := func(says bool) {
			t.Helper()
			minute++
			o.apply(ontology.Event{Source: "claim-b", Received: o.at(minute), Nodes: []ontology.Node{
				{ID: "claim-repo", Label: ontology.LabelRepository, Properties: map[string]any{ontology.PropPRNumber: 3}},
				{ID: id, Label: ontology.LabelBucket, Properties: map[string]any{flag: says}}}})
		}
		refers(true)
		want("a change that refers to it", true)
		say("claim-b", id, map[string]any{flag: false})
		push("main4", false)
		want("what runs is closed, the main branch too, and that change is open", true)
		refers(false)
		want("its next push is without it", false)
		// Held up on the way, an older push does not go over a later one, or over another change.
		received := func(minute, number int, says bool) {
			t.Helper()
			o.apply(ontology.Event{Source: "claim-b", Received: o.at(minute), Nodes: []ontology.Node{
				{ID: id, Label: ontology.LabelBucket, Properties: change("", number, says)}}})
		}
		received(minute+2, 4, true)
		received(minute+1, 4, false)
		want("the push before was without it", true)
		received(minute+5, 4, false)
		received(minute+4, 4, true)
		want("the push before had it", false)
		received(minute+6, 5, true)
		received(minute+9, 4, false)
		received(minute+8, 5, false)
		want("late, after another change, it takes back its own", false)
		received(minute+12, 4, true)
		received(minute+13, 5, false)
		received(minute+11, 4, false)
		want("late, after another change, it does not go over its own later word", true)
		received(minute+14, 4, false)
		minute += 14
		// Applied after a dump that was received later: its stamp and its word count all the same.
		minute++
		o.apply(ontology.Event{Source: "claim-b", Received: o.at(minute), Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket,
			Properties: map[string]any{flag: false}}}})
		o.apply(ontology.Event{Source: "claim-b", Received: o.at(minute - 1), Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket,
			Properties: map[string]any{flag: true, ontology.PropCommitSHA: "c0ffee7"}}}})
		if sha := node(id).Properties[ontology.PropCommitSHA]; sha != "c0ffee7" {
			t.Errorf("%s: a dump that overtook the pull request took its stamp away: %v", flag, sha)
		}
		want("a dump overtook the pull request", true)
		push("c0ffee7", false)
		want("the same commit read again, without it", false)
		say("claim-a", id, map[string]any{flag: true})
		want("the first says it again", true)
		// A report of a from before it closed the asset, held up on the way.
		say("claim-a", id, map[string]any{flag: false})
		o.apply(ontology.Event{Source: "claim-a", Received: o.at(minute - 1),
			Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket, Properties: map[string]any{flag: true}}}})
		want("a report from before it was taken back came late", false)
	}

	jewel := func(says bool, basis string) map[string]any {
		props := map[string]any{ontology.PropCrownJewel: says}
		if basis != "" {
			props[ontology.PropCrownJewelBasis] = basis
		}
		return props
	}
	want := func(id, when string, holds bool, basis any) {
		t.Helper()
		if n := node(id); n.Bool(ontology.PropCrownJewel) != holds || n.Properties[ontology.PropCrownJewelBasis] != basis {
			t.Errorf("%s, %s: a crown jewel = %v by %v, want %v by %v", id, when,
				n.Bool(ontology.PropCrownJewel), n.Properties[ontology.PropCrownJewelBasis], holds, basis)
		}
	}
	// The strongest reason is the one given, in whatever order they come.
	say("claim-a", "claim-jewel", jewel(true, "classified:macie:pii"))
	say("claim-b", "claim-jewel", jewel(true, ontology.CrownJewelBasisTagged))
	say("claim-c", "claim-jewel", jewel(true, ""))
	say("claim-b", "claim-jewel", jewel(true, "inferred:customer"))
	want("claim-jewel", "for four reasons", true, "classified:macie:pii")
	say("claim-c", "claim-jewel", jewel(false, "classified:dlp:public"))
	want("claim-jewel", "another classifier found nothing", true, "classified:macie:pii")
	say("claim-c", "claim-jewel", jewel(false, "classified:macie:public"))
	want("claim-jewel", "the classifier took it back", true, ontology.CrownJewelBasisTagged)
	say("claim-c", "claim-role", jewel(true, ""))
	say("claim-b", "claim-role", jewel(true, "inferred:customer"))
	want("claim-role", "by a source itself, and by its name", true, nil)
	say("claim-c", "claim-role", jewel(false, ""))
	want("claim-role", "the source took it back", true, "inferred:customer")

	// What was stored before a source's word was kept apart holds until whoever said it gives
	// an answer: the one the basis names, or any source where nothing says who it was.
	for _, before := range []struct{ id, basis, others, own string }{
		{"claim-old-role", "", "classified:macie:public", ""},
		{"claim-old-tag", ontology.CrownJewelBasisTagged, "", "tagged"},
		{"claim-old-class", "classified:macie:pii", "classified:dlp:public", "classified:macie:public"},
		{"claim-old-kind", "classified:pii", ontology.CrownJewelBasisTagged, "classified:public"},
		{"claim-old-name", "classified:dlp:pii", "classified:dlp2:public", "classified:dlp:public"},
		{"claim-old-colon", "classified:aws:macie:pii", "classified:aws:dlp:public", "classified:aws:macie:public"},
	} {
		if err := s.UpsertNode(context.Background(), ontology.Node{ID: before.id, Label: ontology.LabelBucket, Name: before.id,
			Properties: graph.MergeProps(jewel(true, before.basis), map[string]any{ontology.PropInternetExposed: true, ontology.PropLastSeen: o.at(0).Unix()})}); err != nil {
			t.Fatal(err)
		}
		var basis any
		if before.basis != "" {
			basis = before.basis
		}
		say("claim-a", before.id, jewel(false, before.others))
		want(before.id, "somebody else said no", true, basis)
		if before.basis != "" && before.basis != "classified:pii" { // whose word it is, is known
			say("claim-a", before.id, jewel(true, "inferred:customer"))
			say("claim-a", before.id, jewel(false, "inferred:customer"))
			want(before.id, "a guess came and went", true, basis)
		}
		if !node(before.id).InternetExposed() {
			t.Errorf("%s: a report that says nothing of the exposure took it back", before.id)
		}
		say("claim-a", before.id, jewel(false, before.own))
		want(before.id, "whoever said it said no", false, nil)
		say("claim-a", before.id, map[string]any{ontology.PropInternetExposed: false})
		if node(before.id).InternetExposed() {
			t.Errorf("%s: the old exposure cannot be taken back", before.id)
		}
	}

	say("claim-c", "claim-answered", jewel(true, "classified:macie:pii"))
	say("claim-c", "claim-answered", jewel(false, "classified:macie:public"))
	say("claim-a", "claim-answered", jewel(true, "inferred:customer"))
	say("claim-a", "claim-answered", jewel(false, "inferred:customer"))
	want("claim-answered", "the classifier took it back, and a guess came and went", false, nil)

	// A pull request's crown jewel is one by the reason it gives, beside what runs.
	say("claim-c", "claim-planned", jewel(false, ""))
	say("claim-c", "claim-planned", graph.MergeProps(jewel(true, "classified:macie:pii"), map[string]any{ontology.PropPRNumber: 1000000}))
	want("claim-planned", "a pull request adds it", true, "classified:macie:pii")
	say("claim-c", "claim-planned", jewel(false, "classified:macie:public"))
	want("claim-planned", "the classifier read what runs", true, "classified:macie:pii")
	say("claim-c", "claim-planned", graph.MergeProps(jewel(false, "classified:macie:public"), map[string]any{ontology.PropPRNumber: 1000000}))
	want("claim-planned", "the pull request takes it back", false, nil)

	// What runs says the same when its reason is no weaker: a guess does not end what a pull
	// request would have a classifier find.
	say("claim-c", "claim-better", jewel(true, "inferred:customer"))
	say("claim-c", "claim-better", graph.MergeProps(jewel(true, "classified:macie:pii"), map[string]any{ontology.PropPRNumber: 1000000}))
	say("claim-c", "claim-better", jewel(true, "inferred:customer"))
	want("claim-better", "a guess was made again", true, "classified:macie:pii")
	say("claim-c", "claim-better", graph.MergeProps(jewel(true, "inferred:customer"), map[string]any{ontology.PropCommitSHA: "main5"}))
	want("claim-better", "so it was in the main branch", true, "classified:macie:pii")
	say("claim-c", "claim-better", jewel(true, "classified:macie:pii"))
	say("claim-c", "claim-better", jewel(false, "classified:macie:public"))
	want("claim-better", "the classifier found it, and does not any more", true, "inferred:customer")

	pf, ok := s.(graph.PathStore)
	if !ok {
		return
	}
	// A search inside the database goes by the same answers.
	const door, safe = "claim-door", "claim-safe"
	open := map[string]any{ontology.PropInternetExposed: true}
	say("claim-a", door, open)
	say("claim-a", safe, jewel(true, ""))
	o.apply(ontology.Event{Source: "claim-a", Received: o.at(minute), Edges: []ontology.Edge{
		{Type: ontology.EdgeRoutesTo, From: door, To: safe, ExploitProbability: 0.9}}})
	for _, step := range []struct {
		id    string
		props map[string]any
		found bool
	}{{door, open, true}, {safe, jewel(false, ""), false}, {safe, jewel(true, ""), true}, {door, map[string]any{ontology.PropInternetExposed: false}, false}} {
		say("claim-a", step.id, step.props)
		paths, err := pf.CriticalPaths(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		found := slices.ContainsFunc(paths, func(p graph.RawPath) bool { return p.Nodes[0].ID == door && p.Nodes[1].ID == safe })
		if found != step.found {
			t.Errorf("with %s = %v the route to the crown jewel is found: %v, want %v", step.id, step.props, found, step.found)
		}
	}
	// Nor does it miss what only a pull request said, which is stored apart.
	change := func(props map[string]any) map[string]any {
		return graph.MergeProps(props, map[string]any{ontology.PropCommitSHA: "c0ffee"})
	}
	minute++
	o.apply(ontology.Event{Source: "claim-a", Received: o.at(minute), Nodes: []ontology.Node{
		{ID: "claim-new-door", Label: ontology.LabelBucket, Properties: change(open)},
		{ID: "claim-new-safe", Label: ontology.LabelBucket, Properties: change(jewel(true, ""))},
	}, Edges: []ontology.Edge{{Type: ontology.EdgeRoutesTo, From: "claim-new-door", To: "claim-new-safe", ExploitProbability: 0.9}}})
	paths, err := pf.CriticalPaths(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(paths, func(p graph.RawPath) bool { return p.Nodes[0].ID == "claim-new-door" }) {
		t.Error("the route that a pull request adds is not found")
	}
}

// What a source said of an asset lasts as long as the source stands by it. Its next complete
// report of the scope that names the asset and says nothing of it any more takes it back, and
// so does the time to live. What anybody else says stands.
func assertAClaimLastsAsLongAsItsSourceStandsByIt(t *testing.T, s graph.Store) {
	t.Helper()
	o := newOrderedStore(t, s)
	ctx := context.Background()
	report := func(source, scope string, minute int, id string, props map[string]any) graph.SweepStats {
		t.Helper()
		o.apply(ontology.Event{Source: source, Received: o.at(minute), Snapshot: &ontology.Snapshot{Scope: scope, Taken: o.at(minute)},
			Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket, Name: id, Properties: props}}})
		return o.sweep(source, scope, o.at(minute))
	}
	epoch := func() int64 {
		t.Helper()
		e, err := s.(graph.RemovalEpocher).RemovalEpoch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	want := func(when, id, flag string, holds bool, basis any) {
		t.Helper()
		nodes, _ := o.read()
		if n, ok := nodes[id]; !ok || n.Bool(flag) != holds || n.Properties[ontology.PropCrownJewelBasis] != basis {
			t.Errorf("%s: %s of %s = %v by %v (in the graph: %v), want %v by %v", when, flag, id,
				n.Bool(flag), n.Properties[ontology.PropCrownJewelBasis], ok, holds, basis)
		}
	}
	const public, crown = ontology.PropPublicAccess, ontology.PropCrownJewel
	yes := map[string]any{public: true}

	for _, scope := range []string{"account:1", "account:1/part"} {
		id := "stand-" + scope
		report("stand-a", scope, 1, id, yes)
		before := epoch()
		if stats := report("stand-a", scope, 2, id, yes); stats.Claims != 0 || epoch() != before {
			t.Errorf("a claim made again was withdrawn: %+v", stats)
		}
		want("said twice", id, public, true, nil)
		if stats := report("stand-a", scope, 3, id, nil); stats.Claims != 1 || stats.Nodes != 0 || epoch() == before {
			t.Errorf("a claim its source leaves out: %+v, epoch moved: %v", stats, epoch() != before)
		}
		want("left out", id, public, false, nil)
	}

	// Two sources, then two scopes of one: each takes back its own.
	report("stand-a", "account:2", 4, "stand-both", yes)
	report("stand-b", "account:2", 4, "stand-both", yes)
	if stats := report("stand-a", "account:2", 5, "stand-both", nil); stats.Claims != 1 {
		t.Errorf("one of two: %+v", stats)
	}
	want("one of two leaves it out", "stand-both", public, true, nil)
	report("stand-b", "account:3", 6, "stand-both", yes)
	if stats := report("stand-b", "account:2", 7, "stand-both", nil); stats.Claims != 0 {
		t.Errorf("one scope of two: %+v", stats)
	}
	want("said in another scope", "stand-both", public, true, nil)
	report("stand-b", "account:3", 8, "stand-both", nil)
	want("nobody says so any more", "stand-both", public, false, nil)

	// A crown jewel goes by the strongest reason that is left.
	jewel := func(basis string) map[string]any {
		return map[string]any{crown: true, ontology.PropCrownJewelBasis: basis}
	}
	report("stand-a", "guess", 9, "stand-jewel", jewel("inferred:name"))
	report("stand-a", "macie", 9, "stand-jewel", jewel("classified:macie:pii"))
	want("for two reasons", "stand-jewel", crown, true, "classified:macie:pii")
	report("stand-a", "macie", 10, "stand-jewel", nil)
	want("the classifier leaves it out", "stand-jewel", crown, true, "inferred:name")
	report("stand-a", "guess", 11, "stand-jewel", nil)
	want("so does the guess", "stand-jewel", crown, false, nil)
	// A tag's mark stays: whoever may take the tag off would take the asset off the board.
	report("stand-a", "tags", 12, "stand-tagged", jewel(ontology.CrownJewelBasisTagged))
	if stats := report("stand-a", "tags", 13, "stand-tagged", nil); stats.Removed() {
		t.Errorf("a tag was removed, and with it its mark: %+v", stats)
	}
	want("the tag was removed", "stand-tagged", crown, true, ontology.CrownJewelBasisTagged)

	// What was stored before claims were kept waits for its owner's answer.
	if err := s.UpsertNode(ctx, ontology.Node{ID: "stand-old", Label: ontology.LabelBucket, Name: "stand-old",
		Properties: graph.MergeProps(jewel("classified:macie:pii"), map[string]any{ontology.PropLastSeen: o.at(0).Unix()})}); err != nil {
		t.Fatal(err)
	}
	report("stand-a", "old", 12, "stand-old", map[string]any{crown: false})
	want("another one says no", "stand-old", crown, true, "classified:macie:pii")
	report("stand-a", "old", 13, "stand-old", nil)
	want("and says nothing any more", "stand-old", crown, true, "classified:macie:pii")
	report("stand-a", "old-macie", 13, "stand-old", map[string]any{crown: false, ontology.PropCrownJewelBasis: "classified:macie:public"})
	report("stand-a", "old-macie", 14, "stand-old", nil)
	want("its owner said no, and says nothing any more", "stand-old", crown, false, nil)

	// News that comes late is still news when the later report said nothing of it, and none
	// when the later one answered it.
	report("stand-a", "account:4", 14, "stand-late", map[string]any{public: false})
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(16), Nodes: []ontology.Node{{ID: "stand-late", Label: ontology.LabelBucket}}})
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(15), Nodes: []ontology.Node{{ID: "stand-late", Label: ontology.LabelBucket, Properties: yes}}})
	want("a yes of minute 15 after a no of 14", "stand-late", public, true, nil)
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(18), Nodes: []ontology.Node{{ID: "stand-late", Label: ontology.LabelBucket, Properties: map[string]any{public: false}}}})
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(17), Nodes: []ontology.Node{{ID: "stand-late", Label: ontology.LabelBucket, Properties: yes}}})
	want("a yes of minute 17 after a no of 18", "stand-late", public, false, nil)

	// A pull request's word is nobody's claim: a report of what runs does not withdraw it.
	report("stand-a", "account:5", 19, "stand-change", nil)
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(20), Nodes: []ontology.Node{{ID: "stand-change", Label: ontology.LabelBucket,
		Properties: map[string]any{public: true, ontology.PropCommitSHA: "c0ffee"}}}})
	report("stand-a", "account:5", 21, "stand-change", nil)
	want("a pull request opens it", "stand-change", public, true, nil)

	// The time to live: a source that was switched off, and a pull request that was closed, on an
	// asset another source still reports.
	report("stand-off", "account:6", 22, "stand-ttl", yes)
	report("stand-a", "account:6", 30, "stand-ttl", nil)
	report("stand-a", "account:5", 30, "stand-change", nil)
	// It takes the asset too, by the time it was seen, and what was said of it.
	o.apply(ontology.Event{Source: "stand-a", Received: o.at(40), ObservedAt: o.at(20), Snapshot: &ontology.Snapshot{Scope: "account:7", Taken: o.at(40)},
		Nodes: []ontology.Node{{ID: "stand-gone", Label: ontology.LabelBucket, Name: "stand-gone", Properties: yes}}})
	before := epoch()
	stats, err := s.(graph.Pruner).Prune(ctx, o.at(25))
	if err != nil {
		t.Fatal(err)
	}
	if stats.Claims < 2 || epoch() == before {
		t.Errorf("prune: %+v, epoch moved: %v", stats, epoch() != before)
	}
	want("nobody repeated it", "stand-ttl", public, false, nil)
	want("nobody reports the pull request any more", "stand-change", public, false, nil)
	report("stand-a", "account:8", 41, "stand-gone", yes)
	report("stand-a", "account:8", 42, "stand-gone", nil)
	want("what was said before it went", "stand-gone", public, false, nil)
}

// assertAFlagIsWhatTheRulesSay compares the store with the rules of claims.go, written down a
// second time, on random sequences of reports: of what runs, in part and complete, of pull
// requests with a number and without, of merges, and the time to live in between.
func assertAFlagIsWhatTheRulesSay(t *testing.T, s graph.Store, sequences int) {
	t.Helper()
	const flag = ontology.PropInternetExposed
	type origin struct{ source, scope string }
	for seq := range sequences {
		o := newOrderedStore(t, s)
		o.start = o.start.Add(-3 * time.Hour)
		rnd := rand.New(rand.NewPCG(1, uint64(seq)))
		id := fmt.Sprint("rule-", seq)
		claims := map[string]bool{}                      // by source
		origins := map[string]map[origin]int{}           // of a claim: who upholds it, and since which minute
		marks := map[[2]string]int{}                     // by source and pull request: since which minute
		drop := func(gone func(o origin, at int) bool) { // what nobody upholds any more goes
			for source, by := range origins {
				maps.DeleteFunc(by, gone)
				if len(by) == 0 {
					delete(claims, source)
					delete(origins, source)
				}
			}
		}
		var said []string
		for minute := 1; minute <= 24; minute++ {
			source := []string{"rule-a", "rule-b", "rule-a:b"}[rnd.IntN(3)]
			number := []string{"", "7", "8"}[rnd.IntN(3)]
			scope := fmt.Sprint([]string{"account:", "cluster:"}[rnd.IntN(2)], seq)
			answer, props := rnd.IntN(3), map[string]any{} // no, yes, nothing
			if answer < 2 {
				props[flag] = answer == 1
			}
			ev := ontology.Event{Source: source, Received: o.at(minute)}
			what := []string{"runs", "complete", "part", "change", "change", "merge", "prune"}[rnd.IntN(7)]
			switch what {
			case "complete":
				ev.Snapshot = &ontology.Snapshot{Scope: scope, Taken: o.at(minute)}
			case "part":
				ev.PartialOf = scope
				scope += "/part"
			case "change", "merge":
				props[ontology.PropCommitSHA] = fmt.Sprint("c0de", minute)
				if number != "" {
					props[ontology.PropPRNumber] = number
				}
				ev.Merged = what == "merge"
				scope = ""
			default:
				scope = ""
			}
			said = append(said, fmt.Sprintf("%s of %s %s %s: %v", what, source, scope, number, props[flag]))
			ev.Nodes = []ontology.Node{{ID: id, Label: ontology.LabelBucket, Name: id, Properties: props}}
			// Somebody else always reports the asset, which is there all the time.
			o.apply(ontology.Event{Source: "rule-keeper", Received: o.at(minute), Nodes: []ontology.Node{{ID: id, Label: ontology.LabelBucket, Name: id}}})
			if what == "prune" {
				before := minute - rnd.IntN(8)
				if _, err := s.(graph.Pruner).Prune(context.Background(), o.at(before)); err != nil {
					t.Fatal(err)
				}
				drop(func(_ origin, at int) bool { return at < before })
				maps.DeleteFunc(marks, func(_ [2]string, at int) bool { return at < before })
			} else {
				o.apply(ev)
				mark := [2]string{source, number}
				switch {
				case answer == 2:
				case what == "change" && answer == 1:
					marks[mark] = minute
					if number == "" {
						maps.DeleteFunc(marks, func(k [2]string, _ int) bool { return k[1] != "" })
					}
				case what == "change":
					delete(marks, mark)
				default:
					claims[source] = answer == 1
					if origins[source] == nil {
						origins[source] = map[origin]int{}
					}
					origins[source][origin{source, scope}] = minute
					if answer == 1 {
						clear(marks)
					} else if what == "merge" {
						delete(marks, mark)
					}
				}
			}
			if what == "complete" {
				o.sweep(source, scope, o.at(minute))
				drop(func(by origin, at int) bool {
					return by.source == source && (by.scope == scope || by.scope == scope+"/part") && at < minute
				})
			}
			want := len(marks) > 0 || slices.Contains(slices.Collect(maps.Values(claims)), true)
			nodes, _ := o.read()
			if got := nodes[id].Bool(flag); got != want {
				t.Fatalf("sequence %d: the asset is exposed: %v, want %v, after\n%s", seq, got, want, strings.Join(said, "\n"))
			}
		}
	}
}

var flags = []string{ontology.PropInternetExposed, ontology.PropPublicAccess, ontology.PropCredentialExposed}

// The memory store hands out the maps it keeps, to several readers at once.
func TestSettlingLeavesTheStoredNodeAlone(t *testing.T) {
	stored := ontology.Node{Properties: map[string]any{
		ontology.PropInternetExposed: true, graph.ClaimKey(ontology.PropInternetExposed, "k8s"): false,
	}}
	if graph.Settled(stored).InternetExposed() {
		t.Error("a node its only source took off the internet is still exposed")
	}
	if !stored.InternetExposed() {
		t.Error("reading the node changed what is stored")
	}
}

// A query inside the database picks its candidates by proposed_<flag>, which goes with the last
// change that says so and not before.
func TestTheLastMarkTakesItsFlagAlong(t *testing.T) {
	const flag, first, second = "proposed_internet_exposed", "proposed:internet_exposed:k8s#7", "proposed:internet_exposed:k8s#8"
	stored := map[string]any{flag: true, first: true, second: true}
	changes, taken := graph.Withdraw(stored, []string{first, "proposed:internet_exposed:trivy#7"})
	if _, goes := changes[flag]; goes || taken != 1 {
		t.Errorf("one of two goes: %v, and %d were taken", changes, taken)
	}
	delete(stored, first)
	if changes, taken = graph.Withdraw(stored, []string{second}); taken != 1 {
		t.Errorf("the last one goes: %d were taken", taken)
	}
	if v, goes := changes[flag]; !goes || v != nil {
		t.Errorf("the last one goes, and leaves its flag: %v", changes)
	}
	written := map[string]any{ontology.PropInternetExposed: true, "claim:internet_exposed:k8s": true}
	if _, add := graph.Fit(stored, written, false, nil); len(add) != 2 {
		t.Errorf("a report of what runs says so, which takes out %v", add)
	}
	found := map[string]any{"proposed_crown_jewel": true, "proposed:crown_jewel:classified:macie#7": "classified:macie:pii"}
	guess := map[string]any{ontology.PropCrownJewel: true, "claim:crown_jewel:inferred": "inferred:customer"}
	if _, add := graph.Fit(found, guess, false, nil); len(add) != 0 {
		t.Errorf("a guess takes out what a classifier would find: %v", add)
	}
}

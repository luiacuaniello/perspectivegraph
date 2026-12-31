package analyzer

import (
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// pathTo builds a 2-node path seed→jewel with the given signals, for priority tests.
func pathTo(seedID string, score, conf float64, runtime, kev bool, confLabel string, jewelProps map[string]any) AttackPath {
	seed := ontology.Node{ID: seedID, Label: ontology.LabelLoadBalancer, Name: seedID}
	if kev {
		seed.Properties = map[string]any{ontology.PropKEV: true}
	}
	jewel := ontology.Node{ID: "jewel-" + seedID, Label: ontology.LabelIAMRole, Name: "jewel", Properties: jewelProps}
	return AttackPath{
		Nodes: []ontology.Node{seed, jewel}, Score: score, Confidence: conf,
		RuntimeConfirmed: runtime, ConfidenceLabel: confLabel,
	}
}

func find(paths []AttackPath, seedID string) AttackPath {
	for _, p := range paths {
		if p.Source().ID == seedID {
			return p
		}
	}
	return AttackPath{}
}

// TestPrioritizeRanksAndLabels checks that the composite priority leads with the
// runtime-confirmed KEV path to classified PII over a higher *raw score* path
// that has no corroboration - the whole point of "signal, not noise".
func TestPrioritizeRanksAndLabels(t *testing.T) {
	classifiedPII := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "classified:macie:pii", ontology.PropClassification: "pii"}
	inferred := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "inferred:customer"}

	// a: modest score, but runtime + KEV + classified PII → should top the list.
	a := pathTo("a", 0.50, 0.9, true, true, "high", classifiedPII)
	// b: very high raw score, but no evidence and a weak (inferred) target.
	b := pathTo("b", 0.95, 0.35, false, false, "low", inferred)

	paths := []AttackPath{b, a} // deliberately worst-first
	Prioritize(paths)

	if paths[0].Source().ID != "a" {
		t.Fatalf("expected the runtime+KEV+PII path to lead, got %q (priorities: a=%.1f b=%.1f)",
			paths[0].Source().ID, find(paths, "a").Priority, find(paths, "b").Priority)
	}
	pa := find(paths, "a")
	if pa.PriorityLabel != "P1" {
		t.Errorf("path a label = %q, want P1 (priority %.1f)", pa.PriorityLabel, pa.Priority)
	}
	if !hasFactor(pa.PriorityFactors, "runtime-confirmed (active)") ||
		!hasFactor(pa.PriorityFactors, "KEV on path") ||
		!hasFactor(pa.PriorityFactors, "classified PII target") {
		t.Errorf("path a factors missing expected reasons: %v", pa.PriorityFactors)
	}
	if find(paths, "b").Priority >= pa.Priority {
		t.Errorf("the unsupported high-score path should rank below the corroborated one")
	}
}

// TestPriorityBlastRadius: an entry that opens several paths is weighted up, by the assets
// they lead to: another way to one of them, or to another replica of it, is no wider reach.
func TestPriorityBlastRadius(t *testing.T) {
	jewel := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged"}
	to := func(asset string, workload any) AttackPath {
		p := pathTo("shared", 0.5, 0.5, false, false, "medium", map[string]any{ontology.PropCrownJewel: true,
			ontology.PropCrownJewelBasis: "tagged", ontology.PropWorkload: workload})
		p.Nodes[1].ID = asset
		return p
	}
	// three assets reached from entry "shared" by six paths, one path is alone.
	lone := pathTo("lone", 0.5, 0.5, false, false, "medium", jewel)

	paths := []AttackPath{lone, to("a", nil), to("b", nil), to("b", nil), to("b", nil),
		to("db-0", "prod/StatefulSet/db"), to("db-1", "prod/StatefulSet/db")}
	Prioritize(paths)

	if find(paths, "shared").Priority <= find(paths, "lone").Priority {
		t.Errorf("a shared entry (blast radius) should raise priority over an identical lone path")
	}
	if !hasFactor(find(paths, "shared").PriorityFactors, "entry shared by 3 paths") {
		t.Errorf("blast-radius factor missing: %v", find(paths, "shared").PriorityFactors)
	}
}

func hasFactor(factors []string, want string) bool {
	for _, f := range factors {
		if f == want {
			return true
		}
	}
	return false
}

// An account that is a sensitive asset itself, and whose credentials may leak, is not open to
// anyone: that sent whoever read it to look for a public asset.
func TestDirectAccessSaysHow(t *testing.T) {
	for prop, want := range map[string]string{ontology.PropPublicAccess: "open to anyone", ontology.PropCredentialExposed: "credentials"} {
		p := pathTo("a", 1, 0.5, false, false, "low", map[string]any{
			ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged", prop: true})
		p.DirectAccess, p.Nodes = true, p.Nodes[1:]
		p.setPriority(1)
		tested := ApplyVerdicts([]AttackPath{p}, func(string) (Verdict, bool) { return Verdict{Outcome: "refuted", Source: "bas"}, true })
		texts := []string{p.PriorityReason, strings.Join(p.PriorityFactors, "; "), tested[0].PriorityReason}
		if p.PriorityLabel != "P1" || texts[2] == texts[0] {
			t.Errorf("%s: %s, and with a failed test %q", prop, p.PriorityLabel, texts[2])
		}
		for _, text := range texts {
			if !strings.Contains(text, want) || (want == "credentials" && strings.Contains(text, "anyone")) {
				t.Errorf("%s: %q, want a word on %s", prop, text, want)
			}
		}
	}
}

// A fact about the route puts it in P1 whatever the blend says: the blend weighs
// exploitability at a third, and without a KEV entry an attacker walking into
// AdministratorAccess at that very moment read P2.
func TestAFactPutsARouteInP1(t *testing.T) {
	tagged := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged"}
	inferred := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "inferred:customer"}
	direct := pathTo("open", 1, 0.5, false, false, "low", tagged)
	direct.DirectAccess = true
	for _, tc := range []struct {
		name string
		p    AttackPath
		p1   bool
	}{
		{"runtime alert, modest score", pathTo("rt", 0.3, 0.3, true, false, "low", inferred), true},
		{"open to anyone", direct, true},
		{"KEV on a likely route", pathTo("kev", 0.55, 0.3, false, true, "low", inferred), true},
		{"KEV on an unlikely route", pathTo("kev2", 0.2, 0.3, false, true, "low", inferred), false},
		{"likely, on evidence, valuable target", pathTo("lk", 0.85, 0.6, false, false, "medium", tagged), true},
		{"likely but assumed", pathTo("lk2", 0.95, 0.35, false, false, "low", tagged), false},
		{"likely into a guessed target", pathTo("lk3", 0.95, 0.6, false, false, "high", inferred), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := []AttackPath{tc.p}
			Prioritize(paths)
			got := paths[0]
			if (got.PriorityLabel == "P1") != tc.p1 {
				t.Fatalf("label %s (priority %.1f, reason %q), want P1=%v", got.PriorityLabel, got.Priority, got.PriorityReason, tc.p1)
			}
			if tc.p1 && (got.Priority < P1Floor || got.PriorityReason == "") {
				t.Errorf("a P1 by fact must carry the floor and say why: priority %.1f, reason %q", got.Priority, got.PriorityReason)
			}
			// A CVSS score is enough for a medium confidence, and the manual files it under estimates.
			if strings.Contains(got.PriorityReason, "evidence") {
				t.Errorf("the rule asks for no evidence, and the reason claims it: %q", got.PriorityReason)
			}
		})
	}
}

// The manual prints the shares and the bands: who asks why one route stands above another does
// the sum. Each is measured here, on a route that has one signal and no other.
func TestTheManualPrintsTheSharesOfThePriority(t *testing.T) {
	alone := func(p AttackPath, jewel map[string]any, blast int) float64 {
		p.Nodes = append(p.Nodes, ontology.Node{ID: "entry"}, ontology.Node{ID: "asset", Properties: jewel})
		p.setPriority(blast)
		if p.PriorityLabel == "P1" {
			return (p.Priority - liftToP1(0)) * 100 / (liftToP1(100) - liftToP1(0))
		}
		return p.Priority
	}
	jewel := func(basis string) map[string]any {
		return map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: basis}
	}
	kev := AttackPath{Nodes: []ontology.Node{{ID: "cve", Properties: map[string]any{ontology.PropKEV: true}}}}
	classified, entry := alone(AttackPath{}, jewel("classified:macie:pii"), 1), alone(AttackPath{}, nil, 50)
	if live, open := alone(AttackPath{RuntimeConfirmed: true}, nil, 1), alone(AttackPath{DirectAccess: true}, nil, 1); live != open {
		t.Errorf("an alert weighs %v and open access %v: the manual gives them one row", live, open)
	}
	bandFrom := func(label string) int {
		return sort.Search(100, func(priority int) bool { return bandOf(float64(priority)) <= label })
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "manual", "scoring.md"))
	if err != nil {
		t.Fatal(err)
	}
	manual := strings.Join(strings.Fields(string(page)), " ")
	for _, want := range []string{
		fmt.Sprintf("| Exploitability (`score`) | %.0f%% |", alone(AttackPath{Score: 1}, nil, 1)),
		fmt.Sprintf("| How much to trust it (`confidence`) | %.0f%% |", alone(AttackPath{Confidence: 1}, nil, 1)),
		fmt.Sprintf("weighted like a live alert) | %.0f%% |", alone(AttackPath{RuntimeConfirmed: true}, nil, 1)),
		fmt.Sprintf("| **Target sensitivity** | %.0f%% | all of it for an asset with a data classification, %.0f%% for a tagged one, %.0f%% for an administrator role, %.0f%% for one guessed from its name |",
			classified, 100*alone(AttackPath{}, jewel("tagged"), 1)/classified,
			100*alone(AttackPath{}, map[string]any{ontology.PropCrownJewel: true}, 1)/classified, 100*alone(AttackPath{}, jewel("inferred:customer"), 1)/classified),
		fmt.Sprintf("(known-exploited in the wild) | %.0f%% |", alone(kev, nil, 1)),
		fmt.Sprintf("counts for more) | %.0f%% | a quarter for each sensitive asset", entry),
		fmt.Sprintf("From %d it is **P1**, from %d **P2**, below that **P3**.", bandFrom("P1"), bandFrom("P2")),
		fmt.Sprintf("every P1 path sits at %.0f plus %.0f%% of its blend", liftToP1(0), liftToP1(100)-liftToP1(0)),
	} {
		if !strings.Contains(manual, want) {
			t.Errorf("docs/manual/scoring.md does not say what the engine does: %s", want)
		}
	}
	if half, full := alone(AttackPath{}, nil, 3), alone(AttackPath{}, nil, 5); half != entry/2 || full != entry {
		t.Errorf("an entry that reaches 3 assets gets %v and one that reaches 5 %v of the %v: the manual says a quarter for each beyond the first", half, full, entry)
	}
}

// A test result re-bands a path where it is shown: confirmed to P1, refuted to P3 - but a
// refutation does not undo a runtime alert; the path says the evidence conflicts. The
// analyzer's own paths are not touched: they are cached, and the Priority a verdict is
// graded against must not already contain one.
func TestVerdictsReBandWhereShown(t *testing.T) {
	tagged := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged"}
	paths := []AttackPath{
		pathTo("top", 0.6, 0.5, false, false, "medium", tagged),
		pathTo("proven", 0.5, 0.5, false, false, "medium", tagged),
		pathTo("refuted", 0.6, 0.5, false, false, "medium", tagged),
		pathTo("live", 0.4, 0.5, true, false, "medium", tagged),
	}
	for i := range paths {
		paths[i].ID = paths[i].Source().ID
	}
	paths[3].Nodes[0].Properties = map[string]any{ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: "2026-12-28T14:05:09Z"}
	Prioritize(paths)
	before := map[string]float64{}
	for _, p := range paths {
		before[p.ID] = p.Priority
	}
	verdicts := map[string]Verdict{
		"proven": {"confirmed", "caldera"}, "refuted": {"refuted", "caldera"}, "live": {"refuted", "caldera"},
	}
	shown := ApplyVerdicts(paths, func(id string) (Verdict, bool) { v, ok := verdicts[id]; return v, ok })

	byID := map[string]AttackPath{}
	for _, p := range shown {
		byID[p.ID] = p
	}
	if p := byID["proven"]; p.PriorityLabel != "P1" || !hasFactor(p.PriorityFactors, "confirmed by caldera") {
		t.Errorf("confirmed: %s %v", p.PriorityLabel, p.PriorityFactors)
	}
	if p := byID["refuted"]; p.PriorityLabel != "P3" {
		t.Errorf("refuted: %s (%.1f)", p.PriorityLabel, p.Priority)
	}
	if p := byID["live"]; p.PriorityLabel != "P1" || !hasFactor(p.PriorityFactors, "evidence conflict: refuted by caldera") {
		t.Errorf("refuted but live: %s %v - a failed test does not undo a runtime alert", p.PriorityLabel, p.PriorityFactors)
	} else if !strings.Contains(p.PriorityReason, "a runtime alert fired on this route (2026-12-28 14:05 UTC), but caldera") {
		t.Errorf("refuted but live: %q - want when the alert fired, which may be the test itself", p.PriorityReason)
	}
	for i := 1; i < len(shown); i++ {
		if shown[i].Priority > shown[i-1].Priority {
			t.Fatalf("not re-sorted: %v before %v", shown[i-1].ID, shown[i].ID)
		}
	}
	for _, p := range paths {
		if p.Priority != before[p.ID] || hasFactor(p.PriorityFactors, "confirmed by caldera") || hasFactor(p.PriorityFactors, "refuted by caldera") {
			t.Fatalf("the analyzer's path %s was modified: %.1f %v", p.ID, p.Priority, p.PriorityFactors)
		}
	}
}

// Inside a band the queue still has an order. Raising every fact's path to the floor left
// them all at exactly 70 - ten P1 routes with nothing to choose between them.
func TestP1KeepsAnOrder(t *testing.T) {
	tagged := map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged"}
	strong := pathTo("strong", 0.9, 0.9, true, false, "high", tagged)
	weak := pathTo("weak", 0.2, 0.2, true, false, "low", tagged)
	paths := []AttackPath{weak, strong}
	Prioritize(paths)
	if paths[0].Source().ID != "strong" || paths[0].Priority <= paths[1].Priority {
		t.Fatalf("two runtime-confirmed paths tie or invert: strong %.1f, weak %.1f", find(paths, "strong").Priority, find(paths, "weak").Priority)
	}
	for _, p := range paths {
		if p.PriorityLabel != "P1" || p.Priority < P1Floor || p.Priority > 100 {
			t.Errorf("%s: %s %.1f", p.Source().ID, p.PriorityLabel, p.Priority)
		}
	}
}

// A verdict is graded against BeforeAlert, so that has to be the rank that the same graph gives
// when no alert is on it: its priority, the reasons, and the evidence behind the score.
func TestBeforeAlertIsTheRankWithoutTheAlerts(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	lifted := 0
	ranked := func(snap graph.Snapshot) map[string]AttackPath {
		paths := FindCriticalPaths(snap)
		Prioritize(paths)
		out := map[string]AttackPath{}
		for _, p := range paths {
			steps := slices.Clone(p.Steps)
			out[p.ID] = BeforeAlert(p, paths)
			if !reflect.DeepEqual(p.Steps, steps) {
				t.Fatalf("%s: the analysis that everybody reads was changed", p.Route())
			}
			if p.Priority > out[p.ID].Priority {
				lifted++
			}
		}
		return out
	}
	type rank struct {
		Priority, Confidence   float64
		Label, Reason, HowSure string
		Factors                []string
		Steps                  []Step
		Correlated, Alerted    bool
	}
	of := func(p AttackPath) rank {
		return rank{p.Priority, p.Confidence, p.PriorityLabel, p.PriorityReason, p.ConfidenceLabel, p.PriorityFactors, p.Steps, p.CorrelatedHops, p.RuntimeConfirmed}
	}
	for range 200 {
		quiet := randomSnapshot(rng, 8, 14)
		for i := range quiet.Nodes {
			if rng.Intn(3) == 0 {
				quiet.Nodes[i].Properties[ontology.PropCVSS] = 9.8
			}
		}
		for i := range quiet.Edges {
			switch rng.Intn(5) {
			case 0, 1:
				quiet.Edges[i].Type = ontology.EdgeAffects
			case 2:
				quiet.Edges[i].Properties[ontology.PropWeightBasis] = []string{"kev", "epss"}[rng.Intn(2)]
			}
		}
		loud := graph.Snapshot{Edges: quiet.Edges}
		for _, n := range quiet.Nodes {
			if rng.Intn(3) == 0 {
				n.Properties = maps.Clone(n.Properties)
				n.Properties[ontology.PropRuntimeAlert] = true
			}
			loud.Nodes = append(loud.Nodes, n)
		}
		before := ranked(quiet)
		for id, p := range ranked(loud) {
			if !reflect.DeepEqual(of(p), of(before[id])) {
				t.Fatalf("%s without its alerts:\n%+v\nthe same graph without them:\n%+v", p.Route(), of(p), of(before[id]))
			}
		}
	}
	if lifted < 100 {
		t.Errorf("an alert lifted %d paths in 200 graphs: too few to say anything", lifted)
	}
}

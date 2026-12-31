package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The order is graded against the Priority the operator actually saw, so a tester must not
// be able to state it. For a live path the server captures it, exactly as it does S(P).
func TestVerdictCapturesTheLivePriorityNotTheClaimedOne(t *testing.T) {
	a, _ := testAPI(t)
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithValidation(vs)
	pathID := seedPRPath(t, a)

	var live float64
	for _, p := range a.analyzer.Latest(auth.DefaultTenant) {
		if p.ID == pathID {
			live = p.Priority
		}
	}
	const claimed = 3.0
	if live == claimed {
		t.Fatalf("the seeded path's live priority is %v - pick a different claimed value", live)
	}

	body := `{"pathId":"` + pathID + `","outcome":"confirmed","source":"red-team","predictedPriority":3}`
	rec := httptest.NewRecorder()
	a.putValidation(rec, httptest.NewRequest(http.MethodPost, "/validations", strings.NewReader(body)))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	got, ok, _ := vs.Get(context.Background(), auth.DefaultTenant, pathID)
	if !ok {
		t.Fatal("the verdict was not recorded")
	}
	if got.PredictedPriority == nil {
		t.Fatal("a verdict on a live path did not capture its Priority")
	}
	if *got.PredictedPriority != live {
		t.Fatalf("stored priority %v, live %v - the client's claimed %v won", *got.PredictedPriority, live, claimed)
	}
}

// A test that works sets off the runtime sensor, and its result is recorded afterwards. Two
// routes that nothing told apart before the test must not differ in what they are graded on:
// ten pairs of them made the triage order "discriminate" with an AUC of 1.
func TestAnAlertRaisedByTheTestIsNotThePrediction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := testAPI(t)
		vs, err := validation.New("")
		if err != nil {
			t.Fatal(err)
		}
		a.WithValidation(vs)
		ctx, stop := context.WithCancel(unscopedAdmin())
		store, err := a.manager.For(ctx, auth.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		const pairs = 10
		pod := func(i int, props map[string]any) ontology.Node {
			return ontology.Node{ID: fmt.Sprintf("web-%d", i), Label: ontology.LabelContainer, Name: fmt.Sprintf("web-%d", i), Properties: props}
		}
		for i := range 2 * pairs {
			lb := ontology.Node{ID: fmt.Sprintf("lb-%d", i), Label: ontology.LabelLoadBalancer, Name: "lb", Properties: map[string]any{ontology.PropInternetExposed: true}}
			db := ontology.Node{ID: fmt.Sprintf("db-%d", i), Label: ontology.LabelDatabase, Name: "db", Properties: map[string]any{ontology.PropCrownJewel: true}}
			if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "cloudnet", ObservedAt: time.Now(), Nodes: []ontology.Node{lb, pod(i, nil), db}, Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: lb.ID, To: pod(i, nil).ID, ExploitProbability: 0.9},
				{Type: ontology.EdgeAssumes, From: pod(i, nil).ID, To: db.ID, ExploitProbability: 0.8}}}); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = a.analyzer.Run(ctx) }()
		defer func() { stop(); <-done }()
		pass := func() []analyzer.AttackPath {
			time.Sleep(2 * time.Second) // a pass runs every second
			synctest.Wait()
			return a.analyzer.Latest(auth.DefaultTenant)
		}
		before := pass()
		if len(before) != 2*pairs || before[0].Priority != before[2*pairs-1].Priority {
			t.Fatalf("%d paths, want %d that nothing tells apart", len(before), 2*pairs)
		}

		// Ten of the tests work, and Falco sees them.
		for i := range pairs {
			if err := store.UpsertNode(ctx, pod(i, map[string]any{
				ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: time.Now().UTC().Format(time.RFC3339)})); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range pass() {
			outcome := "refuted"
			if p.RuntimeConfirmed {
				outcome = "confirmed"
			}
			if rec := post(t, a.putValidation, ctx, "/validations", `{"pathId":"`+p.ID+`","outcome":"`+outcome+`","source":"caldera"}`); rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
		}
		recs, _ := vs.List(ctx, auth.DefaultTenant)
		for _, r := range recs {
			if *r.PredictedPriority != before[0].Priority || r.WeightBasis != "heuristic" {
				t.Errorf("a %s path is recorded with priority %v and basis %q, want the %v and heuristic it had before the test", r.Outcome, *r.PredictedPriority, r.WeightBasis, before[0].Priority)
				break
			}
		}
		cal, _ := vs.Calibration(ctx, auth.DefaultTenant)
		if d := cal.PriorityDiscrimination; d.Positives != pairs || d.Negatives != pairs || d.AUC != 0.5 {
			t.Errorf("the triage order of twins: %+v, want an AUC of 0.5", *d)
		}
	})
}

// A synthetic or offline verdict has no live path to read, so the supplied value is the
// only evidence there is; that is the one case the client value is used.
func TestOfflineVerdictUsesTheSuppliedPriority(t *testing.T) {
	a, _ := testAPI(t)
	supplied := 12.5
	r, _, _ := a.buildRecord(context.Background(), verdictFields{
		pathID: "not-a-live-path", outcome: "refuted", source: "genverdicts", predictedPriority: &supplied,
	})
	if r.PredictedPriority == nil || *r.PredictedPriority != supplied {
		t.Fatalf("offline verdict priority %v, want the supplied %v", r.PredictedPriority, supplied)
	}

	r, _, _ = a.buildRecord(context.Background(), verdictFields{pathID: "not-a-live-path", outcome: "refuted", source: "genverdicts"})
	if r.PredictedPriority != nil {
		t.Fatalf("no live path and nothing supplied, yet priority %v was recorded", *r.PredictedPriority)
	}
}

// An undefined AUC must reach a client as null, not 0 - 0 is a real and alarming value
// (a perfectly inverted order), and a dashboard reading it would report exactly that.
func TestDiscriminationResolvesWithNullAUCUntilDefined(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ calibration { discrimination { hasData verdict auc aucLow aucHigh positives negatives } priorityDiscrimination { hasData } } }`)
	c, _ := data["calibration"].(map[string]any)
	d, _ := c["discrimination"].(map[string]any)
	if d == nil {
		t.Fatal("discrimination resolved to nothing - it is non-null by contract")
	}
	if d["hasData"] != false || d["verdict"] != "insufficient-data" {
		t.Errorf("discrimination %v with no verdicts", d)
	}
	for _, k := range []string{"auc", "aucLow", "aucHigh"} {
		if d[k] != nil {
			t.Errorf("%s = %v with no verdicts; an undefined AUC must be null, not a number", k, d[k])
		}
	}
	if c["priorityDiscrimination"] != nil {
		t.Errorf("priorityDiscrimination = %v with no captured priorities, want null", c["priorityDiscrimination"])
	}
}

func TestDiscriminationResolvesANumberOnceBothClassesExist(t *testing.T) {
	a := seededAPI(t)
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithValidation(vs)
	hi, lo := 80.0, 10.0
	for i, v := range []struct {
		o     validation.Outcome
		score float64
		pr    *float64
	}{
		{validation.Confirmed, 0.9, &hi}, {validation.Refuted, 0.2, &lo},
	} {
		if _, err := vs.Put(context.Background(), validation.Record{
			Tenant: auth.DefaultTenant, PathID: "p" + string(rune('a'+i)), Outcome: v.o, Source: "test",
			PredictedScore: v.score, PredictedPriority: v.pr,
		}); err != nil {
			t.Fatal(err)
		}
	}
	data := query(t, a, `{ calibration { discrimination { hasData auc verdict } priorityDiscrimination { hasData auc } } }`)
	c, _ := data["calibration"].(map[string]any)
	d, _ := c["discrimination"].(map[string]any)
	if d["hasData"] != true || d["auc"] != 1.0 {
		t.Errorf("score discrimination %v, want hasData and auc 1", d)
	}
	// One of each class: the number is shown, the judgement is withheld.
	if d["verdict"] != "insufficient-data" {
		t.Errorf("verdict %v from one confirmed and one refuted verdict", d["verdict"])
	}
	pd, _ := c["priorityDiscrimination"].(map[string]any)
	if pd == nil || pd["auc"] != 1.0 {
		t.Errorf("priority discrimination %v, want auc 1", pd)
	}
}

// A red-team verdict re-bands the path where it is listed - a route the team walked is
// P1 - but the Priority captured with the NEXT verdict is still the analyzer's, with no
// verdict in it. Otherwise re-validating a confirmed path would grade the triage order on
// a ranking the first verdict had already moved, and the AUC would reward itself.
//
// The page of a commit lists the same path, and gave it the priority from before the test.
func TestAVerdictReBandsTheListButNotWhatItIsGradedAgainst(t *testing.T) {
	a, _ := testAPI(t)
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithValidation(vs)
	pathID := seedPRPath(t, a)
	var live float64
	for _, p := range a.analyzer.Latest(auth.DefaultTenant) {
		if p.ID == pathID {
			live = p.Priority
		}
	}
	if live >= 70 {
		t.Fatalf("the seeded path is already P1 (%.1f); this test needs one a verdict moves", live)
	}
	record := func(scope string) {
		t.Helper()
		body := `{"pathId":"` + pathID + `","outcome":"confirmed","source":"caldera","scope":"` + scope + `"}`
		rec := httptest.NewRecorder()
		a.putValidation(rec, httptest.NewRequest(http.MethodPost, "/validations", strings.NewReader(body)))
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	}
	listed := func() map[string]any {
		t.Helper()
		data := query(t, a, `query { attackPaths { ...P } prVerdict(slug: "acme/web", sha: "abc123") { paths { ...P } } }
			fragment P on AttackPath { id priority priorityLabel priorityReason priorityFactors validation { outcome } }`)
		of := func(from any) map[string]any {
			paths, _ := from.([]any)
			for _, p := range paths {
				if m := p.(map[string]any); m["id"] == pathID {
					return m
				}
			}
			t.Fatal("the path is not listed")
			return nil
		}
		m := of(data["attackPaths"])
		if commit := of(data["prVerdict"].(map[string]any)["paths"]); !reflect.DeepEqual(commit, m) {
			t.Errorf("the page of the commit has %v, the list %v", commit, m)
		}
		return m
	}

	// That its asset was reached, by whatever route, is no test of this one.
	record("target")
	if shown := listed(); shown["priority"] != live || shown["validation"] != nil {
		t.Fatalf("a verdict on the asset moved the path from %.1f, or is shown as its own: %v", live, shown)
	}

	record("path")
	if shown := listed(); shown["priorityLabel"] != "P1" || !strings.Contains(shown["priorityReason"].(string), "caldera") {
		t.Fatalf("a confirmed path is listed as %v", shown)
	}

	record("path") // re-validation
	got, _, _ := vs.Get(context.Background(), auth.DefaultTenant, pathID)
	if got.PredictedPriority == nil {
		t.Fatal("re-validation captured no priority")
	}
	if *got.PredictedPriority != live {
		t.Fatalf("re-validation captured priority %.1f; the analyzer's is %.1f - the verdict leaked into what it is graded against",
			*got.PredictedPriority, live)
	}
}

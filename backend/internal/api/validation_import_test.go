package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/graphql-go/graphql"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A BAS report posted to /validations/import is matched to live paths server-side:
// a finding referencing a crown-jewel target is recorded against the matching path
// (target-scoped ⇒ carries the per-target compromise probability), and a finding
// that matches nothing is reported as unmatched, not recorded.
func TestImportValidationsMatchesAndCounts(t *testing.T) {
	a, _ := testAPI(t)
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithValidation(vs)
	pathID := seedPRPath(t, a) // entry "alb" → crown jewel "admin"

	body := `{"source":"safebreach","findings":[
	  {"target":"admin","from":"alb","outcome":"confirmed","scope":"target","evidence":"reached the jewel"},
	  {"target":"does-not-exist","outcome":"confirmed","evidence":"no live path"}
	]}`
	rec := httptest.NewRecorder()
	a.importValidations(rec, httptest.NewRequest(http.MethodPost, "/validations/import", strings.NewReader(body)))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct{ Recorded, Unmatched int }
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Recorded != 1 || resp.Unmatched != 1 {
		t.Errorf("recorded=%d unmatched=%d, want 1/1", resp.Recorded, resp.Unmatched)
	}

	list, _ := vs.List(context.Background(), auth.DefaultTenant)
	if len(list) != 1 || list[0].PathID != pathID {
		t.Fatalf("the matched finding was not recorded against the live path: %+v", list)
	}
	got := list[0]
	if got.Scope != validation.ScopeTarget {
		t.Errorf("scope = %q, want target", got.Scope)
	}
	if got.Source != "safebreach" {
		t.Errorf("source = %q, want the report source safebreach", got.Source)
	}
	if got.PredictedCompromise <= 0 {
		t.Errorf("a target-scoped verdict should carry a captured per-target compromise probability, got %v", got.PredictedCompromise)
	}
}

// Whoever sends a report has to see which path each verdict went to. A refuted finding that two
// paths match goes to neither: it would take the priority away from one that nobody tried.
func TestAReportSaysWhereEachFindingWent(t *testing.T) {
	a, paymentsPath, webPath := twoAppAPI(t)
	ctx := unscopedAdmin()
	rec := post(t, a.importValidations, ctx, "/validations/import", `{"source":"safebreach","findings":[
	  {"target":"secrets-db","outcome":"refuted"},
	  {"target":"web-secrets-db","from":"alb-web","outcome":"refuted"},
	  {"target":"secrets-db","from":"alb-payments","outcome":"walked"},
	  {"target":"ledger","from":"alb-web","outcome":"missed"},
	  {"target":"secrets-db","outcome":"confirmed","scope":"target"}
	]}`)
	var got struct {
		Recorded, Unmatched, Rejected int
		Results                       []importResult
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || got.Recorded != 3 || got.Unmatched != 1 || got.Rejected != 1 || len(got.Results) != 5 {
		t.Fatalf("status %d, answer %s", rec.Code, rec.Body)
	}
	which := got.Results[0]
	if which.PathID != "" || len(which.Candidates) != 2 || !strings.HasPrefix(which.Reason, "only a part of the name matches") {
		t.Errorf("a refuted finding that two paths match: %+v, want it on neither, with both to choose from", which)
	}
	want := []importResult{
		{Status: "recorded", importedPath: importedPath{PathID: webPath, Route: "alb-web → web-secrets-db"}},
		{Status: "rejected", importedPath: importedPath{PathID: paymentsPath, Route: "alb-payments → payments-secrets-db"}, Reason: validation.ErrInvalidOutcome.Error() + `: "walked"`},
		{Status: "recorded", importedPath: importedPath{Route: "alb-web → ledger"}},
	}
	for i, w := range want {
		if g := got.Results[i+1]; !reflect.DeepEqual(g, w) {
			t.Errorf("finding %d: %+v, want %+v", i+1, g, w)
		}
	}
	if last := got.Results[4]; last.PathID != paymentsPath || last.Reason != "the highest-priority one of the 2 assets that match, without those that other findings of this report are about" {
		t.Errorf("a confirmed finding that two assets match: %+v, want it on the one that is not refuted, and to say that there was another", last)
	}
	// An outcome in the tool's own words is refused for that, also where the path is given by its id.
	rec = post(t, a.importValidations, ctx, "/validations/import", `{"source":"safebreach","findings":[{"pathId":"`+webPath+`","outcome":"Confirmed"}]}`)
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadRequest || got.Rejected != 1 || len(got.Results) != 1 || !strings.HasPrefix(got.Results[0].Reason, validation.ErrInvalidOutcome.Error()) {
		t.Errorf("an outcome that nobody knows, on a path given by its id: status %d, answer %s", rec.Code, rec.Body)
	}
	recs, err := a.validation.List(ctx, auth.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	if inForce := validation.Current(recs); len(inForce) != 1 || inForce[webPath].Outcome != validation.Refuted {
		t.Errorf("verdicts on the routes: %+v, want the refuted one on %s alone", inForce, webPath)
	}
}

// The engine grades itself on its own predictions. For a path it lists it takes them from its
// analysis, whatever the sender wrote. For any other id it says that it has none, and keeps the
// verdict out of its figures: a typing error raised the precision, without a word.
func TestAVerdictOnAPathTheEngineDoesNotListSaysSo(t *testing.T) {
	a, _ := testAPI(t)
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithValidation(vs)
	pathID := seedPRPath(t, a) // alb → web → admin
	ctx := unscopedAdmin()
	type answer struct {
		validation.Record
		Warning string
	}
	send := func(id, scope string) (got answer) {
		t.Helper()
		rec := post(t, a.putValidation, ctx, "/validations", `{"pathId":"`+id+`","scope":"`+scope+`","outcome":"confirmed","source":"caldera",
			"predictedScore":0.01,"predictedCompromise":0.01,"predictedPriority":1,"hops":9,"weightBasis":"made-up"}`)
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("status %d: %v %s", rec.Code, err, rec.Body)
		}
		return got
	}
	for _, scope := range []string{"path", "target"} {
		live := send(pathID, scope)
		if live.PredictedBy != validation.PredictedByEngine || live.PredictedScore < 0.7 || live.Hops != 2 || live.WeightBasis == "made-up" || *live.PredictedPriority == 1 || live.PredictedCompromise == 0.01 || live.Warning != "" {
			t.Errorf("%s scope, a path the engine lists: %+v, want the engine's own prediction and no warning", scope, live)
		}
		if !reflect.DeepEqual(live.RouteNames, []string{"alb", "web", "admin"}) {
			t.Errorf("%s scope: the route is kept as %q", scope, live.RouteNames)
		}
	}
	if typo := send("ap-tpyo", "path"); typo.PredictedBy != validation.PredictedBySender || typo.PredictedScore != 0.01 || !strings.Contains(typo.Warning, "does not list this path") {
		t.Errorf("a path the engine does not list: %+v, want it marked as the sender's prediction, with a warning", typo)
	}

	rec := post(t, a.importValidations, ctx, "/validations/import", `{"findings":[{"pathId":"ap-gone","outcome":"refuted"},{"pathId":"`+pathID+`","outcome":"refuted"}]}`)
	var report struct {
		Recorded, Unlisted int
		Results            []importResult
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Recorded != 2 || report.Unlisted != 1 || !strings.Contains(report.Results[0].Reason, "does not list this path") || report.Results[1].Reason != "" {
		t.Errorf("a report with a path the engine does not list: %s", rec.Body)
	}

	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	res := graphql.Do(graphql.Params{Schema: schema, Context: ctx, RequestString: `{ validation { tested confirmed refuted unlisted unlistedCounted } }`})
	got, _ := json.Marshal(res)
	if want := `{"data":{"validation":{"confirmed":1,"refuted":1,"tested":2,"unlisted":2,"unlistedCounted":false}}}`; string(got) != want {
		t.Errorf("the figures: %s, want %s", got, want)
	}
}

// fullAfter is a store whose disk is full after so many verdicts.
type fullAfter struct {
	validation.Verdicts
	left int
}

func (f *fullAfter) Put(ctx context.Context, r validation.Record) (validation.Record, error) {
	if f.left == 0 {
		return validation.Record{}, errors.New("no space left on device")
	}
	f.left--
	return f.Verdicts.Put(ctx, r)
}

// A report that the store can save only the start of is a failure of the server, and the answer
// says how far it got. It was a client's error, with the rest of the findings "rejected".
func TestAReportStopsWhereTheStoreDoes(t *testing.T) {
	a, _ := newAPI(t)
	_, vs := withBoards(t, a)
	a.WithValidation(&fullAfter{vs, 1})
	rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"findings":[
	  {"route":"a → b","outcome":"missed"}, {"route":"a → c","outcome":"missed"}, {"route":"a → d","outcome":"missed"}]}`)
	var got struct {
		Error              string
		Recorded, Rejected int
		Results            []importResult
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusInternalServerError || got.Recorded != 1 || got.Rejected != 0 || len(got.Results) != 1 ||
		!strings.HasPrefix(got.Error, "could not record finding 2 of 3") || strings.Contains(got.Error, "device") {
		t.Errorf("status %d, answer %s; want 500, the first finding recorded, and nothing said of the others", rec.Code, rec.Body)
	}
}

// weeklyEstate is an engine at work on a small estate, whose graph the test changes through store.
// It keeps its history, and lists the next path behind a refuted one, as the running engine does.
func weeklyEstate(t *testing.T) (a *API, store graph.Store, vs validation.Verdicts) {
	t.Helper()
	ctx := context.Background()
	m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	h, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	if vs, err = validation.New(""); err != nil {
		t.Fatal(err)
	}
	svc := analyzer.NewService(m, 10*time.Millisecond, nil).WithHistory(h).WithDecisions(func(ctx context.Context, tenant string) (map[string]bool, error) {
		recs, err := vs.List(ctx, tenant)
		refuted := map[string]bool{}
		for id, v := range validation.Current(recs) {
			refuted[id] = v.Outcome == validation.Refuted
		}
		return refuted, err
	})
	a = New(m, svc, nil).WithValidation(vs).WithHistory(h)
	if store, err = m.For(ctx, auth.DefaultTenant); err != nil {
		t.Fatal(err)
	}
	return a, store, vs
}

// atWork runs the engine until the test ends, and returns a wait for the pass that lists n paths,
// by the name of their second node.
func atWork(t *testing.T, a *API) (listed func(n int) map[string]string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.analyzer.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return func(n int) map[string]string {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
			if paths := a.analyzer.Latest(auth.DefaultTenant); len(paths) == n && a.analyzer.Status(auth.DefaultTenant).Passes > 0 {
				ids := map[string]string{}
				for _, p := range paths {
					ids[p.Nodes[1].Name] = p.ID
				}
				return ids
			}
		}
		t.Fatalf("the engine lists %d paths, want %d", len(a.analyzer.Latest(auth.DefaultTenant)), n)
		return nil
	}
}

func put(t *testing.T, store graph.Store, nodes []ontology.Node, edges []ontology.Edge) {
	t.Helper()
	for _, n := range nodes {
		if err := store.UpsertNode(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range edges {
		if err := store.UpsertEdge(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
}

func entry(id, name string, open bool) ontology.Node {
	return ontology.Node{ID: id, Label: ontology.LabelLoadBalancer, Name: name, Properties: map[string]any{ontology.PropInternetExposed: open}}
}

func sensitive(id, name string) ontology.Node {
	return ontology.Node{ID: id, Label: ontology.LabelDatabase, Name: name, Properties: map[string]any{ontology.PropCrownJewel: true}}
}

// A BAS tool sends the same report every week: from edge-alb, customers-db was not reached. Two
// paths join them, and once the first is refuted the engine lists the second. The finding is about
// the path that the tool tested, in the second week as in the first.
func TestAReportThatComesEveryWeekIsRecordedEveryWeek(t *testing.T) {
	a, store, vs := weeklyEstate(t)
	put(t, store, []ontology.Node{entry("lb", "edge-alb", true), sensitive("db", "customers-db"),
		{ID: "web", Label: ontology.LabelVirtualMachine, Name: "web"}, {ID: "admin", Label: ontology.LabelVirtualMachine, Name: "admin"}},
		[]ontology.Edge{
			{Type: ontology.EdgeExposes, From: "lb", To: "web", ExploitProbability: 0.9}, {Type: ontology.EdgeRoutesTo, From: "web", To: "db", ExploitProbability: 0.9},
			{Type: ontology.EdgeExposes, From: "lb", To: "admin", ExploitProbability: 0.7}, {Type: ontology.EdgeRoutesTo, From: "admin", To: "db", ExploitProbability: 0.9},
		})
	listed := atWork(t, a)
	const report = `{"source":"bas-weekly","findings":[{"target":"customers-db","from":"edge-alb","outcome":"refuted"}]}`
	var got struct {
		Recorded int
		Results  []importResult
	}
	for week := 1; week <= 2; week++ {
		web := listed(week)["web"]
		rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", report)
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Recorded != 1 || got.Results[0].PathID != web {
			t.Fatalf("week %d: %s, want the finding on %s", week, rec.Body, web)
		}
	}
	if !strings.Contains(got.Results[0].Reason, "tested before") {
		t.Errorf("the reason does not say why it is this one: %q", got.Results[0].Reason)
	}
	// Another tool has tested neither of them, and has given both ends: it is shown what is on each.
	rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", strings.Replace(report, "bas-weekly", "pentest", 1))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if c := got.Results[0].Candidates; got.Recorded != 0 || len(c) != 2 || !strings.Contains(c[0].Route+c[1].Route, "edge-alb → admin → customers-db") {
		t.Errorf("another source: %s, want both paths with all their names", rec.Body)
	}
	if recs, _ := vs.List(context.Background(), auth.DefaultTenant); len(recs) != 1 {
		t.Errorf("%d verdicts in the file, want the latest of the one path", len(recs))
	}
	// Where it got through, the path is the first of them in the list. The refuted one is the likelier
	// of the two, and is the last there.
	rec = post(t, a.importValidations, unscopedAdmin(), "/validations/import", strings.NewReplacer("bas-weekly", "pentest", "refuted", "confirmed").Replace(report))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if admin := listed(2)["admin"]; got.Results[0].PathID != admin {
		t.Errorf("another source got through: %s, want it on %s, which leads the list", rec.Body, admin)
	}
}

// An engine that has just started lists nothing yet, which says nothing about a path. A verdict that
// went down at that moment would count for good as one on a path the engine had not predicted.
func TestAVerdictWaitsForTheFirstAnalysis(t *testing.T) {
	a, _, vs := weeklyEstate(t)
	for _, tc := range []struct {
		name, body string
		to         http.HandlerFunc
		want       int
	}{
		{"on a path", `{"pathId":"ap-1","outcome":"confirmed","source":"caldera"}`, a.putValidation, http.StatusServiceUnavailable},
		{"on an asset", `{"pathId":"ap-1","outcome":"refuted","source":"caldera","scope":"target"}`, a.putValidation, http.StatusServiceUnavailable},
		{"a missed route names none", `{"route":"vpn -> db","outcome":"missed","source":"caldera"}`, a.putValidation, http.StatusOK},
		{"nor does a forecast about a CVE", `{"route":"CVE-2026-1","outcome":"refuted","source":"kev","scope":"edge"}`, a.putValidation, http.StatusOK},
		{"a report with one", `{"findings":[{"route":"a -> b","outcome":"missed"},{"target":"db","outcome":"confirmed"}]}`, a.importValidations, http.StatusServiceUnavailable},
		{"a report without", `{"findings":[{"route":"a -> b","outcome":"missed"}]}`, a.importValidations, http.StatusOK},
	} {
		rec := post(t, tc.to, unscopedAdmin(), "/validations", tc.body)
		if rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
		if again := rec.Header().Get("Retry-After"); (again != "") != (tc.want == http.StatusServiceUnavailable) {
			t.Errorf("%s: Retry-After %q", tc.name, again)
		}
	}
	if recs, _ := vs.List(context.Background(), auth.DefaultTenant); len(recs) != 3 {
		t.Errorf("%d verdicts were recorded, want the three that need no path: %+v", len(recs), recs)
	}
}

// The routes that a tester walks are the first to be fixed, often before the report is in. The
// engine had predicted them, so that they were walked counts, against the score that it gave.
// That a closed route could not be walked does not: that is what the fix is for.
func TestAReportThatComesInAfterTheFix(t *testing.T) {
	a, store, vs := weeklyEstate(t)
	var nodes []ontology.Node
	var edges []ontology.Edge
	for _, app := range []string{"payments", "orders", "web"} {
		nodes = append(nodes, entry("lb-"+app, "alb-"+app, true), sensitive("db-"+app, app+"-db"))
		edges = append(edges, ontology.Edge{Type: ontology.EdgeExposes, From: "lb-" + app, To: "db-" + app, ExploitProbability: 0.9})
	}
	put(t, store, nodes, edges)
	listed := atWork(t, a)
	ids := listed(3)
	put(t, store, []ontology.Node{entry("lb-payments", "alb-payments", false), entry("lb-orders", "alb-orders", false)}, nil)
	listed(1)

	rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"source":"pentest","findings":[
	  {"pathId":"`+ids["payments-db"]+`","outcome":"confirmed"},{"pathId":"`+ids["orders-db"]+`","outcome":"refuted"},
	  {"pathId":"`+ids["web-db"]+`","outcome":"refuted"},{"pathId":"ap-mistyped","outcome":"confirmed"}]}`)
	var got struct {
		Recorded, Unlisted int
		Results            []importResult
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Recorded != 4 || got.Unlisted != 2 {
		t.Errorf("recorded %d, %d of them apart, want 4 and 2: %s", got.Recorded, got.Unlisted, rec.Body)
	}
	for i, says := range []string{"alb-payments → payments-db) is closed since 20", "says that the fix holds", "", "check the id"} {
		if reason := got.Results[i].Reason; !strings.Contains(reason, says) || (says == "") != (reason == "") {
			t.Errorf("finding %d: %q, want it to say %q", i+1, reason, says)
		}
	}
	m, err := vs.Metrics(context.Background(), auth.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	if m.Confirmed != 1 || m.Refuted != 1 || m.Unlisted != 2 {
		t.Errorf("figures %+v, want one confirmed, one refuted and two apart", m)
	}
	recs, _ := vs.List(context.Background(), auth.DefaultTenant)
	for _, r := range recs {
		if r.PathID == ids["payments-db"] && (r.PredictedBy != validation.PredictedByEngine || r.PredictedScore != 0.9 || r.Hops != 1 || !slices.Equal(r.RouteNames, []string{"alb-payments", "payments-db"})) {
			t.Errorf("the verdict on the closed path is %+v, want it against the path as the engine had it", r)
		}
	}

	// Somebody opens the route to orders again. Its last test was one of the fix, which is gone.
	put(t, store, []ontology.Node{entry("lb-orders", "alb-orders", true)}, nil)
	listed(2)
	for _, p := range a.view(unscopedAdmin()).shownPaths() {
		if p.ID == ids["orders-db"] && strings.Contains(p.PriorityReason, "could not walk") {
			t.Errorf("a route that is open again is shown as one nobody can walk: %q", p.PriorityReason)
		}
	}
}

// One report, every week, of two attempts on the same asset: one got through, one did not. Two paths
// match, and nothing says which one the second was about, in the second week as in the first. Then
// the path that was walked is fixed, and nothing gets through. That is a test of the fix: the path
// that is left was tried by nobody, and keeps its priority.
func TestAReportSaysTheSameEveryWeekBeforeAndAfterTheFix(t *testing.T) {
	a, store, vs := weeklyEstate(t)
	twoWaysIn(t, store)
	listed := atWork(t, a)
	ids := listed(2)
	week := func(outcomes ...string) []importResult {
		t.Helper()
		var findings []string
		for _, o := range outcomes {
			findings = append(findings, `{"target":"customers-db","outcome":"`+o+`"}`)
		}
		rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"source":"bas-weekly","findings":[`+strings.Join(findings, ",")+`]}`)
		var got struct{ Results []importResult }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Results) != len(outcomes) {
			t.Fatalf("%d %v %s", rec.Code, err, rec.Body)
		}
		return got.Results
	}
	figures := func(when string, want validation.Metrics) {
		t.Helper()
		m, err := vs.Metrics(context.Background(), auth.DefaultTenant)
		if err != nil || m.Confirmed != want.Confirmed || m.Refuted != want.Refuted || m.Unlisted != want.Unlisted {
			t.Errorf("%s: figures %+v %v, want %+v", when, m, err, want)
		}
	}
	for n := 1; n <= 2; n++ {
		got := week("confirmed", "refuted")
		if got[0].PathID != ids["app-one"] || got[1].Status != "unmatched" || len(got[1].Candidates) != 2 {
			t.Errorf("week %d: %+v, want the first on the likelier path, and the second on none", n, got)
		}
		figures("while both are listed", validation.Metrics{Confirmed: 1})
	}

	put(t, store, []ontology.Node{entry("lb1", "edge-one", false)}, nil)
	listed(1)
	for n := 3; n <= 4; n++ {
		got := week("refuted")[0]
		if got.PathID != ids["app-one"] || !strings.Contains(got.Reason, "tested before, which is not listed any more") || !strings.Contains(got.Reason, "says that the fix holds") {
			t.Errorf("week %d: %+v, want the test on the path that was fixed, and that the fix holds", n, got)
		}
		figures("after the fix", validation.Metrics{Confirmed: 1, Unlisted: 1})
	}
	if left := a.view(unscopedAdmin()).shownPaths(); len(left) != 1 || left[0].ID != ids["app-two"] || left[0].PriorityReason != "" {
		t.Errorf("the path that is left is %+v, want it as nobody tested it", left)
	}

	// Nothing is listed any more, and the tool gets through all the same.
	put(t, store, []ontology.Node{entry("lb2", "edge-two", false)}, nil)
	listed(0)
	if got := week("confirmed")[0]; got.PathID != ids["app-one"] || !strings.Contains(got.Reason, "no live path has the names given") || !strings.Contains(got.Reason, "look at the fix") {
		t.Errorf("got through after the fix: %+v, want it on the path that was fixed", got)
	}
}

// One path leads to the asset, and a report has two attempts on it: one got through, one did not. The
// path works, so it keeps its priority, whichever of the two the report has first. The other finding
// is answered with what it needs to be about another path.
func TestAReportDoesNotRefuteThePathThatItWalked(t *testing.T) {
	for name, findings := range map[string]string{
		"walked first":     `{"target":"customers-db","outcome":"confirmed"},{"target":"customers-db","outcome":"refuted"}`,
		"walked last":      `{"target":"customers-db","outcome":"refuted"},{"target":"customers-db","outcome":"confirmed"}`,
		"walked in part":   `{"target":"customers-db","outcome":"partial"},{"target":"customers-db","outcome":"refuted"}`,
		"the asset itself": `{"target":"customers-db","outcome":"refuted"},{"target":"customers-db","outcome":"confirmed","scope":"target"}`,
	} {
		t.Run(name, func(t *testing.T) {
			a, store, vs := weeklyEstate(t)
			twoWaysIn(t, store)
			put(t, store, []ontology.Node{entry("lb2", "edge-two", false)}, nil)
			listed := atWork(t, a)
			walked, why := listed(1)["app-one"], "got through, and is filed on the path that matches"
			if name == "the asset itself" {
				why = "reached customers-db, and only one live path leads there"
			}
			for week := 1; week <= 2; week++ {
				rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"source":"bas-weekly","findings":[`+findings+`]}`)
				var got struct {
					Recorded, Unmatched int
					Results             []importResult
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Recorded != 1 || got.Unmatched != 1 {
					t.Fatalf("week %d: %d %s, want one of the two recorded", week, rec.Code, rec.Body)
				}
				for _, r := range got.Results {
					if (r.Status == "recorded" && (r.PathID != walked || r.Route != "edge-one → app-one → customers-db")) || (r.Status == "unmatched" && !strings.HasPrefix(r.Reason, "another finding of this report "+why)) {
						t.Errorf("week %d: %+v, want the one that got through on %s, and the other to say why it is on none", week, r, walked)
					}
				}
			}
			m, err := vs.Metrics(context.Background(), auth.DefaultTenant)
			if err != nil || m.Refuted != 0 || m.Tested != 1 {
				t.Errorf("figures %+v %v, want one test, and nothing refuted", m, err)
			}
			for _, p := range a.view(unscopedAdmin()).shownPaths() {
				if strings.Contains(p.PriorityReason, "could not walk") {
					t.Errorf("the path that works is shown as one nobody can walk: %q", p.PriorityReason)
				}
			}
		})
	}
}

// The route to customers-db is closed when a tool tests it for the first time, and does not reach it.
// What is listed is the way to its replica, which nobody has tried: it keeps its priority.
func TestARefutedFindingDoesNotFallOnALongerName(t *testing.T) {
	a, store, vs := weeklyEstate(t)
	put(t, store, []ontology.Node{entry("lb1", "edge-one", true), sensitive("replica", "customers-db-replica")},
		[]ontology.Edge{{Type: ontology.EdgeExposes, From: "lb1", To: "replica", ExploitProbability: 0.9}})
	listed := atWork(t, a)
	replica := listed(1)["customers-db-replica"]
	for _, scope := range []string{"path", "target"} {
		rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"source":"bas-weekly","findings":[{"target":"customers-db","outcome":"refuted","scope":"`+scope+`"}]}`)
		var got struct{ Results []importResult }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Results) != 1 {
			t.Fatalf("%d %v %s", rec.Code, err, rec.Body)
		}
		if r := got.Results[0]; r.Status != "unmatched" || !strings.HasPrefix(r.Reason, "only a part of the name matches") || len(r.Candidates) != 1 || r.Candidates[0].PathID != replica {
			t.Errorf("scope %s: %+v, want it on no path, with that of the replica to choose", scope, r)
		}
	}
	if recs, _ := vs.List(context.Background(), auth.DefaultTenant); len(recs) != 0 {
		t.Errorf("recorded %+v, want nothing", recs)
	}
}

// One tool tests one asset every week, by whatever route. That is one test of one asset, although the
// engine files it on the route that is the likelier one at the time. Once no route is left, the finding
// is about the asset that was tested before.
func TestATestOfAnAssetCountsOnce(t *testing.T) {
	a, store, vs := weeklyEstate(t)
	twoWaysIn(t, store)
	listed := atWork(t, a)
	ids := listed(2)
	week := func(outcome, path string, want validation.Metrics) {
		t.Helper()
		rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"source":"bas-weekly","findings":[{"target":"customers-db","outcome":"`+outcome+`","scope":"target"}]}`)
		var got struct{ Results []importResult }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Results) != 1 || got.Results[0].Status != "recorded" || got.Results[0].PathID != path {
			t.Errorf("%d %v %s, want it recorded on %s", rec.Code, err, rec.Body, path)
		}
		m, err := vs.Metrics(context.Background(), auth.DefaultTenant)
		c, calErr := vs.Calibration(context.Background(), auth.DefaultTenant)
		if err != nil || calErr != nil || c.Target == nil {
			t.Fatal(err, calErr, c.Target)
		}
		if m.Confirmed != want.Confirmed || m.Refuted != want.Refuted || m.Unlisted != want.Unlisted || c.Target.Samples != 1 {
			t.Errorf("figures %+v, and %d tests of assets, want %+v and 1", m, c.Target.Samples, want)
		}
	}
	week("confirmed", ids["app-one"], validation.Metrics{Confirmed: 1})
	put(t, store, []ontology.Node{entry("lb1", "edge-one", false)}, nil)
	listed(1)
	week("confirmed", ids["app-two"], validation.Metrics{Confirmed: 1})
	week("refuted", ids["app-two"], validation.Metrics{Refuted: 1})
	week("confirmed", ids["app-two"], validation.Metrics{Confirmed: 1})
	put(t, store, []ontology.Node{entry("lb2", "edge-two", false)}, nil)
	listed(0)
	for range 2 {
		week("refuted", ids["app-two"], validation.Metrics{Confirmed: 1, Unlisted: 1})
	}
	recs, _ := vs.List(context.Background(), auth.DefaultTenant)
	if len(recs) != 3 || recs[1].AssetID != "db" || recs[2].AssetID != "db" {
		t.Errorf("the verdicts are %+v, want the last one of each route, on the asset db, and that of the closed one", recs)
	}
}

// twoWaysIn is an estate with a path to customers-db from each of two entries.
func twoWaysIn(t *testing.T, store graph.Store) {
	t.Helper()
	put(t, store, []ontology.Node{
		entry("lb1", "edge-one", true), entry("lb2", "edge-two", true), sensitive("db", "customers-db"),
		{ID: "vm1", Label: ontology.LabelVirtualMachine, Name: "app-one"}, {ID: "vm2", Label: ontology.LabelVirtualMachine, Name: "app-two"},
	}, []ontology.Edge{
		{Type: ontology.EdgeExposes, From: "lb1", To: "vm1", ExploitProbability: 0.9}, {Type: ontology.EdgeRoutesTo, From: "vm1", To: "db", ExploitProbability: 0.9},
		{Type: ontology.EdgeExposes, From: "lb2", To: "vm2", ExploitProbability: 0.7}, {Type: ontology.EdgeRoutesTo, From: "vm2", To: "db", ExploitProbability: 0.9},
	})
}

// A path that is closed is in no application any more. An administrator of one application who sends
// a report hears nothing of it, neither its names nor that it was tested: it could be another team's.
func TestAScopedReportHearsNothingOfAClosedPath(t *testing.T) {
	a, store, _ := weeklyEstate(t)
	in := func(app string, n ontology.Node) ontology.Node { n.Properties["app"] = app; return n }
	put(t, store, []ontology.Node{
		in("web", entry("lb-web", "alb-web", true)), in("web", sensitive("db-web", "web-db")),
		in("payments", entry("lb-pay", "alb-pay", true)), in("payments", sensitive("db-pay", "payments-db")),
	}, []ontology.Edge{
		{Type: ontology.EdgeExposes, From: "lb-web", To: "db-web", ExploitProbability: 0.9}, {Type: ontology.EdgeExposes, From: "lb-pay", To: "db-pay", ExploitProbability: 0.9},
	})
	listed := atWork(t, a)
	ids := listed(2)
	const report = `{"source":"bas","findings":[{"target":"web-db","outcome":"confirmed"},{"target":"db","from":"alb","outcome":"refuted"}]}`
	send := func(ctx context.Context) (string, []importResult) {
		t.Helper()
		rec := post(t, a.importValidations, ctx, "/validations/import", report)
		var got struct{ Results []importResult }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Results) != 2 {
			t.Fatalf("%d %v %s", rec.Code, err, rec.Body)
		}
		return rec.Body.String(), got.Results
	}
	send(unscopedAdmin())
	put(t, store, []ontology.Node{in("web", entry("lb-web", "alb-web", false))}, nil)
	listed(1)

	body, got := send(scopedAdmin("payments"))
	if left := got[1].Candidates; got[0].Status != "unmatched" || len(left) != 1 || left[0].PathID != ids["payments-db"] || strings.Contains(body, "web") {
		t.Errorf("an administrator of payments is answered %s", body)
	}
	if body, got := send(unscopedAdmin()); got[0].PathID != ids["web-db"] {
		t.Errorf("an administrator of everything is answered %s, want the closed path named", body)
	}
}

// What the history has of a path that is not listed says what a verdict on it is worth. One that a
// likelier path hides is open, so a verdict on it counts like any other, and there is nothing to
// tell its sender. A verdict on the asset names a path only to say which asset: what counts is
// whether a listed path reaches it, and not what became of the one that is named.
func TestAVerdictOnAPathThatIsNotListed(t *testing.T) {
	a, store, _ := weeklyEstate(t)
	twoWaysIn(t, store)
	put(t, store, []ontology.Node{entry("lb-eu", "alb-eu", true), sensitive("db-eu", "orders-db"), entry("lb-us", "alb-us", true), sensitive("db-us", "orders-db")},
		[]ontology.Edge{{Type: ontology.EdgeExposes, From: "lb-eu", To: "db-eu", ExploitProbability: 0.9}, {Type: ontology.EdgeExposes, From: "lb-us", To: "db-us", ExploitProbability: 0.5}})
	atWork(t, a)(4)
	h, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	h.ObservePass(auth.DefaultTenant, []history.Observation{
		{ID: "ap-hidden", Route: "edge-one → jump → customers-db", Score: 0.4}, {ID: "ap-closed", Route: "edge-old → customers-db", Score: 0.6},
		{ID: "ap-twin", Route: "edge-old → orders-db", Score: 0.6}, {ID: "ap-last", Route: "edge-old → ledger", Score: 0.6}}, 0)
	h.ObservePass(auth.DefaultTenant, []history.Observation{{ID: "ap-hidden", Hidden: true}}, 0)
	a.WithHistory(h)
	asset := a.targetCompromise(unscopedAdmin(), "db")
	if asset <= 0 {
		t.Fatal("the engine has no chance for customers-db")
	}
	const engine, sender = validation.PredictedByEngine, validation.PredictedBySender
	for _, tc := range []struct {
		path, scope, outcome string
		by                   string
		score, compromise    float64
		route, says          string
	}{
		{"ap-hidden", "path", "refuted", engine, 0.4, 0, "edge-one → jump → customers-db", ""},
		{"ap-hidden", "path", "confirmed", engine, 0.4, 0, "edge-one → jump → customers-db", ""},
		{"ap-closed", "path", "confirmed", engine, 0.6, 0, "edge-old → customers-db", "look at the fix"},
		{"ap-closed", "path", "refuted", sender, 0, 0, "edge-old → customers-db", "says that the fix holds"},
		{"ap-closed", "target", "refuted", engine, 0.6, asset, "edge-old → customers-db", ""},
		{"ap-closed", "target", "confirmed", engine, 0.6, asset, "edge-old → customers-db", ""},
		{"ap-hidden", "target", "refuted", engine, 0.4, asset, "edge-one → jump → customers-db", ""},
		{"ap-twin", "target", "refuted", engine, 0.6, 0, "edge-old → orders-db", ""}, // two have the name, and nobody knows which it is
		{"ap-last", "target", "refuted", sender, 0, 0, "edge-old → ledger", "no listed path reaches ledger now"},
		{"ap-last", "target", "confirmed", sender, 0, 0, "edge-old → ledger", "no listed path reaches ledger now"},
		{"ap-mistyped", "path", "refuted", sender, 0, 0, "", "check the id"},
		{"ap-mistyped", "target", "refuted", sender, 0, 0, "", "check the id"},
	} {
		vs, err := validation.New("")
		if err != nil {
			t.Fatal(err)
		}
		a.WithValidation(vs)
		rec := post(t, a.putValidation, unscopedAdmin(), "/validations", `{"pathId":"`+tc.path+`","scope":"`+tc.scope+`","outcome":"`+tc.outcome+`","source":"pentest","hops":7}`)
		var got struct {
			validation.Record
			Warning string
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %v %s", rec.Code, err, rec.Body)
		}
		hops := 7 // as the sender says, where the engine cannot
		if tc.route != "" {
			hops = strings.Count(tc.route, " → ")
		}
		if got.PredictedBy != tc.by || got.PredictedScore != tc.score || got.PredictedCompromise != tc.compromise || strings.Join(got.RouteNames, " → ") != tc.route || got.Hops != hops {
			t.Errorf("%s on %s (%s): recorded as %+v", tc.outcome, tc.path, tc.scope, got.Record)
		}
		if !strings.Contains(got.Warning, tc.says) || (tc.says == "") != (got.Warning == "") {
			t.Errorf("%s on %s (%s): the warning %q, want it to say %q", tc.outcome, tc.path, tc.scope, got.Warning, tc.says)
		}
		if m, _ := vs.Metrics(context.Background(), auth.DefaultTenant); (m.Unlisted == 0) != (tc.by == engine) {
			t.Errorf("%s on %s (%s): %d counted apart", tc.outcome, tc.path, tc.scope, m.Unlisted)
		}
	}
}

// awayHistory is a history that cannot be read.
type awayHistory struct {
	history.Temporal
	asked int
}

func (h *awayHistory) Get(string, string) (history.PathRecord, bool, error) {
	h.asked++
	return history.PathRecord{}, false, errAway
}

// A verdict on a path that is not listed needs the history, and a report needs the verdicts so far.
// While one of them cannot be read the verdict would go down for good as something it is not, so it
// is not taken, and its sender comes back with it.
func TestAVerdictWaitsForAStoreThatIsAway(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	vs := a.validation
	recorded := func() (ids []string) {
		recs, err := vs.List(context.Background(), auth.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			ids = append(ids, r.PathID)
		}
		return ids
	}
	refused := func(rec *httptest.ResponseRecorder, says string) {
		t.Helper()
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), says) || strings.Contains(rec.Body.String(), errAway.Error()) {
			t.Errorf("%d, Retry-After %q, %s; want 503 and %q", rec.Code, rec.Header().Get("Retry-After"), rec.Body, says)
		}
	}
	a.WithValidation(awayVerdicts{vs})
	refused(post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"findings":[{"pathId":"`+path+`","outcome":"confirmed"}]}`), "Nothing is recorded: send this again")
	if ids := recorded(); len(ids) != 0 {
		t.Errorf("without the verdicts so far, %q went down", ids)
	}

	a.WithValidation(vs).WithHistory(&awayHistory{})
	refused(post(t, a.putValidation, unscopedAdmin(), "/validations", `{"pathId":"ap-closed","outcome":"confirmed","source":"pentest"}`), "Nothing is recorded: send this again")
	if ids := recorded(); len(ids) != 0 {
		t.Errorf("without the history, %q went down", ids)
	}
	// The first finding of the report is on a listed path, and the second one stops it.
	rec := post(t, a.importValidations, unscopedAdmin(), "/validations/import", `{"findings":[{"pathId":"`+path+`","outcome":"confirmed"},{"pathId":"ap-closed","outcome":"confirmed"},{"pathId":"`+path+`","outcome":"refuted"}]}`)
	refused(rec, "could not record finding 2 of 3")
	if ids := recorded(); !slices.Equal(ids, []string{path}) {
		t.Errorf("the report is recorded on %q, want its first finding alone", ids)
	}
}

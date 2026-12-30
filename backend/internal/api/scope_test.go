package api

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/coverage"
)

// bypasses lists, as file:line, every place in src where a resolver takes a tenant or an
// application list from somewhere other than view: from the request context, from the
// API's own reads (kept for the REST handlers) or from a store read directly.
func bypasses(t *testing.T, name, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	direct := map[string]bool{"tenantOf": true, "graphTenantOf": true, "allowedApps": true}
	apiReads := map[string]bool{"snapshot": true, "rawSnapshot": true, "scopedLatest": true, "shownPaths": true, "scopedPathIDs": true, "mayActOnPath": true}
	stores := map[string]bool{"suppress": true, "ticket": true, "validation": true, "history": true, "analyzer": true, "coverage": true, "search": true, "batches": true}
	var found []string
	at := func(n ast.Node, what string) {
		found = append(found, fset.Position(n.Pos()).String()+": "+what)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && direct[id.Name] {
				at(x, id.Name)
			}
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch {
			case id.Name == "auth" && x.Sel.Name == "PrincipalFromContext":
				at(x, "auth.PrincipalFromContext")
			case id.Name == "a" && (apiReads[x.Sel.Name] || stores[x.Sel.Name]):
				at(x, "a."+x.Sel.Name)
			}
		}
		return true
	})
	return found
}

// The resolvers read through view, and only through it: which spelling of the tenant each
// store is keyed by, and what an app-scoped caller may see, is decided in scope.go once. A
// resolver that asks the request context for the tenant, or reads a store directly, picks
// for itself - which is how two resolvers came to read search and history under the wrong
// spelling of the tenant, and find nothing.
func TestResolversReadThroughTheView(t *testing.T) {
	files, err := filepath.Glob("schema*.go")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- a glob of this package's own files
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, bypasses(t, name, string(src))...)
		checked++
	}
	if checked < 5 {
		t.Fatalf("checked %d schema files; the glob no longer finds them", checked)
	}
	sort.Strings(found)
	for _, f := range found {
		t.Errorf("%s: read through a.view(ctx) instead", f)
	}

	// The check finds what it is there to find.
	planted := `package api
func (a *API) x(p graphql.ResolveParams) {
	_ = tenantOf(p.Context)
	_, _ = a.snapshot(p.Context)
	_, _, _ = a.suppress.Get(p.Context, "t", "id")
	_ = auth.PrincipalFromContext(p.Context)
	_ = a.view(p.Context).latest()
}`
	if got := bypasses(t, "planted.go", planted); len(got) != 4 {
		t.Errorf("the check found %d of the 4 planted bypasses: %v", len(got), got)
	}
}

// A connector that fails is among the feeds, for every caller. Why it fails can name
// accounts and roles, which a caller limited to some applications is not shown.
func TestAFailingConnectorIsAmongTheFeeds(t *testing.T) {
	cov := coverage.New()
	cov.Record("default", "trivy", 5, 4)
	cov.RecordRun("default", "aws", 0, 0, 0, "arn:aws:iam::111122223333:role/reader: access denied")
	a := seededAPI(t).WithCoverage(cov)
	const q = `{ ingestCoverage { source firstSeen lastSeen events stale failing lastError } }`
	for caller, want := range map[string]struct {
		ctx context.Context
		why string
	}{
		"the tenant's admin": {unscopedAdmin(), "arn:aws:iam::111122223333:role/reader: access denied"},
		"an application's":   {scopedAdmin("payments-api"), ""},
	} {
		feeds, _ := query(t, a, q, want.ctx)["ingestCoverage"].([]any)
		if len(feeds) != 2 {
			t.Fatalf("%s: feeds %v, want the scanner and the connector", caller, feeds)
		}
		trivy, aws := feeds[0].(map[string]any), feeds[1].(map[string]any)
		if trivy["source"] != "trivy" || trivy["failing"] != false || trivy["lastError"] != "" || trivy["lastSeen"] == nil {
			t.Errorf("%s: the scanner is %v", caller, trivy)
		}
		if aws["source"] != "aws" || aws["failing"] != true || aws["lastError"] != want.why || aws["stale"] != false {
			t.Errorf("%s: the connector is %v, want it failing with %q", caller, aws, want.why)
		}
		if aws["firstSeen"] != nil || aws["lastSeen"] != nil {
			t.Errorf("%s: a connector that never read anything was heard from: %v", caller, aws)
		}
	}
}

// A caller limited to one application got its own jewels under the tenant's probabilities, 5.8 of
// the 4 it was shown expected to fall, while the same query given arguments of its own simulated
// the caller's graph alone. It is one simulation now, of one part, and the violations are
// counted as they are listed.
func TestALimitedCallersRiskIsOfItsOwnPart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _, _ := twoAppAPI(t)
		synctest.Wait() // for the pass to be complete

		const figures = ` { anyCompromiseProbability anyCiLow expectedCompromised crownJewels { id compromiseProbability } } `
		const inFull = ` { sensitivityLow sensitivityHigh mixtureCompromiseProbability profileCompromise { profile } } `
		const q = `{ given: riskSimulation` + figures + `asked: riskSimulation(iterations: 2000)` + figures +
			`rest: riskSimulation` + inFull + `restAsked: riskSimulation(iterations: 2000)` + inFull +
			`posture { policyViolations } invariantViolations { severity } }`
		limited, everybody := query(t, a, q, scopedAdmin("payments")), query(t, a, q, unscopedAdmin())

		risk := func(data map[string]any) (jewels map[string]any, expected float64) {
			given := data["given"].(map[string]any)
			if !reflect.DeepEqual(given, data["asked"]) {
				t.Errorf("one question, two answers: %v, and with arguments %v", given, data["asked"])
			}
			jewels = map[string]any{}
			for _, j := range given["crownJewels"].([]any) {
				jewel := j.(map[string]any)
				jewels[jewel["id"].(string)] = jewel["compromiseProbability"]
			}
			return jewels, given["expectedCompromised"].(float64)
		}
		mine, expected := risk(limited)
		all, expectedOfAll := risk(everybody)
		if len(all) != 2 || len(mine) != 1 || mine["db-payments"] != all["db-payments"] {
			t.Errorf("the limited caller has %v of %v, want db-payments with the same figure", mine, all)
		}
		if expected != mine["db-payments"] || expectedOfAll <= expected {
			t.Errorf("%v of the caller's jewels are expected to fall, and %v of all: want the sum of what each is shown", expected, expectedOfAll)
		}
		for _, data := range []map[string]any{limited, everybody} {
			if n, listed := data["posture"].(map[string]any)["policyViolations"], len(data["invariantViolations"].([]any)); n != listed || n == 0 {
				t.Errorf("%v violations are counted and %d listed", n, listed)
			}
		}

		// The caller's simulation stops at the point estimates: what it leaves out is null, not 0.
		for name, value := range limited["rest"].(map[string]any) {
			if value != nil {
				t.Errorf("%s = %v, want null: nothing computed it", name, value)
			}
		}
		for _, rest := range []any{limited["restAsked"], everybody["rest"]} {
			for name, value := range rest.(map[string]any) {
				if value == nil {
					t.Errorf("%s is null, though the simulation has it", name)
				}
			}
		}
	})
}

// Every page of every team asks for its part after every pass.
func TestALimitedCallersRiskIsSimulatedOncePerPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _, _ := twoAppAPI(t)
		simulations := func(app string) int {
			t.Helper()
			synctest.Wait()
			request := &computeScope{remaining: 5, deadline: time.Now().Add(time.Minute), memo: map[string]any{}}
			got := query(t, a, `{ riskSimulation { crownJewels { id } } }`, context.WithValue(scopedAdmin(app), computeCtxKey{}, request))
			if got, want := fmt.Sprint(got), "map[riskSimulation:map[crownJewels:[map[id:db-"+app+"]]]]"; got != want {
				t.Errorf("the %s team gets %s, want %s", app, got, want)
			}
			return 5 - request.remaining
		}
		if first, second, other := simulations("payments"), simulations("payments"), simulations("web"); first != 1 || second != 0 || other != 1 {
			t.Errorf("%d simulations for a page, %d for the next one and %d for another team's, want 1, 0 and 1", first, second, other)
		}
		time.Sleep(time.Second) // the analyzer looks again at a graph that nobody changed
		if again := simulations("payments"); again != 1 {
			t.Errorf("%d simulations after another pass, want 1", again)
		}
	})
}

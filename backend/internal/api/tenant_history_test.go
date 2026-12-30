package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/graphql-go/graphql"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
)

// The analyzer records the history under the tenant the graph keys it by, normalized:
// "Acme-Corp" in a token is "acme_corp" there. The API used to read it back under the
// token's own spelling, so a tenant named anything but lower-case letters, digits and
// underscores saw no trend, no MTTR and no path ages, however long it had been watched.
func TestATenantReadsTheHistoryTheAnalyzerWroteForIt(t *testing.T) {
	a, _ := testAPI(t)
	h, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithHistory(h)
	h.ObservePass(graph.NormalizeTenant("Acme-Corp"), []history.Observation{{ID: "ap-1", Route: "web → db", Score: 0.9}}, 42)

	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "sso:a", Role: auth.RoleViewer, Tenant: "Acme-Corp"})
	res := graphql.Do(graphql.Params{Schema: schema, Context: ctx,
		RequestString: "{ history { trend { criticalPaths riskPct } } }"})
	if len(res.Errors) > 0 {
		t.Fatalf("query errored: %v", res.Errors)
	}
	trend, _ := res.Data.(map[string]any)["history"].(map[string]any)["trend"].([]any)
	if len(trend) == 0 {
		t.Fatalf("Acme-Corp sees no trend, though the analyzer recorded a pass for it: %v", res.Data)
	}
}

// A path opened while the clock was an hour ahead, before the engine restarted, has been open
// for no time until the clock is past that - and not for less than none.
func TestAPathOpenedByAClockThatWasAheadHasNoNegativeAge(t *testing.T) {
	a := seededAPI(t)
	path := func(q string) map[string]any {
		t.Helper()
		paths, _ := query(t, a, q)["attackPaths"].([]any)
		if len(paths) == 0 {
			t.Fatal("no attack path")
		}
		return paths[0].(map[string]any)
	}
	file := filepath.Join(t.TempDir(), "history.json")
	ahead := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(file, fmt.Appendf(nil,
		`{"paths": [{"id": %q, "tenant": "default", "open": true, "first_seen": %q, "last_seen": %q}]}`,
		path("{ attackPaths { id } }")["id"], ahead, ahead), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := history.New(file)
	if err != nil {
		t.Fatal(err)
	}
	a.WithHistory(h)
	if got := path("{ attackPaths { firstSeen openForSeconds } }"); got["firstSeen"] != ahead || got["openForSeconds"] != 0 {
		t.Errorf("the path is open since %v for %v seconds, want since %v for 0", got["firstSeen"], got["openForSeconds"], ahead)
	}
}

// A path is not new, nor never reopened, because its history cannot be read: the query says so.
func TestTheAgeOfAPathIsNotKnownWithoutItsHistory(t *testing.T) {
	a := seededAPI(t)
	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	ask := func() (string, int) {
		res := graphql.Do(graphql.Params{Schema: schema, Context: viewerCtx(), RequestString: `{ attackPaths { firstSeen openForSeconds reopens } }`})
		got, _ := json.Marshal(res.Data)
		return string(got), len(res.Errors)
	}
	if got, failed := ask(); got != `{"attackPaths":[{"firstSeen":null,"openForSeconds":null,"reopens":0}]}` || failed != 0 {
		t.Errorf("before the history has the path: %s, %d errors", got, failed)
	}
	a.WithHistory(&awayHistory{})
	if got, failed := ask(); got != `{"attackPaths":[{"firstSeen":null,"openForSeconds":null,"reopens":null}]}` || failed != 3 {
		t.Errorf("without the history: %s, %d errors, want nothing said and three", got, failed)
	}
}

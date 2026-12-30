package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/graphql-go/graphql"

	"github.com/luiacuaniello/perspectivegraph/internal/ai"
	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// capRecorder captures audit records so a test can assert a read was logged.
type capRecorder struct {
	actions []string
	records []audit.Record // the same, with who and what
}

func (c *capRecorder) Record(_ context.Context, action, subject, role, tenant string, fields map[string]any) {
	c.actions = append(c.actions, action)
	c.records = append(c.records, audit.Record{Action: action, Subject: subject, Role: role, Tenant: tenant, Fields: fields})
}

// last is the latest record of an action.
func (c *capRecorder) last(t *testing.T, action string) audit.Record {
	t.Helper()
	for _, r := range slices.Backward(c.records) {
		if r.Action == action {
			return r
		}
	}
	t.Fatalf("no %q record; got %v", action, c.actions)
	return audit.Record{}
}
func (c *capRecorder) has(action string) bool {
	for _, a := range c.actions {
		if a == action {
			return true
		}
	}
	return false
}

func testAPI(t *testing.T) (*API, *capRecorder) {
	t.Helper()
	ctx := context.Background()
	m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	a := New(m, analyzer.NewService(m, time.Second, nil), nil)
	cap := &capRecorder{}
	a.audit = cap // the tamper-evident reads log (here: capturing) - white-box
	return a, cap
}

func viewerCtx() context.Context {
	return auth.WithPrincipal(context.Background(),
		auth.Principal{Subject: "tester", Role: auth.RoleViewer, Tenant: "default"})
}

// The tool is a map of how to breach the org, so *reads* of the attack paths and
// the exports must land in the audit log - not just writes.
func TestAttackPathsQueryIsAudited(t *testing.T) {
	a, cap := testAPI(t)
	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	res := graphql.Do(graphql.Params{
		Schema:        schema,
		RequestString: "{ attackPaths { id } }",
		Context:       viewerCtx(),
	})
	if len(res.Errors) > 0 {
		t.Fatalf("query errored: %v", res.Errors)
	}
	if !cap.has("view.attack_paths") {
		t.Errorf("viewing attack paths must be audited; got actions %v", cap.actions)
	}
}

func TestExportIsAudited(t *testing.T) {
	a, cap := seededAPI(t), &capRecorder{}
	a.audit = cap

	for _, tc := range []struct {
		name, want string
		h          func(*API) func(rw *httptest.ResponseRecorder)
	}{
		{"ndjson", "export.ndjson", func(api *API) func(*httptest.ResponseRecorder) {
			return func(rw *httptest.ResponseRecorder) {
				api.exportNDJSON(rw, httptest.NewRequest("GET", "/export/ndjson", nil).WithContext(viewerCtx()))
			}
		}},
		{"oscal", "export.oscal", func(api *API) func(*httptest.ResponseRecorder) {
			return func(rw *httptest.ResponseRecorder) {
				api.exportOSCAL(rw, httptest.NewRequest("GET", "/export/oscal", nil).WithContext(viewerCtx()))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cap.actions = nil
			tc.h(a)(httptest.NewRecorder())
			if !cap.has(tc.want) {
				t.Errorf("export must be audited as %q; got %v", tc.want, cap.actions)
			}
		})
	}
}

// The "api" record of a request is written before the handler runs, so it is the same for a
// write that happened and one that was refused. A refusal therefore has a record of its own,
// which says who asked for what - for every write there is, and none for a page that only asks
// whether the caller may write.
func TestARefusedWriteIsRecorded(t *testing.T) {
	log := &capRecorder{}
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, log) })
	withBoards(t, a)

	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/suppressions"},
		{http.MethodDelete, "/suppressions/p1"},
		{http.MethodPost, "/tickets"},
		{http.MethodPost, "/tickets/t1/close"},
		{http.MethodPost, "/remediation/pr"},
		{http.MethodPost, "/validations"},
		{http.MethodPost, "/validations/import"},
		{http.MethodDelete, "/validations/v1"},
	} {
		if rec := serve(t, a, asRole(c.method, c.path, "{}", auth.RoleViewer)); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s as a viewer: %d, want 403", c.method, c.path, rec.Code)
		}
		r := log.last(t, "auth.deny")
		if r.Subject != "tester" || r.Role != "viewer" || r.Tenant != "acme" ||
			r.Fields["reason"] != "write_forbidden" || r.Fields["method"] != c.method || r.Fields["path"] != c.path {
			t.Errorf("%s %s was recorded as %+v", c.method, c.path, r)
		}
		log.records = nil
	}

	serve(t, a, asRole(http.MethodGet, "/auth/me", "", auth.RoleViewer))
	for _, r := range log.records {
		if r.Action == "auth.deny" {
			t.Error("asking whether a write would be taken was recorded as a refused one")
		}
	}
}

// Deleting a verdict takes away what the engine is graded by. It left the "api" record alone,
// so one deleted and one that was never there read the same.
func TestADeletedVerdictIsRecorded(t *testing.T) {
	log := &capRecorder{}
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, log) })
	_, verdicts := withBoards(t, a)
	kept, err := verdicts.Put(context.Background(), validation.Record{
		PathID: "p1", Tenant: "acme", Outcome: validation.Confirmed, Source: "caldera"})
	if err != nil {
		t.Fatal(err)
	}

	if rec := serve(t, a, asRole(http.MethodDelete, "/validations/"+kept.ID, "", auth.RoleAdmin)); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if r := log.last(t, "validation.delete"); r.Subject != "tester" || r.Fields["id"] != kept.ID {
		t.Errorf("recorded as %+v", r)
	}
	log.actions = nil
	if rec := serve(t, a, asRole(http.MethodDelete, "/validations/"+kept.ID, "", auth.RoleAdmin)); rec.Code != http.StatusNotFound {
		t.Fatalf("deleting it again: %d", rec.Code)
	}
	if log.has("validation.delete") {
		t.Error("a verdict that was not there was recorded as deleted")
	}
}

// failingAI is a provider that gets the question and answers with an error.
type failingAI struct {
	fakeAI
	err error
}

func (f *failingAI) Complete(context.Context, string, string) (ai.Answer, error) {
	return ai.Answer{}, f.err
}

// The attack paths leave with the question. A provider that then answers with an error has
// received them all the same, so the call is recorded either way, and says how it ended.
func TestAnAICallIsRecordedHoweverItEnds(t *testing.T) {
	a, log := testAPI(t)
	seedPRPath(t, a)
	ask := func() int {
		rec := httptest.NewRecorder()
		a.handleAISummary(rec, httptest.NewRequest(http.MethodGet, "/ai/summary", nil).WithContext(viewerCtx()))
		return rec.Code
	}
	a.WithAI(&fakeAI{enabled: true})
	if code := ask(); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if r := log.last(t, "ai.summary"); r.Fields["outcome"] != "ok" || r.Fields["provider"] != "anthropic" {
		t.Errorf("answered, recorded as %+v", r)
	}
	log.records = nil
	a.WithAI(&failingAI{fakeAI{enabled: true}, errors.New("529 overloaded")})
	if code := ask(); code != http.StatusBadGateway {
		t.Fatalf("status %d", code)
	}
	if r := log.last(t, "ai.summary"); r.Fields["outcome"] != "error" || r.Subject != "tester" {
		t.Errorf("not answered, recorded as %+v", r)
	}
}

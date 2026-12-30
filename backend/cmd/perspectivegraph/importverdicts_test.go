package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// The command says on which path it filed each finding of a report. A refuted one that several
// paths match is left out, with the paths to choose from: it takes the priority away from the
// path it is filed on.
func TestImportVerdictsSaysWhereEachOneGoes(t *testing.T) {
	var posted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			_, _ = io.WriteString(w, `{"data":{"status":{"passes":3},"attackPaths":[
				{"id":"p1","priority":90,"nodes":[{"id":"lb1","name":"metrics-lb"},{"id":"c1","name":"cluster-admin (effective)"}]},
				{"id":"p2","priority":50,"nodes":[{"id":"lb2","name":"ops-lb"},{"id":"c2","name":"cluster-admin"}]},
				{"id":"p3","priority":40,"nodes":[{"id":"lb3","name":"ci-runner"},{"id":"c2","name":"cluster-admin"}]}]}}`)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"validations":[]}`)
			return
		}
		var body struct{ PathID, Outcome string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		posted = append(posted, strings.TrimSpace(body.Outcome+" "+body.PathID))
	}))
	defer srv.Close()
	for _, tc := range []struct {
		findings string
		says     []string
		posted   []string
	}{
		{`{"target":"cluster-admin","outcome":"refuted"},
		  {"target":"cluster-admin","from":"ops-lb","outcome":"refuted"},
		  {"target":"cluster-admin","outcome":"refuted","scope":"target"},
		  {"target":"ledger","outcome":"refuted"},
		  {"from":"ops-lb","target":"ledger","outcome":"missed"}`, []string{
			`✗ target="cluster-admin" from="": 2 live paths match, and nothing says which one was refuted: give its entry (from) or its pathId`,
			"      ops-lb → cluster-admin (p2)\n      ci-runner → cluster-admin (p3)\n",
			"✓ refuted on ops-lb → cluster-admin (p2)\n",
			"✓ refuted for cluster-admin, by any path (p2)\n",
			`no live path matches target="ledger"`,
			"✓ missed: ops-lb → ledger\n",
			"recorded 3 verdict(s), 2 unmatched",
		}, []string{"refuted p2", "refuted p2", "missed"}},
		// The findings of a report are judged together: what got through on a path is not refuted there.
		{`{"target":"cluster-admin","from":"ops-lb","outcome":"refuted"},
		  {"target":"cluster-admin","outcome":"confirmed"},
		  {"target":"cluster-admin","from":"ci-runner","outcome":"refuted"},
		  {"target":"cluster-admin","from":"ci-runner","outcome":"confirmed"},
		  {"target":"cluster-admin","outcome":"refuted","scope":"target"}`, []string{
			"✓ confirmed on ci-runner → cluster-admin (p3)\n",
			`✗ target="cluster-admin" from="ci-runner": another finding of this report got through, and is filed on the path that matches (ci-runner → cluster-admin)`,
			`✗ target="cluster-admin" from="": another finding of this report reached cluster-admin`,
			"recorded 3 verdict(s), 2 unmatched",
		}, []string{"refuted p2", "confirmed p3", "confirmed p3"}},
		{`{"target":"cluster-admin","from":"metrics-lb","outcome":"refuted"},
		  {"target":"cluster-admin (effective)","from":"metrics-lb","outcome":"refuted"}`, []string{
			`✗ target="cluster-admin" from="metrics-lb": only a part of the name matches, so another asset may be meant: give its whole name, or a pathId - skipped` + "\n      metrics-lb → cluster-admin (effective) (p1)\n",
			"✓ refuted on metrics-lb → cluster-admin (effective) (p1)\n",
		}, []string{"refuted p1"}},
		{`{"pathId":"p2","outcome":"confirmed"}, {"pathId":"p2","outcome":"refuted"}`, []string{
			"✓ confirmed on ops-lb → cluster-admin (p2)\n",
			`✗ pathId="p2": another finding of this report gives the same pathId and got further, and that is what counts - skipped`,
		}, []string{"confirmed p2"}},
	} {
		posted = nil
		out, err := importVerdicts(t, srv.URL, `{"source":"pacu","findings":[`+tc.findings+`]}`)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tc.says {
			if !strings.Contains(out, want) {
				t.Errorf("the command does not say %q:\n%s", want, out)
			}
		}
		if !slices.Equal(posted, tc.posted) {
			t.Errorf("posted %q, want %q:\n%s", posted, tc.posted, out)
		}
	}
}

// importVerdicts runs the command on a report, and returns what it prints.
func importVerdicts(t *testing.T, api, report string) (string, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(file, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	err = runImportVerdicts([]string{"-api", api, "-file", file})
	os.Stdout = saved
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), err
}

// An asset that is open to anyone is a path of one node, and a finding can name it as any other. An
// engine that cannot tell its paths is no engine without paths: nothing is filed then.
func TestImportVerdictsKnowsAPathOfOneNodeFromNoPath(t *testing.T) {
	answer, posted := "", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/graphql":
			_, _ = io.WriteString(w, answer)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"validations":[]}`)
		default:
			posted++
		}
	}))
	defer srv.Close()
	const report = `{"source":"pentest","findings":[{"pathId":"p1","outcome":"refuted"},{"target":"customer-exports","outcome":"refuted","scope":"target"}]}`

	answer = `{"data":{"status":{"passes":3},"attackPaths":[{"id":"p1","priority":90,"nodes":[{"id":"b1","name":"customer-exports"}]}]}}`
	out, err := importVerdicts(t, srv.URL, report)
	if err != nil || posted != 2 || !strings.Contains(out, "✓ refuted on customer-exports (p1)\n") || !strings.Contains(out, "✓ refuted for customer-exports, by any path (p1)\n") {
		t.Errorf("%d verdicts posted, error %v:\n%s", posted, err, out)
	}
	for body, want := range map[string]string{
		`{"data":{"status":{"passes":3},"attackPaths":null},"errors":[{"message":"suppression store unreachable"}]}`: "suppression store unreachable",
		`{"data":{"status":{"passes":0},"attackPaths":[]}}`:                                                          "first analysis",
	} {
		answer, posted = body, 0
		if out, err := importVerdicts(t, srv.URL, report); err == nil || !strings.Contains(err.Error(), want) || posted != 0 {
			t.Errorf("%s: %d verdicts posted, error %v, want one that says %q:\n%s", body, posted, err, want, out)
		}
	}
}

// A tool sends the same report every week, and the command files it by the rule of the import
// endpoint. Of two attempts on one asset that say nothing of the route, the one that got through is
// on the likelier path every week, and the other on none. After the fix, a test that does not get
// through is about the path that was fixed, which the engine does not list any more: the one behind
// it was tried by nobody.
func TestImportVerdictsSaysTheSameEveryWeekBeforeAndAfterTheFix(t *testing.T) {
	const left = `{"id":"p2","priority":50,"nodes":[{"id":"lb","name":"edge-alb"},{"id":"vm2","name":"admin"},{"id":"db","name":"customers-db"}]}`
	listed := `{"id":"p1","priority":90,"nodes":[{"id":"lb","name":"edge-alb"},{"id":"vm1","name":"web"},{"id":"db","name":"customers-db"}]},` + left
	vs, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	var filed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/graphql":
			_, _ = io.WriteString(w, `{"data":{"status":{"passes":3},"attackPaths":[`+listed+`]}}`)
		case r.Method == http.MethodGet:
			recs, _ := vs.List(r.Context(), "")
			_ = json.NewEncoder(w).Encode(map[string]any{"validations": recs})
		default:
			var body struct{ PathID, Outcome, Source string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			filed = append(filed, body.Outcome+" "+body.PathID)
			if _, err := vs.Put(r.Context(), validation.Record{
				PathID: body.PathID, Outcome: validation.Outcome(body.Outcome), Source: body.Source, PredictedBy: validation.PredictedByEngine,
				RouteNames: []string{"edge-alb", map[string]string{"p1": "web", "p2": "admin"}[body.PathID], "customers-db"},
			}); err != nil {
				t.Error(err)
			}
		}
	}))
	defer srv.Close()
	week := func(outcomes ...string) string {
		t.Helper()
		var findings []string
		for _, o := range outcomes {
			findings = append(findings, `{"target":"customers-db","from":"edge-alb","outcome":"`+o+`"}`)
		}
		filed = nil
		out, err := importVerdicts(t, srv.URL, `{"source":"bas-weekly","findings":[`+strings.Join(findings, ",")+`]}`)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for n := 1; n <= 2; n++ {
		out := week("confirmed", "refuted")
		if !slices.Equal(filed, []string{"confirmed p1"}) || !strings.Contains(out, "2 live paths join the two, and nothing says which one was refuted") {
			t.Errorf("week %d: filed %q, want the first on the likelier path alone:\n%s", n, filed, out)
		}
	}
	listed = left
	for n := 3; n <= 4; n++ {
		out := week("refuted")
		if !slices.Equal(filed, []string{"refuted p1"}) || !strings.Contains(out, "✓ refuted on edge-alb → web → customers-db (p1) - the one that this source tested before, which is not listed any more") {
			t.Errorf("week %d: filed %q, want it on the path that was fixed:\n%s", n, filed, out)
		}
	}
}

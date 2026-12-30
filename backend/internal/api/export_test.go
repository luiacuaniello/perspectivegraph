package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/compliance"
	"github.com/luiacuaniello/perspectivegraph/internal/exportsign"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// exports asks for both files as a caller of the tenant, limited to apps if there are any.
func exports(a *API, tenant string, apps ...string) map[string]*httptest.ResponseRecorder {
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "auditor", Role: auth.RoleViewer, Tenant: tenant, Apps: apps})
	got := map[string]*httptest.ResponseRecorder{}
	for name, serve := range map[string]http.HandlerFunc{"ndjson": a.exportNDJSON, "oscal": a.exportOSCAL} {
		rw := httptest.NewRecorder()
		serve(rw, httptest.NewRequest(http.MethodGet, "/export/"+name, nil).WithContext(ctx))
		got[name] = rw
	}
	return got
}

// An export of an environment nobody has read is refused. It was a signed file that said "0
// critical attack path(s)": from an engine that had received nothing, from one whose first
// analysis had not finished, and for a token whose tenant does not exist.
func TestAnExportSaysWhetherAnythingWasAnalysed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a, log := testAPI(t)
		signer, err := exportsign.New(strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		a.WithExportSigner(signer)

		refused := func(when, tenant string, apps ...string) {
			t.Helper()
			for name, rw := range exports(a, tenant, apps...) {
				var body struct{ Code, Error string }
				if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
					t.Fatalf("%s, %s: not JSON: %v (%.120s)", when, name, err, rw.Body)
				}
				if rw.Code != http.StatusServiceUnavailable || body.Code != "not_analysed" || !strings.Contains(body.Error, `tenant "`+tenant+`"`) {
					t.Errorf("%s: %s answered %d %+v, want a 503 that names the tenant", when, name, rw.Code, body)
				}
				if h := rw.Header().Get("X-PerspectiveGraph-Signature"); h != "" {
					t.Errorf("%s: %s signed its refusal", when, name)
				}
				if log.has("export." + name) {
					t.Errorf("%s: %s was recorded as taken", when, name)
				}
			}
		}
		pass := func() { time.Sleep(2 * time.Second); synctest.Wait() } // one runs every second

		store, err := a.manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		refused("before the first pass", graph.DefaultTenant)

		go func() { _ = a.analyzer.Run(ctx) }()
		pass()
		refused("nothing received", graph.DefaultTenant)

		// One asset, exposed, and nothing it leads to: an environment without a route.
		if err := store.UpsertNode(ctx, ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge",
			Properties: map[string]any{ontology.PropInternetExposed: true, "app": "shop"}}); err != nil {
			t.Fatal(err)
		}
		refused("the data is there, its analysis is not", graph.DefaultTenant)

		pass()
		refused("a tenant that does not exist", "acmee")
		refused("an application that does not exist", graph.DefaultTenant, "shopp")

		at := a.analyzer.Status(graph.DefaultTenant).AnalyzedAt.Format(time.RFC3339)
		for _, apps := range [][]string{nil, {"shop"}} {
			for name, rw := range exports(a, graph.DefaultTenant, apps...) {
				h := rw.Header()
				if rw.Code != http.StatusOK || h.Get("X-PerspectiveGraph-AssetsRead") != "1" || h.Get("X-PerspectiveGraph-AnalysedAt") != at {
					t.Errorf("read, and without a route: %s answered %d %v, want 200, 1 asset at %s", name, rw.Code, h, at)
				}
				if h.Get("X-PerspectiveGraph-Signature") == "" || !log.has("export."+name) {
					t.Errorf("%s: not signed, or not recorded", name)
				}
			}
		}
	})
}

// oldPass is an analysis that a replica of an earlier release shares, without the number of
// assets it read. The replica that reads it analyses nothing itself.
type oldPass struct {
	analyzer.PassStore
	at         time.Time
	gate, rest []byte
}

func (oldPass) Assign(context.Context, []string) []string { return nil }
func (oldPass) Holds(context.Context, string) bool        { return false }

func (oldPass) Heads(context.Context) (map[string]analyzer.PassHeads, error) {
	return map[string]analyzer.PassHeads{graph.DefaultTenant: {Gate: 1, Complete: 1}}, nil
}

func (p oldPass) Load(context.Context, string, int64, bool) (analyzer.SavedPass, bool, error) {
	return analyzer.SavedPass{Seq: 1, GraphVersion: 1, AnalyzedAt: p.at, Gate: p.gate, Rest: p.rest}, true, nil
}

// In the middle of an upgrade a replica serves what one of the earlier release has analysed. How
// many assets that read is not known. The exports and the assistant said that nothing had been
// analysed.
func TestAPassOfAnEarlierReleaseIsExportedWithoutItsAssetCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a, _ := testAPI(t)
		a.WithAI(&fakeAI{enabled: true})
		store, err := a.manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		saved := func(payload string) []byte {
			var b bytes.Buffer
			zw := gzip.NewWriter(&b)
			if _, err := zw.Write([]byte(payload)); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			return b.Bytes()
		}
		old := oldPass{at: time.Now(), gate: saved(`{"paths":[],"commits":[]}`),
			rest: saved(`{"violations":[],"risk":{"crown_jewels":[{"id":"db"}]},"shared":true,"passes":7}`)}
		a.analyzer.WithPartition(old).WithPassStore(old)
		go func() { _ = a.analyzer.Run(ctx) }()
		time.Sleep(5 * time.Second) // it looks for the passes of the others every two
		synctest.Wait()

		answers := func() map[string]*httptest.ResponseRecorder {
			got := exports(a, graph.DefaultTenant)
			got["summary"] = httptest.NewRecorder()
			a.handleAISummary(got["summary"], httptest.NewRequest(http.MethodGet, "/ai/summary", nil).WithContext(viewerCtx()))
			return got
		}
		for name, rw := range answers() {
			if rw.Code != http.StatusServiceUnavailable {
				t.Errorf("%s of an empty graph answered %d, want 503", name, rw.Code)
			}
		}
		for _, n := range []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "db", Label: ontology.LabelDatabase, Properties: map[string]any{ontology.PropCrownJewel: true}},
		} {
			if err := store.UpsertNode(ctx, n); err != nil {
				t.Fatal(err)
			}
		}
		at := old.at.UTC().Format(time.RFC3339)
		got := answers()
		for name, rw := range got {
			if h := rw.Header(); rw.Code != http.StatusOK || h.Get("X-PerspectiveGraph-AnalysedAt") != at || len(h.Values("X-PerspectiveGraph-AssetsRead")) > 0 {
				t.Errorf("%s answered %d %v, want 200, analysed at %s, and no number of assets", name, rw.Code, h, at)
			}
		}
		if body := got["oscal"].Body.String(); !strings.Contains(body, "from what it had read by "+at) || strings.Contains(body, "assets-read") {
			t.Errorf("the document gives a number of assets that nobody counted: %.900s", body)
		}
	})
}

// That there is no attack path is said only after a search, in each place that says it: to the
// assistant's model, in both exports, and in posture, which the MCP server passes on. An estate
// where nothing is marked sensitive read like a clean one. The cases are analyzer.NotAllClear's.
func TestNoAttackPathIsSaidOnlyAfterASearch(t *testing.T) {
	lb := ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true, "app": "shop"}}
	web := ontology.Node{ID: "web", Label: ontology.LabelContainer, Name: "web"}
	db := ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}}
	public := ontology.Node{ID: "public", Label: ontology.LabelDatabase, Name: "billing",
		Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropInternetExposed: true}}
	toWeb := ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: "web", ExploitProbability: 0.9}
	toDB := ontology.Edge{Type: ontology.EdgeConnectsTo, From: "web", To: "db", ExploitProbability: 0.9}
	blog := ontology.Node{ID: "blog", Label: ontology.LabelContainer, Name: "blog", Properties: map[string]any{"app": "blog"}}
	leaked := ontology.Node{ID: "ci", Label: ontology.LabelUser, Name: "ci", Properties: map[string]any{ontology.PropCredentialExposed: true, "app": "blog"}}
	blogToDB := ontology.Edge{Type: ontology.EdgeConnectsTo, From: "blog", To: "db", ExploitProbability: 0.9}
	ciToBlog := ontology.Edge{Type: ontology.EdgeAssumes, From: "ci", To: "blog", ExploitProbability: 0.9}

	for _, c := range []struct {
		name  string
		event ontology.Event
		apps  []string // the applications that the caller is limited to
		paths int      // how many there are, all of them suppressed
		open  bool     // except for those through none of the caller's applications
		want  string
	}{
		{name: "searched, and none found", event: ontology.Event{Nodes: []ontology.Node{lb, web, db}, Edges: []ontology.Edge{toWeb}}},
		{name: "nothing sensitive", event: ontology.Event{Nodes: []ontology.Node{lb, web}, Edges: []ontology.Edge{toWeb}},
			want: "no asset is marked sensitive, so there was nothing to search a path to"},
		{name: "nothing exposed", event: ontology.Event{Nodes: []ontology.Node{web, db}, Edges: []ontology.Edge{toDB}},
			want: "no asset is an entry point, as far as the engine knows, so there was nowhere to search a path from"},
		{name: "a sensitive asset is public", event: ontology.Event{Nodes: []ontology.Node{web, public}},
			want: "1 sensitive asset(s) can be reached from the internet directly, without any path (see the policy violations)"},
		{name: "a limited caller sees nothing sensitive", apps: []string{"shop"},
			event: ontology.Event{Nodes: []ontology.Node{lb, web, db}, Edges: []ontology.Edge{toWeb}},
			want:  "no asset that this access may see is marked sensitive, so there was nothing to search a path to"},
		{name: "a limited caller sees a sensitive asset that a path of others leads to", apps: []string{"blog"}, paths: 1, open: true,
			event: ontology.Event{Nodes: []ontology.Node{lb, web, db, blog}, Edges: []ontology.Edge{toWeb, toDB, blogToDB}},
			want:  "1 sensitive asset(s) that this access may see can be reached by a path that goes through none of its applications"},
		{name: "the path of others is suppressed", apps: []string{"blog"}, paths: 1,
			event: ontology.Event{Nodes: []ontology.Node{lb, web, db, blog}, Edges: []ontology.Edge{toWeb, toDB, blogToDB}}},
		{name: "the path of a limited caller is suppressed, and one of others is open", apps: []string{"blog"}, paths: 2, open: true,
			event: ontology.Event{Nodes: []ontology.Node{lb, web, db, blog, leaked}, Edges: []ontology.Edge{toWeb, toDB, blogToDB, ciToBlog}},
			want:  "1 sensitive asset(s) that this access may see can be reached by a path that goes through none of its applications"},
		{name: "every path suppressed", paths: 1, event: ontology.Event{Nodes: []ontology.Node{lb, web, db}, Edges: []ontology.Edge{toWeb, toDB}}},
		{name: "every path suppressed, and a sensitive asset is public", paths: 1,
			event: ontology.Event{Nodes: []ontology.Node{lb, web, db, public}, Edges: []ontology.Edge{toWeb, toDB}},
			want:  "1 sensitive asset(s) can be reached from the internet directly, without any path (see the policy violations)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(context.Background())
				defer stop()
				a, _ := testAPI(t)
				st, err := suppress.New("")
				if err != nil {
					t.Fatal(err)
				}
				model := &fakeAI{enabled: true}
				a.WithSuppress(st).WithAI(model)
				store, err := a.manager.For(ctx, graph.DefaultTenant)
				if err != nil {
					t.Fatal(err)
				}
				if err := graph.ApplyEvent(ctx, store, c.event); err != nil {
					t.Fatal(err)
				}
				go func() { _ = a.analyzer.Run(ctx) }()
				time.Sleep(2 * time.Second) // a pass runs every second
				synctest.Wait()
				paths, shown := a.analyzer.Latest(graph.DefaultTenant), 0
				if len(paths) != c.paths {
					t.Fatalf("%d paths found, want %d", len(paths), c.paths)
				}
				for _, p := range paths {
					if len(c.apps) == 0 || pathMatchesAnyApp(p, c.apps) {
						shown++
					} else if c.open {
						continue
					}
					if _, err := st.Put(ctx, suppress.Record{PathID: p.ID, Tenant: graph.DefaultTenant, Reason: suppress.ReasonAcceptRisk, Owner: "ana"}); err != nil {
						t.Fatal(err)
					}
				}

				says, told := "", "There are currently no open attack paths to a crown jewel."
				switch {
				case shown > 0:
					told = "There is no open attack path on the list: the team has suppressed the 1 that there are."
				case c.want != "":
					told = "The list of attack paths is empty."
				}
				if c.want != "" {
					says = " This is not an all-clear: " + c.want + "."
				}

				caller := auth.WithPrincipal(ctx, auth.Principal{Subject: "ana", Role: auth.RoleViewer, Tenant: graph.DefaultTenant, Apps: c.apps})
				a.handleAISummary(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ai/summary", nil).WithContext(caller))
				if want := "environment:\n\n" + told + says + "\n\nWrite"; !strings.Contains(model.gotUser, want) {
					t.Errorf("the model is told\n%s\nwant\n%s", model.gotUser, want)
				}
				files := exports(a, graph.DefaultTenant, c.apps...)
				for file, rw := range files {
					if got := rw.Header().Get("X-PerspectiveGraph-NotAllClear"); rw.Code != http.StatusOK || got != c.want {
						t.Errorf("%s answered %d and says %q, want 200 and %q", file, rw.Code, got, c.want)
					}
				}
				var doc compliance.Document
				if err := json.Unmarshal(files["oscal"].Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if got := doc.AssessmentResults.Results[0].Description; strings.Contains(got, "all-clear") != (says != "") || !strings.HasSuffix(got, says) {
					t.Errorf("the document reads %q, want it to end with %q", got, says)
				}
				var want any // null
				if c.want != "" {
					want = c.want
				}
				if got := query(t, a, `{ posture { notAllClear } }`, caller)["posture"].(map[string]any)["notAllClear"]; got != want {
					t.Errorf("posture says %v, want %v", got, want)
				}
			})
		})
	}
}

// unreadableGraph is a graph whose database went away after the analysis.
type unreadableGraph struct{ graph.Store }

func (unreadableGraph) Snapshot(context.Context) (graph.Snapshot, error) {
	return graph.Snapshot{}, errors.New("the database went away")
}

// Whether "no attack path" is an all-clear is read from the graph. Where that cannot be read, no
// file is written that looks like one, and the model is not asked.
func TestNoAllClearIsGivenWithoutTheGraph(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a, log := testAPI(t)
		model := &fakeAI{enabled: true}
		a.WithAI(model)
		store, err := a.manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertNode(ctx, ontology.Node{ID: "web", Label: ontology.LabelContainer, Name: "web"}); err != nil {
			t.Fatal(err)
		}
		go func() { _ = a.analyzer.Run(ctx) }()
		time.Sleep(2 * time.Second) // a pass runs every second
		synctest.Wait()

		a.manager, err = graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return unreadableGraph{store}, nil })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.manager.For(ctx, graph.DefaultTenant); err != nil {
			t.Fatal(err)
		}
		answers := exports(a, graph.DefaultTenant)
		answers["summary"] = httptest.NewRecorder()
		a.handleAISummary(answers["summary"], httptest.NewRequest(http.MethodGet, "/ai/summary", nil).WithContext(viewerCtx()))
		for name, rw := range answers {
			if rw.Code != http.StatusInternalServerError || !strings.Contains(rw.Body.String(), "graph cannot be read") || log.has("export."+name) {
				t.Errorf("%s answered %d %.200s, want a 500 that says why, and no record of an export", name, rw.Code, rw.Body)
			}
		}
		if model.calls != 0 {
			t.Errorf("the model was asked %d times", model.calls)
		}
	})
}

// The feed keeps the assets of a suppressed path, and says that it is one. It marked them like
// any other, so the alerts about an asset the team had looked at went on being raised.
func TestTheFeedSaysWhichPathsAreSuppressed(t *testing.T) {
	until := time.Date(2026, 7, 14, 0, 0, 0, 0, time.UTC)
	node := func(id string) ontology.Node { return ontology.Node{ID: id, Name: id} }
	records := buildEnrichment("acme", []analyzer.AttackPath{
		{ID: "one", Score: 0.9, Nodes: []ontology.Node{node("lb"), node("web"), node("db")}},
		{ID: "two", Score: 0.5, Nodes: []ontology.Node{node("vpn"), node("db")}},
	}, map[string]suppress.Record{"one": {PathID: "one", Tenant: "acme", Reason: suppress.ReasonFalsePositive, Owner: "ana", Note: "ours", ExpiresAt: &until}})

	const decided = `[{"path_id":"one","reason":"false-positive","owner":"ana","expires_at":"2026-07-14T00:00:00Z"}]`
	got := map[string]string{}
	for _, r := range records {
		raw, err := json.Marshal(r.Suppressions)
		if err != nil {
			t.Fatal(err)
		}
		got[r.AssetID] = fmt.Sprintf("%d paths, suppressed %v %s", r.PathCount, r.Suppressed, raw)
	}
	if want := map[string]string{
		"lb": "1 paths, suppressed true " + decided, "web": "1 paths, suppressed true " + decided,
		"db":  "2 paths, suppressed false " + decided, // the other path is open
		"vpn": "1 paths, suppressed false null",
	}; !maps.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// failingDecisions is a store of suppressions that cannot be read.
type failingDecisions struct{ suppress.Suppressions }

func (failingDecisions) ActiveSet(context.Context, string) (map[string]suppress.Record, error) {
	return nil, errors.New("the database went away")
}

// Both files carry the decisions the board has, and none is written when they cannot be read:
// it would show every path as open.
func TestTheExportsCarryTheDecisions(t *testing.T) {
	a := seededAPI(t)
	st, err := suppress.New("")
	if err != nil {
		t.Fatal(err)
	}
	a.WithSuppress(st)
	id := a.analyzer.Latest(graph.DefaultTenant)[0].ID
	if _, err := st.Put(context.Background(), suppress.Record{PathID: id, Tenant: graph.DefaultTenant, Reason: suppress.ReasonDuplicate, Owner: "ana"}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"ndjson": `"suppressed":true,"suppressions":[{"path_id":"` + id + `","reason":"duplicate","owner":"ana"}]`,
		"oscal": `"status": "deviation-approved"`} {
		if got := exports(a, graph.DefaultTenant)[name].Body.String(); !strings.Contains(got, want) {
			t.Errorf("%s has no %s:\n%.600s", name, want, got)
		}
	}

	a.WithSuppress(failingDecisions{})
	for name, rw := range exports(a, graph.DefaultTenant) {
		if rw.Code != http.StatusInternalServerError || !strings.Contains(rw.Body.String(), "the suppressions cannot be read") {
			t.Errorf("%s answered %d %.200s", name, rw.Code, rw.Body)
		}
	}
}

// The history counts the open paths, suppressed or not, and says beside it how many the team
// still has before it.
func TestTheHistorySaysHowManyOpenPathsAreActive(t *testing.T) {
	a := seededAPI(t)
	st, err := suppress.New("")
	if err != nil {
		t.Fatal(err)
	}
	h, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	id := a.analyzer.Latest(graph.DefaultTenant)[0].ID
	h.ObservePass(graph.DefaultTenant, []history.Observation{{ID: id}, {ID: "another"}}, 40)
	a.WithSuppress(st).WithHistory(h)
	const ask = `{ history { openPaths activePaths } }`
	if got := fmt.Sprint(query(t, a, ask)["history"]); got != "map[activePaths:2 openPaths:2]" {
		t.Errorf("before: %s", got)
	}
	for _, path := range []string{id, "a path that is gone"} {
		if _, err := st.Put(context.Background(), suppress.Record{PathID: path, Tenant: graph.DefaultTenant, Reason: suppress.ReasonAcceptRisk, Owner: "ana"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := fmt.Sprint(query(t, a, ask)["history"]); got != "map[activePaths:1 openPaths:2]" {
		t.Errorf("with one of the two suppressed: %s", got)
	}
}

// A path that starts from an IAM user is a supposition, a leaked key, and one from a load
// balancer is not. The API, the feed and the assistant told nobody which was which.
func TestEveryReaderIsToldHowAnAttackGetsIn(t *testing.T) {
	a := estateAPI(t, 3, func(node func(ontology.Node), exposes func(from, to string, p float64)) {
		node(ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-alb", Properties: map[string]any{ontology.PropInternetExposed: true}})
		node(ontology.Node{ID: "user", Label: ontology.LabelUser, Name: "ci-bot", Properties: map[string]any{ontology.PropCredentialExposed: true}})
		node(ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}})
		node(ontology.Node{ID: "bucket", Label: ontology.LabelBucket, Name: "uploads", Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropPublicAccess: true}})
		exposes("lb", "db", 0.9)
		exposes("user", "db", 0.8)
	})
	entries := map[string]string{}
	for _, p := range query(t, a, `{ attackPaths { entry nodes { id } } }`)["attackPaths"].([]any) {
		path := p.(map[string]any)
		entries[path["nodes"].([]any)[0].(map[string]any)["id"].(string)] = path["entry"].(string)
	}
	if want := map[string]string{"lb": "internet", "user": "credential", "bucket": "public"}; !maps.Equal(entries, want) {
		t.Errorf("the API says %v, want %v", entries, want)
	}

	feed := map[string]string{}
	for _, r := range buildEnrichment("acme", a.analyzer.Latest(graph.DefaultTenant), nil) {
		feed[r.AssetID] = fmt.Sprint(r.Entries)
	}
	if want := map[string]string{"lb": "[internet]", "user": "[credential]", "bucket": "[public]", "db": "[credential internet]"}; !maps.Equal(feed, want) {
		t.Errorf("the feed says %v, want %v", feed, want)
	}

	told, err := a.pathContext(viewerCtx(), 15)
	if err != nil {
		t.Fatal(err)
	}
	for name, words := range map[string]string{"edge-alb": "entry reachable from the internet",
		"ci-bot": "entry by credentials that are assumed to have leaked", "uploads": "entry open to anyone"} {
		if !slices.ContainsFunc(strings.Split(told, "\n"), func(l string) bool { return strings.Contains(l, "] "+name) && strings.Contains(l, words) }) {
			t.Errorf("the assistant is not told of %s: %q\n%s", name, words, told)
		}
	}
}

// Alerts are about hosts and containers, never about a CVE. The feed said kev of the CVE alone,
// so a rule that ranks alerts by it never ranked one.
func TestTheFeedSaysWhichAssetsHaveAKnownExploitedWeaknessOnAPath(t *testing.T) {
	node := func(id string, kev bool) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelCVE, Properties: map[string]any{ontology.PropKEV: kev}}
	}
	host, db := ontology.Node{ID: "host", Label: ontology.LabelContainer}, ontology.Node{ID: "db", Label: ontology.LabelDatabase}
	got := map[string]string{}
	for _, r := range buildEnrichment("acme", []analyzer.AttackPath{
		{ID: "one", Nodes: []ontology.Node{host, node("CVE-2021-44228", true), db}},
		{ID: "two", Nodes: []ontology.Node{{ID: "other"}, node("CVE-2020-1", false), db}},
	}, nil) {
		got[r.AssetID] = fmt.Sprintf("kev %v, on a path %v", r.KEV, r.KEVOnPath)
	}
	if want := map[string]string{
		"host": "kev false, on a path true", "CVE-2021-44228": "kev true, on a path true", "db": "kev false, on a path true",
		"other": "kev false, on a path false", "CVE-2020-1": "kev false, on a path false",
	}; !maps.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

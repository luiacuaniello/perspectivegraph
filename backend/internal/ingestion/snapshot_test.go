package ingestion

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// withSnapshot is a collector's event that declares itself complete for scope.
func withSnapshot(source, scope string) []ontology.Event {
	evs := oneEvent(source)
	evs[0].Snapshot = &ontology.Snapshot{Scope: scope}
	return evs
}

// How an ingest becomes a complete snapshot - the declaration that makes the engine
// retract what it omits - and every way it must not.
func TestTheSnapshotDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		produces    []ontology.Event
		wantScope   string // "" = partial
		wantStatus  int
	}{
		{"the collector vouches for its scope", "", withSnapshot("trivy", "image:app:1.0"), "image:app:1.0", http.StatusAccepted},
		{"a collector that does not is partial", "", oneEvent("k8s"), "", http.StatusAccepted},
		{"the sender names the scope", "?snapshot=cluster:prod", oneEvent("k8s"), "cluster:prod", http.StatusAccepted},
		{"the sender declares a filtered scan partial", "?snapshot=none", withSnapshot("trivy", "image:app:1.0"), "", http.StatusAccepted},
		{"a pull request's scan is never complete", "?slug=acme/app&sha=abc", withSnapshot("trivy", "image:app:1.0"), "", http.StatusAccepted},
		{"asking for it on a pull request is refused", "?slug=acme/app&sha=abc&snapshot=cluster:prod", oneEvent("k8s"), "", http.StatusBadRequest},
		{"a scope with a space is refused", "?snapshot=my%20cluster", oneEvent("k8s"), "", http.StatusBadRequest},
		{"an overlong scope is refused", "?snapshot=" + strings.Repeat("x", ontology.MaxScopeLen+1), oneEvent("k8s"), "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub := &batchPublisher{}
			c := &fakeCollector{source: tc.produces[0].Source, produces: tc.produces}
			before := time.Now().UTC()
			rec := do(NewServer(pub, c).Handler(),
				httptest.NewRequest(http.MethodPost, "/ingest/"+c.source+tc.query, strings.NewReader("{}")))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status %d (%s), want %d", rec.Code, rec.Body, tc.wantStatus)
			}
			if tc.wantStatus != http.StatusAccepted {
				if len(pub.got) != 0 {
					t.Errorf("a refused ingest published %d event(s)", len(pub.got))
				}
				return
			}
			got := pub.got[0].Snapshot
			switch {
			case tc.wantScope == "" && got != nil:
				t.Fatalf("snapshot %+v, want a partial ingest", got)
			case tc.wantScope != "" && (got == nil || got.Scope != tc.wantScope):
				t.Fatalf("snapshot %+v, want scope %q", got, tc.wantScope)
			case got != nil && got.Taken.Before(before):
				t.Errorf("taken %v: the engine stamps the time it received the snapshot", got.Taken)
			}
		})
	}
}

// A collector is told the scope its report was declared complete for. When it finds that the
// report cannot be complete, the report is taken for what it holds and takes nothing away,
// and the answer says so. What it adds stays part of that scope, for the next complete one to
// take back.
func TestAReportDeclaredCompleteThatIsNot(t *testing.T) {
	const why = "it has no Pod"
	for _, tc := range []struct {
		name, query, wantTold string
		notes                 Notes
		wantScope, wantPartOf string
	}{
		{"complete", "?snapshot=cluster:prod", "cluster:prod", Notes{}, "cluster:prod", ""},
		{"not complete", "?snapshot=cluster:prod", "cluster:prod", Notes{Incomplete: why}, "", "cluster:prod"},
		{"the collector's own scope", "", "", Notes{Incomplete: why}, "", "cluster:own"},
		{"declared partial", "?snapshot=none", "", Notes{}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub := &batchPublisher{}
			c := &fakeCollector{source: "k8s", produces: withSnapshot("k8s", "cluster:own"), notes: tc.notes}
			rec := do(NewServer(pub, c).Handler(),
				httptest.NewRequest(http.MethodPost, "/ingest/k8s"+tc.query, strings.NewReader("{}")))
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if c.gotOpts.Snapshot != tc.wantTold {
				t.Errorf("the collector was told %q, want %q", c.gotOpts.Snapshot, tc.wantTold)
			}
			scope := ""
			if sn := pub.got[0].Snapshot; sn != nil {
				scope = sn.Scope
			}
			if partOf := pub.got[0].PartialOf; scope != tc.wantScope || partOf != tc.wantPartOf {
				t.Errorf("snapshot scope %q and part of %q, want %q and %q", scope, partOf, tc.wantScope, tc.wantPartOf)
			}
			if said := strings.Contains(rec.Body.String(), `"incomplete":"`+why+`"`); said != (tc.notes.Incomplete != "") {
				t.Errorf("answer %s", rec.Body)
			}
		})
	}
}

// What a collector does not read is told to whoever sent it, by type, and said nowhere when
// there is nothing.
func TestTheAnswerNamesWhatWasNotRead(t *testing.T) {
	for _, tc := range []struct {
		ignored map[string]int
		want    string
	}{
		{map[string]int{"aws.efs": 1, "aws.rds-cluster": 3}, `"ignored":{"aws.efs":1,"aws.rds-cluster":3}`},
		{nil, ""},
	} {
		c := &fakeCollector{source: "custodian", produces: oneEvent("custodian"), notes: Notes{Ignored: tc.ignored}}
		rec := do(NewServer(&batchPublisher{}, c).Handler(),
			httptest.NewRequest(http.MethodPost, "/ingest/custodian", strings.NewReader("{}")))
		if body := rec.Body.String(); rec.Code != http.StatusAccepted || !strings.Contains(body, tc.want) ||
			strings.Contains(body, "ignored") != (tc.want != "") {
			t.Errorf("status %d, answer %s, want %q in it", rec.Code, body, tc.want)
		}
	}
}

// A pre-normalized event cannot declare itself complete from its body: the one way to
// ask is the query parameter, where an operator writes it on purpose - not a field an
// event copied from somewhere else carries in unnoticed.
func TestAnEventsBodyCannotDeclareASnapshot(t *testing.T) {
	body := `{"source":"k8s","kind":"asset","nodes":[{"id":"n1","label":"Container","name":"x"}],
		"snapshot":{"scope":"cluster:prod","taken":"2020-01-01T00:00:00Z"}, "partial_of":"cluster:prod"}`
	pub := &batchPublisher{}
	rec := do(NewServer(pub).Handler(), httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(body)))
	if rec.Code != http.StatusAccepted || pub.got[0].Snapshot != nil || pub.got[0].PartialOf != "" {
		t.Fatalf("status %d, snapshot %+v, part of %q: the body's declaration was honoured", rec.Code, pub.got[0].Snapshot, pub.got[0].PartialOf)
	}
	pub = &batchPublisher{}
	rec = do(NewServer(pub).Handler(), httptest.NewRequest(http.MethodPost, "/ingest/events?snapshot=cluster:prod", strings.NewReader(body)))
	if sn := pub.got[0].Snapshot; rec.Code != http.StatusAccepted || sn == nil || sn.Scope != "cluster:prod" || sn.Taken.Year() == 2020 {
		t.Fatalf("status %d, snapshot %+v: want the parameter's scope, taken now", rec.Code, sn)
	}
}

// A collector that could not read its report in full names the scope it is a part of. "none"
// says the ingest belongs to no scope at all, so the scope's next snapshot leaves it alone.
func TestAnIngestDeclaredPartialBelongsToNoScope(t *testing.T) {
	for query, want := range map[string]string{"": "repository:app", "?snapshot=none": ""} {
		cut := oneEvent("semgrep")
		cut[0].PartialOf = "repository:app"
		pub := &batchPublisher{}
		c := &fakeCollector{source: "semgrep", produces: cut}
		rec := do(NewServer(pub, c).Handler(), httptest.NewRequest(http.MethodPost, "/ingest/semgrep"+query, strings.NewReader("{}")))
		if rec.Code != http.StatusAccepted || pub.got[0].PartialOf != want {
			t.Errorf("%q: status %d, a part of %q, want %q", query, rec.Code, pub.got[0].PartialOf, want)
		}
	}
}

// An event whose nodes carry a pull request's commit never retracts, whoever declares it.
func TestAnEventCarryingAPullRequestIsNeverComplete(t *testing.T) {
	body := `{"source":"k8s","kind":"asset","nodes":[{"id":"n1","label":"Container","name":"x",
		"properties":{"repo_slug":"acme/app","commit_sha":"abc"}}]}`
	pub := &batchPublisher{}
	rec := do(NewServer(pub).Handler(), httptest.NewRequest(http.MethodPost, "/ingest/events?snapshot=cluster:prod", strings.NewReader(body)))
	if rec.Code != http.StatusAccepted || pub.got[0].Snapshot != nil {
		t.Fatalf("status %d, snapshot %+v", rec.Code, pub.got[0].Snapshot)
	}
}

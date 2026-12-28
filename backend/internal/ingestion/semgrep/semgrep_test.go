package semgrep

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const sample = `{
  "results": [
    {
      "check_id": "python.lang.security.audit.dangerous-subprocess-use.dangerous-subprocess-use",
      "path": "src/payments/handler.py",
      "start": { "line": 42 },
      "extra": {
        "message": "OS command injection",
        "severity": "ERROR",
        "metadata": { "cwe": ["CWE-78"], "category": "security", "confidence": "HIGH" }
      }
    },
    {
      "check_id": "generic.secrets.security.detected-aws-secret-access-key",
      "path": "src/payments/config.py",
      "start": { "line": 7 },
      "extra": {
        "message": "hardcoded AWS key",
        "severity": "ERROR",
        "metadata": { "category": "secrets", "confidence": "HIGH" }
      }
    }
  ]
}`

func TestParse(t *testing.T) {
	events, err := New().Parse(strings.NewReader(sample), ingestion.Options{Repository: "payments-api"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0]

	// 1 repository + 1 weakness + 1 secret = 3 nodes.
	if len(ev.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(ev.Nodes))
	}

	byLabel := map[ontology.Label]ontology.Node{}
	for _, n := range ev.Nodes {
		byLabel[n.Label] = n
	}
	if _, ok := byLabel[ontology.LabelRepository]; !ok {
		t.Error("missing Repository node")
	}
	w, ok := byLabel[ontology.LabelWeakness]
	if !ok {
		t.Fatal("missing Weakness node")
	}
	if w.Properties[ontology.PropSeverity] != "HIGH" {
		t.Errorf("weakness severity = %v, want HIGH (ERROR normalized)", w.Properties[ontology.PropSeverity])
	}
	if w.Properties["cwe"] != "CWE-78" {
		t.Errorf("weakness cwe = %v, want CWE-78", w.Properties["cwe"])
	}
	// The secrets-category rule must become a Secret, not a Weakness.
	if _, ok := byLabel[ontology.LabelSecret]; !ok {
		t.Error("secrets-category finding should map to a Secret node")
	}

	// Every finding edge originates from the repository with AFFECTS.
	repoID := ontology.NewID(ontology.LabelRepository, "payments-api")
	if len(ev.Edges) != 2 {
		t.Fatalf("expected 2 AFFECTS edges, got %d", len(ev.Edges))
	}
	for _, e := range ev.Edges {
		if e.Type != ontology.EdgeAffects || e.From != repoID {
			t.Errorf("unexpected edge %+v", e)
		}
	}

	// ERROR → HIGH on the shared cross-collector scale (0.7) × HIGH confidence.
	if got := exploitProbability("ERROR", "HIGH"); got != 0.7 {
		t.Errorf("exploitProbability(ERROR,HIGH) = %v, want 0.7", got)
	}
}

// Each word a version of Semgrep writes for a severity has its place on the shared scale:
// the ones rules use since 1.72, the older ones, and either in lower case.
func TestSemgrepSeverities(t *testing.T) {
	for written, want := range map[string]struct {
		severity string
		p        float64
	}{
		"CRITICAL": {"CRITICAL", 0.9}, "HIGH": {"HIGH", 0.7}, "MEDIUM": {"MEDIUM", 0.4}, "LOW": {"LOW", 0.2},
		"ERROR": {"HIGH", 0.7}, "WARNING": {"MEDIUM", 0.4}, "INFO": {"LOW", 0.2},
		"critical": {"CRITICAL", 0.9}, "warning": {"MEDIUM", 0.4},
		"SOMETHING": {"UNKNOWN", 0.1}, "": {"UNKNOWN", 0.1},
	} {
		events, err := New().Parse(strings.NewReader(`{"results":[{"check_id":"sqli","path":"app.py","start":{"line":1},
			"extra":{"severity":"`+written+`","metadata":{"confidence":"HIGH"}}}]}`), ingestion.Options{Repository: "acme/api"})
		if err != nil {
			t.Fatal(err)
		}
		if got := events[0].Nodes[1].Properties[ontology.PropSeverity]; got != want.severity || events[0].Edges[0].ExploitProbability != want.p {
			t.Errorf("%q: severity %v, p %v, want %s and %v", written, got, events[0].Edges[0].ExploitProbability, want.severity, want.p)
		}
	}
}

// Semgrep passes a rule's metadata on as its author wrote it. A string where another rule
// has a list is read, any other shape is left out, and neither costs the other findings.
func TestAFindingKeepsItsPlaceWhateverItsRulesMetadata(t *testing.T) {
	for metadata, want := range map[string]string{
		`{"cwe":"CWE-833: Deadlock","owasp":"A05:2021"}`:                             "CWE-833: Deadlock|A05:2021",
		`{"cwe":["CWE-89: SQL Injection","CWE-564"],"owasp":["A03:2021","A1:2017"]}`: "CWE-89: SQL Injection|A03:2021",
		`{"cwe":[],"owasp":null}`:                                                    "|",
		`{"cwe":{"id":89},"owasp":3,"category":[1],"confidence":{}}`:                 "|",
		`{}`: "|",
	} {
		events, err := New().Parse(strings.NewReader(`{"results":[
			{"check_id":"one","path":"a.go","start":{"line":1},"extra":{"severity":"HIGH","metadata":`+metadata+`}},
			{"check_id":"two","path":"b.go","start":{"line":2},"extra":{"severity":"HIGH","metadata":{"cwe":["CWE-22"]}}}]}`), ingestion.Options{})
		if err != nil {
			t.Errorf("%s: the whole report was refused: %v", metadata, err)
			continue
		}
		if len(events[0].Nodes) != 3 {
			t.Fatalf("%s: %d nodes, want the repository and two findings", metadata, len(events[0].Nodes))
		}
		if p := events[0].Nodes[1].Properties; fmt.Sprintf("%v|%v", p["cwe"], p["owasp"]) != want {
			t.Errorf("%s: cwe %q, owasp %q, want %s", metadata, p["cwe"], p["owasp"], want)
		}
	}
}

// A Semgrep report does not say which repository it is of. Its slug names it as well as its
// repo does; the findings of a report that comes with neither share one name, and the answer
// says so.
func TestTheRepositoryIsWhatTheSenderCallsIt(t *testing.T) {
	for _, tc := range []struct {
		opts   ingestion.Options
		want   string
		remark bool
	}{
		{ingestion.Options{Repository: "two", RepoSlug: "acme/two"}, "two", false},
		{ingestion.Options{RepoSlug: "acme/two", CommitSHA: "1111111"}, "acme/two", false},
		{ingestion.Options{CommitSHA: "1111111"}, "unknown-repo", true},
	} {
		var notes ingestion.Notes
		tc.opts.Notes = &notes
		events, err := New().Parse(strings.NewReader(sample), tc.opts)
		if err != nil {
			t.Fatal(err)
		}
		if n := events[0].Nodes[0]; n.Name != tc.want || n.ID != ontology.NewID(ontology.LabelRepository, tc.want) {
			t.Errorf("%+v: the repository is %q, want %q", tc.opts, n.Name, tc.want)
		}
		if remarked := len(notes.Warnings) == 1 && strings.Contains(notes.Warnings[0], "?repo="); remarked != tc.remark {
			t.Errorf("%+v: remarks %q, want one: %v", tc.opts, notes.Warnings, tc.remark)
		}
		if events[0].Snapshot != nil || events[0].PartialOf != "" {
			t.Errorf("%+v: a commit's report says what its repository holds", tc.opts)
		}
	}
}

// A report retracts the findings it no longer lists only when it describes a named
// repository in full: every unnamed report shares one default name, a file semgrep
// could not analyse has findings missing, and a pull request's scan describes a change.
func TestWhenASemgrepScanIsComplete(t *testing.T) {
	for _, tc := range []struct {
		name, report string
		opts         ingestion.Options
		want         string
	}{
		{"a named repository", `{"results":[],"errors":[]}`, ingestion.Options{Repository: "acme/api"}, "repository:acme/api"},
		{"an unnamed one", `{"results":[]}`, ingestion.Options{}, ""},
		{"a file it could not analyse", `{"results":[],"errors":[{"type":"ParseError"}]}`, ingestion.Options{Repository: "acme/api"}, ""},
		{"a pull request's scan", `{"results":[]}`, ingestion.Options{Repository: "acme/api", RepoSlug: "acme/api", PRNumber: 7}, ""},
		{"files it scanned", `{"results":[],"errors":[],"paths":{"scanned":["app.py"]}}`, ingestion.Options{Repository: "acme/api"}, "repository:acme/api"},
		{"a run that scanned no file", `{"results":[],"errors":[],"paths":{"scanned":[]}}`, ingestion.Options{Repository: "acme/api"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evs, err := New().Parse(strings.NewReader(tc.report), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if sn := evs[0].Snapshot; sn != nil {
				got = sn.Scope
			}
			if got != tc.want {
				t.Fatalf("scope %q, want %q", got, tc.want)
			}
		})
	}
}

// A scan with a file semgrep could not analyse names the repository it is a part of: the next
// scan in full takes back what only this one listed. A pull request's scan is no part of it.
func TestAScanWithErrorsNamesItsRepository(t *testing.T) {
	const cut = `{"results":[],"errors":[{"type":"ParseError"}]}`
	for want, opts := range map[string]ingestion.Options{
		"repository:acme/api": {Repository: "acme/api"},
		"":                    {Repository: "acme/api", RepoSlug: "acme/api", PRNumber: 7},
	} {
		evs, err := New().Parse(strings.NewReader(cut), opts)
		if err != nil {
			t.Fatal(err)
		}
		if evs[0].Snapshot != nil || evs[0].PartialOf != want {
			t.Errorf("%+v: a snapshot %+v, a part of %q, want a part of %q", opts, evs[0].Snapshot, evs[0].PartialOf, want)
		}
	}
}

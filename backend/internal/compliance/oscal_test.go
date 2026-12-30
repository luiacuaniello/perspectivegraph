package compliance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// of is an analysis of 40 assets that found these paths.
func of(paths []analyzer.AttackPath) Assessment {
	return Assessment{Tenant: "acme", Paths: paths, Assets: 40, AnalyzedAt: time.Date(2026, 6, 14, 11, 59, 30, 0, time.UTC)}
}

func samplePaths() []analyzer.AttackPath {
	return []analyzer.AttackPath{
		{
			ID:    "ap-lb-role",
			Score: 0.36,
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb"},
				{ID: "c1", Label: ontology.LabelContainer, Name: "payments"},
				{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2021-44228"},
				{ID: "role", Label: ontology.LabelIAMRole, Name: "admin"},
			},
			Steps: []analyzer.Step{
				{EdgeType: ontology.EdgeExposes, From: "lb", To: "c1"},
				{EdgeType: ontology.EdgeAffects, From: "c1", To: "cve"},
				{EdgeType: ontology.EdgeExploits, From: "cve", To: "role"},
			},
			RuntimeConfirmed: true,
		},
	}
}

// everyControl is a path that bears on every control the mapping has.
func everyControl() []analyzer.AttackPath {
	return []analyzer.AttackPath{{
		ID: "ap-all", Score: 0.05,
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb"},
			{ID: "mis", Label: ontology.LabelMisconfiguration, Name: "public bucket policy"},
			{ID: "sast", Label: ontology.LabelWeakness, Name: "CWE-89"},
			{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2021-44228"},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "deployer"},
			{ID: "db", Label: ontology.LabelDatabase, Name: "orders"},
		},
		Steps:            []analyzer.Step{{EdgeType: ontology.EdgeCanEscalateTo, From: "role", To: "db"}},
		RuntimeConfirmed: true,
	}}
}

func TestBuildFilesEachControlAsAFinding(t *testing.T) {
	now := time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)
	doc := Build(of(samplePaths()), now)

	if doc.AssessmentResults.Metadata.OSCALVersion != "1.1.2" {
		t.Errorf("oscal-version = %q, want 1.1.2", doc.AssessmentResults.Metadata.OSCALVersion)
	}
	if len(doc.AssessmentResults.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(doc.AssessmentResults.Results))
	}
	res := doc.AssessmentResults.Results[0]
	if len(res.Observations) != 1 || len(res.Risks) != 1 {
		t.Fatalf("expected 1 observation and 1 risk, got %d / %d", len(res.Observations), len(res.Risks))
	}

	controls := map[string]Finding{}
	for _, f := range res.Findings {
		controls[f.Target.TargetID] = f
	}
	// A CVE on the path implicates ra-5 + si-2; an IAM role implicates ac-6; an entry that the
	// internet reaches, sc-7.
	for _, want := range []string{"sc-7_obj", "ra-5_obj", "si-2_obj", "ac-6_obj"} {
		f, ok := controls[want]
		if !ok {
			t.Errorf("missing finding for control objective %s", want)
			continue
		}
		if f.Target.Status.State != "not-satisfied" {
			t.Errorf("%s state = %q, want not-satisfied", want, f.Target.Status.State)
		}
		if len(f.RelatedObservations) == 0 || len(f.RelatedRisks) == 0 {
			t.Errorf("%s should link to observations and risks", want)
		}
		if f.RelatedObservations[0].ObservationUUID != res.Observations[0].UUID {
			t.Errorf("%s related-observation UUID mismatch", want)
		}
	}

	// It must serialize to JSON with OSCAL's kebab-case keys.
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"assessment-results"`, `"oscal-version"`, `"related-observations"`, `"target-id"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("serialized OSCAL missing key %s", key)
		}
	}
}

func TestBuildDeterministic(t *testing.T) {
	now := time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)
	a, _ := json.Marshal(Build(of(samplePaths()), now))
	b, _ := json.Marshal(Build(of(samplePaths()), now))
	if string(a) != string(b) {
		t.Error("Build must be deterministic for an unchanged posture")
	}
	// Different tenant → different document UUID.
	other := of(samplePaths())
	other.Tenant = "globex"
	if Build(of(samplePaths()), now).AssessmentResults.UUID == Build(other, now).AssessmentResults.UUID {
		t.Error("different tenants must yield different assessment UUIDs")
	}
}

// A finding says "not satisfied", so a control is named only where the path is evidence against
// it, and the words say how the attack gets in. System Monitoring and Incident Handling failed
// whenever the monitoring had seen an attack, protection at rest for every database, encrypted
// or not, and Boundary Protection for a path that starts from a leaked key.
func TestAControlIsNamedOnEvidenceOnly(t *testing.T) {
	db := ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders"}
	entry := func(l ontology.Label, name, prop string) ontology.Node {
		return ontology.Node{ID: name, Label: l, Name: name, Properties: map[string]any{prop: true}}
	}
	bucket := entry(ontology.LabelBucket, "uploads", ontology.PropPublicAccess)
	for name, c := range map[string]struct {
		path        analyzer.AttackPath
		controls    string
		observation string
		title, risk string
	}{
		"from the internet, with a runtime alert": {
			analyzer.AttackPath{ID: "ap", RuntimeConfirmed: true, Nodes: []ontology.Node{entry(ontology.LabelLoadBalancer, "edge-lb", ontology.PropInternetExposed), db}},
			"sc-7_obj", `Internet-exposed "edge-lb" reaches sensitive asset "orders" via: edge-lb → orders (exploit likelihood S=0.0000, runtime-confirmed).`,
			`Sensitive asset "orders" reachable from the internet`, `A correlated attack path lets an internet attacker reach "orders".`,
		},
		"from a leaked key": {
			analyzer.AttackPath{ID: "ap", Nodes: []ontology.Node{entry(ontology.LabelUser, "ci-bot", ontology.PropCredentialExposed), db}},
			"ac-2_obj ac-6_obj", `Credential-exposed "ci-bot" reaches sensitive asset "orders" via: ci-bot → orders (exploit likelihood S=0.0000).`,
			`Sensitive asset "orders" reachable with leaked credentials`,
			`A correlated attack path lets whoever has the credentials of "ci-bot", which are assumed to have leaked, reach "orders".`,
		},
		"open to anyone": {
			analyzer.AttackPath{ID: "ap", Nodes: []ontology.Node{bucket}, DirectAccess: true},
			"sc-7_obj", `Publicly accessible "uploads" reaches sensitive asset "uploads" via: uploads (exploit likelihood S=0.0000).`,
			`Sensitive asset "uploads" reachable by anyone`, `A correlated attack path lets anyone reach "uploads".`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := Build(of([]analyzer.AttackPath{c.path}), time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)).AssessmentResults.Results[0]
			var controls []string
			for _, f := range res.Findings {
				controls = append(controls, f.Target.TargetID)
			}
			if got := strings.Join(controls, " "); got != c.controls {
				t.Errorf("not satisfied: %s, want %s", got, c.controls)
			}
			seen, risk := res.Observations[0], res.Risks[0]
			if seen.Description != c.observation || risk.Title != c.title || risk.Description != c.risk {
				t.Errorf("it reads\n%s\n%s\n%s\nwant\n%s\n%s\n%s", seen.Description, risk.Title, risk.Description, c.observation, c.title, c.risk)
			}
			// Nobody tried the path: the configuration was examined.
			if !slices.Equal(seen.Methods, []string{"EXAMINE"}) {
				t.Errorf("methods %v", seen.Methods)
			}
			if want := (Prop{Name: "entry", Value: string(c.path.Entry()), NS: ns}); risk.Props[0] != want {
				t.Errorf("the risk's first prop is %v, want %v", risk.Props[0], want)
			}
		})
	}
}

// "0 critical attack path(s)" is a statement about what was read, so the document says how
// much that was and when. It carried the time of the request instead, as start and as the
// time each path was observed, however old the analysis.
func TestTheDocumentSaysHowMuchWasReadAndWhen(t *testing.T) {
	made := time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)
	const read = "2026-06-14T11:59:30Z"

	doc := Build(of(samplePaths()), made).AssessmentResults
	res := doc.Results[0]
	if res.Start != read || res.End != read || res.Observations[0].Collected != read || doc.Metadata.LastModified != "2026-06-14T12:00:00Z" {
		t.Errorf("start %s, end %s, observed %s, last modified %s: want the analysis for the first three, and the export",
			res.Start, res.End, res.Observations[0].Collected, doc.Metadata.LastModified)
	}
	if want := []Prop{{Name: "assets-read", Value: "40", NS: ns}, {Name: "analysed-at", Value: read, NS: ns}}; !slices.Equal(res.Props, want) {
		t.Errorf("props %v, want %v", res.Props, want)
	}

	limited := of(nil)
	limited.Apps = []string{"shop", "web"}
	const want = `0 critical attack path(s) correlated by PerspectiveGraph for tenant "acme", from the 40 asset(s) it had read by 2026-06-14T11:59:30Z.` +
		` Only the paths through an asset of these applications are listed: shop, web.`
	if got := Build(limited, made).AssessmentResults.Results[0].Description; got != want {
		t.Errorf("a caller limited to two applications reads\n%s\nwant\n%s", got, want)
	}

	// How many assets were read is not always known, and what was not searched for is no
	// finding of a clean environment.
	unsure := of(nil)
	unsure.Assets, unsure.NotAllClear = 0, "no asset is marked sensitive"
	doc2 := Build(unsure, made)
	res = doc2.AssessmentResults.Results[0]
	const says = `0 critical attack path(s) correlated by PerspectiveGraph for tenant "acme", from what it had read by 2026-06-14T11:59:30Z.` +
		` This is not an all-clear: no asset is marked sensitive.`
	if res.Description != says || !slices.Equal(res.Props, []Prop{{Name: "analysed-at", Value: read, NS: ns}}) {
		t.Errorf("without a count, and with nothing searched for, it reads\n%s\n%v\nwant\n%s", res.Description, res.Props, says)
	}
	for _, p := range problems(t, doc2) {
		t.Error(p)
	}
}

// A statement that rests on a hop nobody could settle is no established fact, and says so.
func TestAPathOverAnUnsettledHopSaysSo(t *testing.T) {
	paths := append(samplePaths(), everyControl()...)
	paths[1].Nodes, paths[1].Steps = paths[1].Nodes[4:], []analyzer.Step{{EdgeType: ontology.EdgeCanEscalateTo, From: "role", To: "db",
		Via: map[string]string{ontology.PropUnverified: "its permissions boundary was not in the input"}}}
	said := Build(of(paths), time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)).AssessmentResults.Results[0].Observations
	if want := `Unverified: that "deployer" can escalate to "orders" - its permissions boundary was not in the input.`; !strings.HasSuffix(said[1].Description, want) {
		t.Errorf("the observation reads %q, want it to end %q", said[1].Description, want)
	}
	if strings.Contains(said[0].Description, "Unverified") {
		t.Errorf("nothing is open about this one: %q", said[0].Description)
	}
}

// A path the team has taken off the board is in the document all the same, and its risk says
// who decided what, and until when. It was an open risk like any other: an auditor read that
// nobody had looked at it.
func TestASuppressedPathIsAnApprovedDeviation(t *testing.T) {
	until := time.Date(2026, 7, 14, 0, 0, 0, 0, time.UTC)
	in := of(append(samplePaths(), everyControl()...))
	in.Suppressed = map[string]suppress.Record{"ap-all": {PathID: "ap-all", Reason: suppress.ReasonAcceptRisk, Owner: " ana,\tplatform ", ExpiresAt: &until}}
	doc := Build(in, until)
	res := doc.AssessmentResults.Results[0]

	open, decided := res.Risks[0], res.Risks[1]
	if open.Status != "open" || strings.Contains(open.Description, "Suppressed") || len(open.Props) != 5 {
		t.Errorf("the risk nobody decided on is %+v", open)
	}
	want := []Prop{{Name: "suppression-reason", Value: "accept-risk", NS: ns}, {Name: "suppression-owner", Value: "ana, platform", NS: ns},
		{Name: "suppression-expires", Value: "2026-07-14T00:00:00Z", NS: ns}}
	if decided.Status != "deviation-approved" || !slices.Equal(decided.Props[5:], want) ||
		!strings.HasSuffix(decided.Description, "Suppressed as accept-risk by ana, platform, until 2026-07-14T00:00:00Z.") {
		t.Errorf("the risk decided on is %+v", decided)
	}
	if !strings.HasPrefix(res.Description, "2 critical attack path(s)") || !strings.Contains(res.Description, "The team has suppressed 1 of them") {
		t.Errorf("the result reads %q", res.Description)
	}
	for _, f := range res.Findings {
		// sc-7 is undermined by both, cm-7 by the suppressed one alone. Neither is satisfied.
		if want, ok := map[string]string{"sc-7_obj": "by 2 attack path(s), 1 of them suppressed", "cm-7_obj": "by 1 attack path(s), 1 of them suppressed"}[f.Target.TargetID]; ok &&
			(!strings.HasSuffix(f.Title, want) || f.Target.Status.State != "not-satisfied") {
			t.Errorf("%s: %q, %s", f.Target.TargetID, f.Title, f.Target.Status.State)
		}
	}
	for _, p := range problems(t, doc) {
		t.Error(p)
	}
}

// Every result says which controls it looked at: all that a path can count against, and
// no finding is about another one.
func TestTheReviewedControlsAreTheOnesTheMappingHas(t *testing.T) {
	res := Build(of(everyControl()), time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)).AssessmentResults.Results[0]
	var reviewed, found []string
	for _, sel := range res.ReviewedControls.ControlSelections {
		for _, c := range sel.IncludeControls {
			reviewed = append(reviewed, c.ID+"_obj")
		}
	}
	for _, f := range res.Findings {
		found = append(found, f.Target.TargetID)
	}
	if len(reviewed) != len(controlTitles) || !slices.Equal(reviewed, found) {
		t.Errorf("reviewed %v, findings about %v: want the same, all %d of them", reviewed, found, len(controlTitles))
	}
}

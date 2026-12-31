// Package compliance renders PerspectiveGraph's attack-path findings as a NIST
// OSCAL Assessment Results document. Auditors and GRC tooling don't speak
// "attack path"; they speak controls. This layer is the translation: each
// reachable internet→crown-jewel path becomes an OSCAL observation (the
// evidence) plus a risk (the consequence), and each NIST 800-53 control those
// paths undermine becomes a not-satisfied finding linking back to them.
//
// The output validates as OSCAL 1.1.2 assessment-results: the tests hold it to the keys and
// the forms that NIST's schema asks for. UUIDs are derived from the tenant + path identity,
// so what is in two exports of one posture has the same UUID in both.
package compliance

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const ns = "https://perspectivegraph.dev/ns/oscal"

// ── OSCAL assessment-results subset (1.1.2) ─────────────────────────

type Document struct {
	AssessmentResults AssessmentResults `json:"assessment-results"`
}

type AssessmentResults struct {
	UUID     string   `json:"uuid"`
	Metadata Metadata `json:"metadata"`
	ImportAP ImportAP `json:"import-ap"`
	Results  []Result `json:"results"`
}

type Metadata struct {
	Title        string `json:"title"`
	LastModified string `json:"last-modified"`
	Version      string `json:"version"`
	OSCALVersion string `json:"oscal-version"`
}

type ImportAP struct {
	Href string `json:"href"`
}

type Result struct {
	UUID             string           `json:"uuid"`
	Title            string           `json:"title"`
	Description      string           `json:"description"`
	Start            string           `json:"start"`
	End              string           `json:"end"`
	Props            []Prop           `json:"props,omitempty"`
	ReviewedControls ReviewedControls `json:"reviewed-controls"`
	Observations     []Observation    `json:"observations,omitempty"`
	Risks            []Risk           `json:"risks,omitempty"`
	Findings         []Finding        `json:"findings,omitempty"`
}

type ReviewedControls struct {
	ControlSelections []ControlSelection `json:"control-selections"`
}

type ControlSelection struct {
	Description     string      `json:"description"`
	IncludeControls []ControlID `json:"include-controls"`
}

type ControlID struct {
	ID string `json:"control-id"`
}

type Observation struct {
	UUID        string   `json:"uuid"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description"`
	Methods     []string `json:"methods"`
	Collected   string   `json:"collected"`
}

type Risk struct {
	UUID        string `json:"uuid"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Statement   string `json:"statement"`
	Status      string `json:"status"`
	Props       []Prop `json:"props,omitempty"`
}

type Finding struct {
	UUID                string               `json:"uuid"`
	Title               string               `json:"title"`
	Description         string               `json:"description"`
	Target              Target               `json:"target"`
	RelatedObservations []RelatedObservation `json:"related-observations,omitempty"`
	RelatedRisks        []RelatedRisk        `json:"related-risks,omitempty"`
}

type Target struct {
	Type     string `json:"type"`
	TargetID string `json:"target-id"`
	Status   Status `json:"status"`
}

type Status struct {
	State string `json:"state"`
}

type Prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	NS    string `json:"ns,omitempty"`
}

type RelatedObservation struct {
	ObservationUUID string `json:"observation-uuid"`
}

type RelatedRisk struct {
	RiskUUID string `json:"risk-uuid"`
}

// ── control catalog (NIST SP 800-53 rev5) ───────────────────────────

var controlTitles = map[string]string{
	"sc-7":  "Boundary Protection",
	"ac-2":  "Account Management",
	"ac-6":  "Least Privilege",
	"ra-5":  "Vulnerability Monitoring and Scanning",
	"si-2":  "Flaw Remediation",
	"cm-7":  "Least Functionality",
	"sa-11": "Developer Testing and Evaluation",
}

// reviewedControls is what every result has to say it looked at: the controls a path can
// count against, whether one did or not.
func reviewedControls() ReviewedControls {
	sel := ControlSelection{Description: "The controls that an attack path can count against. " +
		"A control without a finding has no attack path against it in the data that was read. " +
		"That is no proof that the control is satisfied."}
	for _, id := range slices.Sorted(maps.Keys(controlTitles)) {
		sel.IncludeControls = append(sel.IncludeControls, ControlID{ID: id})
	}
	return ReviewedControls{ControlSelections: []ControlSelection{sel}}
}

// controlsForPath maps a path's shape to the controls it undermines. It names a control only
// when the path is evidence against it. A runtime alert is none against monitoring (SI-4) or
// incident handling (IR-4): the monitoring saw the attack. A store at the end of a path is none
// against protection at rest (SC-28): no source says whether the store is encrypted.
func controlsForPath(p analyzer.AttackPath) []string {
	set := map[string]bool{}
	if p.Entry() == analyzer.EntryCredential {
		set["ac-2"] = true // it starts from an account, and crosses no boundary to get there
	} else {
		set["sc-7"] = true
	}
	for _, n := range p.Nodes {
		switch n.Label {
		case ontology.LabelCVE:
			set["ra-5"], set["si-2"] = true, true
		case ontology.LabelMisconfiguration:
			set["cm-7"] = true
		case ontology.LabelWeakness:
			set["sa-11"] = true
		case ontology.LabelIAMRole, ontology.LabelUser, ontology.LabelServiceAccount:
			set["ac-6"] = true
		}
	}
	for _, s := range p.Steps {
		if s.EdgeType == ontology.EdgeCanEscalateTo {
			set["ac-6"], set["ac-2"] = true, true
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Assessment is one analysis of a tenant, as the document reports it.
type Assessment struct {
	Tenant     string
	Apps       []string // the applications whoever asks is limited to, if it is
	Paths      []analyzer.AttackPath
	Assets     int       // how many the analysis read; 0 when that is not known
	AnalyzedAt time.Time // when it read them
	// Suppressed has the decision on each path the team has taken off the board, by path id.
	// Such a path is in the document like any other, and its risk says who decided what.
	Suppressed map[string]suppress.Record
	// NotAllClear is why it is not an all-clear that no path is open, if it is none
	// (analyzer.NotAllClear).
	NotAllClear string
}

// Build renders the attack paths into an OSCAL assessment-results document. `now`, when the
// document is made, is injected (not read from the clock) so the output is deterministic for
// tests and reproducible exports.
func Build(a Assessment, now time.Time) Document {
	tenant, paths := a.Tenant, a.Paths
	read := a.AnalyzedAt.UTC().Format(time.RFC3339)

	// How much was read, and when: without it "0 critical attack path(s)" says the same of
	// an environment found clean and of one that nobody looked at.
	source := fmt.Sprintf("the %d asset(s)", a.Assets)
	if a.Assets == 0 {
		source = "what"
	}
	res := Result{
		UUID:  detUUID("result", tenant),
		Title: "Attack-path assessment",
		Description: fmt.Sprintf("%d critical attack path(s) correlated by PerspectiveGraph for tenant %q, from %s it had read by %s.",
			len(paths), tenant, source, read),
		Start: read,
		End:   read,
		Props: []Prop{
			{Name: "assets-read", Value: strconv.Itoa(a.Assets), NS: ns},
			{Name: "analysed-at", Value: read, NS: ns},
		},
		ReviewedControls: reviewedControls(),
	}
	if a.Assets == 0 {
		res.Props = res.Props[1:]
	}
	if len(a.Apps) > 0 {
		res.Description += " Only the paths through an asset of these applications are listed: " + strings.Join(a.Apps, ", ") + "."
	}

	obsUUID := make([]string, len(paths))
	riskUUID := make([]string, len(paths))
	controlPaths := map[string][]int{}
	suppressed := 0

	for i, p := range paths {
		obsUUID[i] = detUUID("obs", tenant, p.ID)
		riskUUID[i] = detUUID("risk", tenant, p.ID)
		route := p.Route()
		entry, from, who := "Internet-exposed", "from the internet", "an internet attacker"
		switch p.Entry() {
		case analyzer.EntryPublic:
			entry, from, who = "Publicly accessible", "by anyone", "anyone"
		case analyzer.EntryCredential:
			entry, from = "Credential-exposed", "with leaked credentials"
			who = fmt.Sprintf("whoever has the credentials of %q, which are assumed to have leaked,", p.Source().Name)
		}

		res.Observations = append(res.Observations, Observation{
			UUID:  obsUUID[i],
			Title: fmt.Sprintf("Reachable attack path %s", p.ID),
			Description: fmt.Sprintf("%s %q reaches sensitive asset %q via: %s (exploit likelihood S=%.4f%s).",
				entry, p.Source().Name, p.Target().Name, route, p.Score, runtimeNote(p)) + unverifiedNote(p),
			Methods:   []string{"EXAMINE"}, // the configuration was read; nobody tried the path
			Collected: read,
		})
		risk := Risk{
			UUID:        riskUUID[i],
			Title:       fmt.Sprintf("Sensitive asset %q reachable %s", p.Target().Name, from),
			Description: fmt.Sprintf("A correlated attack path lets %s reach %q.", who, p.Target().Name),
			Statement:   route,
			Status:      "open",
			Props: []Prop{
				{Name: "entry", Value: string(p.Entry()), NS: ns},
				{Name: "likelihood", Value: likelihood(p.Score), NS: ns},
				{Name: "impact", Value: "high", NS: ns},
				{Name: "path-score", Value: fmt.Sprintf("%.4f", p.Score), NS: ns},
				{Name: "runtime-confirmed", Value: fmt.Sprintf("%t", p.RuntimeConfirmed), NS: ns},
			},
		}
		if s, ok := a.Suppressed[p.ID]; ok {
			accept(&risk, s)
			suppressed++
		}
		res.Risks = append(res.Risks, risk)
		for _, c := range controlsForPath(p) {
			controlPaths[c] = append(controlPaths[c], i)
		}
	}

	if suppressed > 0 {
		res.Description += fmt.Sprintf(" The team has suppressed %d of them: those risks are deviation-approved, not open.", suppressed)
	}
	if a.NotAllClear != "" {
		res.Description += " This is not an all-clear: " + a.NotAllClear + "."
	}

	for _, cid := range slices.Sorted(maps.Keys(controlPaths)) {
		idxs := controlPaths[cid]
		relObs := make([]RelatedObservation, 0, len(idxs))
		relRisk := make([]RelatedRisk, 0, len(idxs))
		routes := make([]string, 0, len(idxs))
		off := 0
		for _, i := range idxs {
			if _, ok := a.Suppressed[paths[i].ID]; ok {
				off++
			}
			relObs = append(relObs, RelatedObservation{ObservationUUID: obsUUID[i]})
			relRisk = append(relRisk, RelatedRisk{RiskUUID: riskUUID[i]})
			routes = append(routes, paths[i].ID)
		}
		title := fmt.Sprintf("%s (%s) not satisfied - undermined by %d attack path(s)", strings.ToUpper(cid), controlTitles[cid], len(idxs))
		if off > 0 {
			title += fmt.Sprintf(", %d of them suppressed", off)
		}
		res.Findings = append(res.Findings, Finding{
			UUID:                detUUID("finding", tenant, cid),
			Title:               title,
			Description:         fmt.Sprintf("Control %s is undermined by attack paths: %s.", strings.ToUpper(cid), strings.Join(routes, ", ")),
			Target:              Target{Type: "objective-id", TargetID: cid + "_obj", Status: Status{State: "not-satisfied"}},
			RelatedObservations: relObs,
			RelatedRisks:        relRisk,
		})
	}

	return Document{AssessmentResults: AssessmentResults{
		UUID: detUUID("ar", tenant),
		Metadata: Metadata{
			Title:        fmt.Sprintf("PerspectiveGraph attack-path assessment - tenant %q", tenant),
			LastModified: now.UTC().Format(time.RFC3339),
			Version:      "1.0",
			OSCALVersion: "1.1.2",
		},
		ImportAP: ImportAP{Href: "urn:uuid:" + detUUID("ap", tenant)},
		Results:  []Result{res},
	}}
}

// accept marks the risk of a path the team has taken off the board. The model calls any
// reason to leave a risk as it is a deviation, a false positive included.
func accept(r *Risk, s suppress.Record) {
	owner := strings.Join(strings.Fields(s.Owner), " ") // typed by somebody, and a value is one line
	if owner == "" {
		owner = "(no name)"
	}
	r.Status = "deviation-approved"
	r.Props = append(r.Props,
		Prop{Name: "suppression-reason", Value: string(s.Reason), NS: ns},
		Prop{Name: "suppression-owner", Value: owner, NS: ns})
	until := "with no expiry"
	if s.ExpiresAt != nil {
		at := s.ExpiresAt.UTC().Format(time.RFC3339)
		r.Props = append(r.Props, Prop{Name: "suppression-expires", Value: at, NS: ns})
		until = "until " + at
	}
	r.Description += fmt.Sprintf(" Suppressed as %s by %s, %s.", s.Reason, owner, until)
}

// ── helpers ─────────────────────────────────────────────────────────

func likelihood(score float64) string {
	switch {
	case score >= 0.5:
		return "high"
	case score >= 0.2:
		return "moderate"
	default:
		return "low"
	}
}

func runtimeNote(p analyzer.AttackPath) string {
	if p.RuntimeConfirmed {
		return ", runtime-confirmed"
	}
	return ""
}

// unverifiedNote says which hops of the path their source could not settle: a statement that
// rests on one is no established fact.
func unverifiedNote(p analyzer.AttackPath) (note string) {
	for i := range p.Steps {
		if _, open := p.Why(i); open != "" {
			note += fmt.Sprintf(" Unverified: that %q can escalate to %q - %s.", p.Nodes[i].Name, p.Nodes[i+1].Name, open)
		}
	}
	return note
}

// detUUID derives a stable RFC-4122 v4-formatted UUID from its parts, so an
// unchanged posture re-exports identically.
func detUUID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10x
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

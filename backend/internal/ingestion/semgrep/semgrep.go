// Package semgrep converts a Semgrep JSON report (`semgrep --json`) into
// ontology events.
//
// Semgrep is a SAST tool: it finds code-level weaknesses (CWE-classified), not
// dependency CVEs. Each finding becomes a Weakness node (or a Secret node when
// the rule is a secrets rule) attached to the scanned Repository.
//
// Edge orientation follows attack progression (asset → vulnerability): an
// attacker who reaches a repository's deployed code reaches the weaknesses it
// contains. So edges run Repository --AFFECTS--> Weakness/Secret. The repository
// is linked into the wider graph by the build-provenance collector via Image --BUILT_FROM-->
// Repository, which is what lets a SAST finding land on a reachable attack path.
package semgrep

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// report is the subset of the Semgrep schema we consume.
type report struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"` // see normalizeSeverity
			Metadata struct {
				CWE        written `json:"cwe"`
				OWASP      written `json:"owasp"`
				Category   written `json:"category"`   // e.g. "security", "secrets"
				Confidence written `json:"confidence"` // HIGH | MEDIUM | LOW
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	// Errors are the files semgrep could not analyse; their findings are missing.
	Errors []json.RawMessage `json:"errors"`
	Paths  struct {
		Scanned []json.RawMessage `json:"scanned"` // nil when the report does not say
	} `json:"paths"`
}

// written is a value of a rule's metadata, which Semgrep passes on as the rule's author
// wrote it: a string in one rule, a list - of which the first counts - in another. Any other
// shape says nothing here, and is no reason to refuse the findings.
type written string

func (w *written) UnmarshalJSON(raw []byte) error {
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		list = []string{""}
		if json.Unmarshal(raw, &list[0]) != nil {
			return nil
		}
	}
	if len(list) > 0 {
		*w = written(list[0])
	}
	return nil
}

type Collector struct {
	// defaultRepo is used when the webhook doesn't supply ?repo= or ?slug=.
	defaultRepo string
}

func New() *Collector             { return &Collector{defaultRepo: "unknown-repo"} }
func (*Collector) Source() string { return "semgrep" }

func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	var rep report
	if err := ingestion.Decode(r, ingestion.Document(&rep, "results")); err != nil {
		return nil, fmt.Errorf("decode semgrep report: %w", err)
	}

	repoName := cmp.Or(opts.Repository, opts.RepoSlug)
	if repoName == "" {
		repoName = c.defaultRepo
		opts.Notes.Warn("nothing names the repository: its findings are on %q, with those of every other report without a name; name it with ?repo= (ingest -repo)", repoName)
	}
	repoID := ontology.NewID(ontology.LabelRepository, repoName)

	nodes := []ontology.Node{{
		ID:         repoID,
		Label:      ontology.LabelRepository,
		Name:       repoName,
		Properties: opts.PRProps(), // PR context for the action layer (may be nil)
	}}
	var edges []ontology.Edge
	seen := map[string]bool{}

	for _, res := range rep.Results {
		if res.CheckID == "" || res.Path == "" {
			continue
		}

		label := ontology.LabelWeakness
		meta := res.Extra.Metadata
		if isSecret(res.CheckID, string(meta.Category)) {
			label = ontology.LabelSecret
		}

		findingID := ontology.NewID(label, res.CheckID, res.Path, strconv.Itoa(res.Start.Line))
		if !seen[findingID] {
			seen[findingID] = true
			nodes = append(nodes, ontology.Node{
				ID:    findingID,
				Label: label,
				Name:  fmt.Sprintf("%s (%s:%d)", shortRule(res.CheckID), res.Path, res.Start.Line),
				Properties: map[string]any{
					ontology.PropSeverity: normalizeSeverity(res.Extra.Severity),
					"check_id":            res.CheckID,
					"path":                res.Path,
					"line":                res.Start.Line,
					"message":             truncate(res.Extra.Message, 240),
					"cwe":                 string(meta.CWE),
					"owasp":               string(meta.OWASP),
					"confidence":          string(meta.Confidence),
					"category":            string(meta.Category),
				},
			})
		}

		edges = append(edges, ontology.Edge{
			Type:               ontology.EdgeAffects,
			From:               repoID,
			To:                 findingID,
			ExploitProbability: exploitProbability(res.Extra.Severity, string(meta.Confidence)),
		})
	}

	ev := ontology.Event{
		Source:     c.Source(),
		Kind:       ontology.KindFinding,
		ObservedAt: time.Now().UTC(),
		Nodes:      nodes,
		Edges:      edges,
	}
	// The report describes the repository's findings in full - so one missing from it
	// was fixed - only when the repository is named (every unnamed report shares one
	// default name), semgrep scanned some files and failed on none, and it is not a pull
	// request's scan.
	scannedNothing := rep.Paths.Scanned != nil && len(rep.Paths.Scanned) == 0
	if opts.Repository != "" && len(rep.Errors) == 0 && !scannedNothing && opts.PRProps() == nil {
		ev.Snapshot = &ontology.Snapshot{Scope: ontology.RepositoryScopePrefix + repoName}
	} else if opts.Repository != "" && opts.PRProps() == nil {
		ev.PartialOf = ontology.RepositoryScopePrefix + repoName // the next scan in full takes its place
	}
	return []ontology.Event{ev}, nil
}

func isSecret(checkID, category string) bool {
	return strings.EqualFold(category, "secrets") || strings.Contains(strings.ToLower(checkID), "secret")
}

// exploitProbability maps the normalized severity through the shared
// cross-collector scale, then discounts by Semgrep's rule confidence.
func exploitProbability(severity, confidence string) float64 {
	base := ingestion.SeverityProbability(normalizeSeverity(severity))
	var factor float64
	switch strings.ToUpper(confidence) {
	case "HIGH":
		factor = 1.0
	case "MEDIUM":
		factor = 0.85
	case "LOW":
		factor = 0.7
	default:
		factor = 0.85
	}
	return base * factor
}

// normalizeSeverity maps what a Semgrep rule says onto the shared scale used across
// collectors and the dashboard. Rules have said CRITICAL, HIGH, MEDIUM or LOW since Semgrep
// 1.72; ERROR, WARNING and INFO are the older words for the last three, and still in use.
func normalizeSeverity(s string) string {
	switch s = strings.ToUpper(s); s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	case "ERROR":
		return "HIGH"
	case "WARNING":
		return "MEDIUM"
	case "INFO":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

// shortRule returns the last dotted segment of a Semgrep check_id.
func shortRule(checkID string) string {
	if i := strings.LastIndex(checkID, "."); i >= 0 && i < len(checkID)-1 {
		return checkID[i+1:]
	}
	return checkID
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

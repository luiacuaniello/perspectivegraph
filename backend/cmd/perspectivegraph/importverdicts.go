package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/basimport"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// runImportVerdicts is the BAS → /validations bridge: it maps a tool-agnostic attack
// report onto the engine's live attack paths and records the verdicts, so a real
// red-team/BAS run (Pacu against CloudGoat, Caldera, a manual pentest) feeds the
// calibration loop with ZERO custom integration:
//
//	perspectivegraph importverdicts --file report.json --api http://localhost:8080
//
// The report is a small, tool-neutral JSON. Each finding either names a path id
// directly, or is matched to a path by its target (crown-jewel name) and an
// optional entry (`from`), so a tester can report "I confirmed a path to
// account-admin" without knowing the engine's internal ids. The rule is that of the import
// endpoint (basimport.Resolve): a refuted finding is not recorded when nothing says that it is
// about the path that matches. `detected` on a confirmed
// finding feeds the detection axis (#7); `outcome:"missed"` records a false negative.
//
//	{
//	  "source": "pacu",
//	  "findings": [
//	    {"target": "account-admin", "from": "public-deployer", "outcome": "confirmed",
//	     "detected": false, "evidence": "iam privesc via CreatePolicyVersion"},
//	    {"target": "customers-db", "from": "edge-alb", "outcome": "refuted", "evidence": "SG blocks the DB"},
//	    {"route": "s3-public -> export", "outcome": "missed", "evidence": "not modeled"}
//	  ]
//	}
func runImportVerdicts(args []string) error {
	fs := flag.NewFlagSet("importverdicts", flag.ContinueOnError)
	file := fs.String("file", "", "BAS/Pacu-style report JSON (see runImportVerdicts)")
	api := fs.String("api", "http://localhost:8080", "API base URL")
	token := fs.String("token", os.Getenv("API_TOKEN"), "bearer token, if API auth is on")
	dryRun := fs.Bool("dry-run", false, "resolve and print verdicts without posting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("--file is required")
	}
	raw, err := os.ReadFile(*file) // #nosec G304 -- operator-supplied report path
	if err != nil {
		return err
	}
	var report struct {
		Source   string `json:"source"`
		Findings []struct {
			PathID   string `json:"pathId"`
			Target   string `json:"target"`
			From     string `json:"from"`
			Outcome  string `json:"outcome"`
			Detected *bool  `json:"detected"`
			Route    string `json:"route"`
			Evidence string `json:"evidence"`
			// Scope: "path" (default) grades this specific path's S(P); "target" grades
			// the per-target compromise probability - the right quantity when a BAS run
			// reports "I reached the crown jewel" by any route rather than "I walked
			// exactly this path".
			Scope string `json:"scope"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return fmt.Errorf("parse report: %w", err)
	}
	if len(report.Findings) == 0 {
		return fmt.Errorf("report has no findings")
	}
	source := report.Source
	if source == "" {
		source = "bas-import"
	}

	client := &http.Client{Timeout: 30 * time.Second}
	paths, err := fetchPaths(client, *api, *token, source)
	if err != nil {
		return fmt.Errorf("fetch attack paths: %w", err)
	}

	named := make([]basimport.Finding, len(report.Findings))
	for i, f := range report.Findings {
		named[i] = basimport.Finding{
			PathID: f.PathID, Target: f.Target, From: f.From,
			Outcome: validation.Outcome(f.Outcome), Scope: validation.Scope(f.Scope),
		}
	}
	resolved := basimport.Resolve(paths, named)

	posted, unmatched := 0, 0
	for i, f := range report.Findings {
		body := map[string]any{"outcome": f.Outcome, "source": source, "evidence": f.Evidence}
		if f.Scope != "" {
			body["scope"] = f.Scope
		}
		if f.Detected != nil {
			body["detected"] = *f.Detected
		}
		var filed string // where the verdict goes, for whoever reads the output
		if f.Outcome == "missed" {
			route := basimport.MissedRoute(f.Route, f.From, f.Target) // a false negative: no live path to reference
			body["route"] = route
			filed = "missed: " + route
		} else {
			to := resolved[i]
			if !to.OK {
				unmatched++
				what := fmt.Sprintf("target=%q from=%q", f.Target, f.From)
				if f.PathID != "" {
					what = fmt.Sprintf("pathId=%q", f.PathID)
				}
				if to.Why == "" {
					fmt.Printf("  ✗ no live path matches %s - skipped\n", what)
					continue
				}
				fmt.Printf("  ✗ %s: %s - skipped\n", what, to.Why)
				for i, p := range to.Others {
					if i == 5 {
						fmt.Printf("      and %d more\n", len(to.Others)-i)
						break
					}
					fmt.Printf("      %s (%s)\n", p.Through(), p.ID)
				}
				continue
			}
			body["pathId"] = to.Path.ID
			filed = filedOn(f.Outcome, f.Scope, to.Path, to.Why)
		}
		if *dryRun {
			b, _ := json.Marshal(body)
			fmt.Printf("  (dry-run) %s\n            %s\n", filed, b)
			posted++
			continue
		}
		b, _ := json.Marshal(body)
		st, rb, err := apiRequest(client, http.MethodPost, *api+"/validations", *token, b)
		if err != nil {
			return fmt.Errorf("post verdict: %w", err)
		}
		if st >= 300 {
			return fmt.Errorf("POST /validations returned %d: %s", st, string(rb))
		}
		fmt.Println("  ✓ " + filed)
		var answer struct {
			Warning string `json:"warning"`
		}
		if json.Unmarshal(rb, &answer) == nil && answer.Warning != "" { // an older engine has none
			fmt.Println("    ! " + answer.Warning)
		}
		posted++
	}

	did := "recorded"
	if *dryRun {
		did = "would record"
	}
	fmt.Printf("importverdicts: %s %d verdict(s), %d unmatched, from %s → %s\n", did, posted, unmatched, *file, *api)
	if !*dryRun {
		fmt.Printf("  read the diagnosis: curl -s %s/validations | jq '.calibration | {samples,verdict,diagnosis}'\n", *api)
	}
	return nil
}

// filedOn says which path a verdict is filed on. The finding often names it by a part of a name,
// so this is where a wrong match shows.
func filedOn(outcome, scope string, p basimport.PathInfo, why string) string {
	s := outcome + " on " + p.Through()
	switch {
	case p.Through() == "":
		s = outcome + " on a path that the engine does not list"
	case scope == string(validation.ScopeTarget):
		s = outcome + " for " + p.Target + ", by any path"
	}
	s += " (" + p.ID + ")"
	if why != "" {
		s += " - " + why
	}
	return s
}

// fetchPaths returns the paths that the findings of a source can be about (basimport.Candidates).
func fetchPaths(client *http.Client, api, token, source string) ([]basimport.PathInfo, error) {
	q := []byte(`{"query":"{ status { passes } attackPaths { id priority nodes { id name } } }"}`)
	st, rb, err := apiRequest(client, http.MethodPost, api+"/graphql", token, q)
	if err != nil {
		return nil, err
	}
	if st >= 300 {
		return nil, fmt.Errorf("graphql returned %d: %s", st, string(rb))
	}
	var resp struct {
		Data struct {
			Status struct {
				Passes int `json:"passes"`
			} `json:"status"`
			AttackPaths []struct {
				ID       string  `json:"id"`
				Priority float64 `json:"priority"`
				Nodes    []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"nodes"`
			} `json:"attackPaths"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rb, &resp); err != nil {
		return nil, err
	}
	switch {
	case resp.Data.AttackPaths == nil && len(resp.Errors) > 0:
		return nil, errors.New(resp.Errors[0].Message)
	case resp.Data.Status.Passes == 0:
		return nil, errors.New("the engine has not finished its first analysis yet: run this again in a minute")
	}
	recorded, err := fetchVerdicts(client, api, token)
	if err != nil {
		return nil, err
	}
	out := make([]basimport.PathInfo, 0, len(resp.Data.AttackPaths))
	for _, p := range resp.Data.AttackPaths {
		if len(p.Nodes) == 0 {
			continue
		}
		last := p.Nodes[len(p.Nodes)-1]
		info := basimport.PathInfo{ID: p.ID, From: p.Nodes[0].Name, Target: last.Name, TargetID: last.ID, Priority: p.Priority}
		for _, n := range p.Nodes {
			info.Names = append(info.Names, n.Name)
		}
		out = append(out, info)
	}
	return basimport.Candidates(out, recorded, source), nil
}

// fetchVerdicts returns the verdicts recorded so far.
func fetchVerdicts(client *http.Client, api, token string) ([]validation.Record, error) {
	st, rb, err := apiRequest(client, http.MethodGet, api+"/validations", token, nil)
	if err != nil {
		return nil, err
	}
	if st >= 300 {
		return nil, fmt.Errorf("GET /validations returned %d: %s", st, string(rb))
	}
	var board struct {
		Validations []validation.Record `json:"validations"`
	}
	if err := json.Unmarshal(rb, &board); err != nil {
		return nil, err
	}
	return board.Validations, nil
}

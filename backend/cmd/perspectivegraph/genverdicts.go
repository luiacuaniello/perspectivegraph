package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// syntheticSource begins the source of every verdict this command makes. It is how it tells
// its own from those a red team recorded, which it leaves alone.
const syntheticSource = "genverdicts/"

// runGenverdicts is a ground-truth *simulator* for the calibration loop: it lets you
// exercise and TEST the calibration math + diagnostics in development, without real
// vulnerable infrastructure or a BAS platform.
//
//	perspectivegraph genverdicts --local --scenario overconfident     # graded here, no engine
//	perspectivegraph genverdicts --scenario overconfident --count 400 # posted, to see it on a dashboard
//
// Posted verdicts count in the accuracy report of the engine that gets them. So it posts
// only to one that holds no others: beside real ones they would bury them.
//
// It does NOT fake calibration evidence. It draws verdicts from a *known* reality you
// control (a scenario), so the instrument can be checked against ground truth - exactly
// how you'd integration-test a calibration system. Each scenario should drive a
// specific diagnosis:
//
//	calibrated      reality = the model's own scores      → "calibrated" (the math is right)
//	overconfident   reality harder than predicted (p^2.2) → "recalibrate-first"
//	underconfident  reality easier than predicted (p^0.45)→ "recalibrate-first"
//	correlated      correlated-hop paths over-confirm     → "structural (#6)"
//	low-resolution  outcome independent of the score      → "low-resolution"
//	detection       calibrated, but reachable paths caught → "detection-axis (#7)"
//
// The verdicts are clearly labelled synthetic (source "genverdicts/<scenario>"), and
// this validates the *instrument*, never the engine's scores against the real world -
// that still needs real verdicts.
func runGenverdicts(args []string) error {
	fs := flag.NewFlagSet("genverdicts", flag.ContinueOnError)
	api := fs.String("api", "http://localhost:8080", "API base URL")
	names := make([]string, len(validation.Scenarios))
	for i, s := range validation.Scenarios {
		names[i] = s.Name
	}
	scenario := fs.String("scenario", "calibrated", strings.Join(names, "|"))
	count := fs.Int("count", 400, "synthetic verdicts to generate; 0 with -reset deletes and posts none")
	local := fs.Bool("local", false, "grade the verdicts in this process and print the report: no engine is asked or changed")
	token := fs.String("token", os.Getenv("API_TOKEN"), "bearer token, if API auth is on")
	randSeed := fs.Int64("rand", 7, "PRNG seed (reproducible scenarios)")
	reset := fs.Bool("reset", false, "first delete the verdicts an earlier run of this command left")
	resetAll := fs.Bool("reset-all", false, "first delete every verdict of the tenant, those a red team recorded too")
	if err := fs.Parse(args); err != nil {
		return err
	}
	onlyDelete := *count == 0 && !*local && (*reset || *resetAll)
	if *count < 1 && !onlyDelete {
		return fmt.Errorf("count must be >= 1, or 0 with -reset to delete and post none")
	}
	verdicts, ok := validation.GenerateScenario(*scenario, *count, uint64(*randSeed)) // #nosec G115 -- PRNG seed
	if !ok {
		return fmt.Errorf("unknown scenario %q (see --help)", *scenario)
	}
	if *local {
		return gradeHere(*scenario, verdicts)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	synthetic, others, err := existingVerdicts(client, *api, *token)
	if err != nil {
		return err
	}
	if len(others) > 0 && !*resetAll && !onlyDelete {
		return fmt.Errorf("%s holds %d verdict(s) that did not come from this command, and synthetic ones would count beside them in its accuracy report: nothing was changed. Use -local, which needs no engine, or an engine of its own; -reset-all deletes those %d too",
			*api, len(others), len(others))
	}
	if *reset || *resetAll {
		gone := synthetic
		if *resetAll {
			gone = append(gone, others...)
		}
		if err := deleteVerdicts(client, *api, *token, gone); err != nil {
			return fmt.Errorf("reset: %w", err)
		}
		fmt.Printf("genverdicts: deleted %d existing verdict(s)\n", len(gone))
	}
	if onlyDelete {
		return nil
	}

	posted, confirmed, detectedN := 0, 0, 0
	for i, v := range verdicts {
		body := map[string]any{
			"pathId":         v.PathID,
			"outcome":        string(v.Outcome),
			"source":         syntheticSource + *scenario,
			"evidence":       "synthetic self-test verdict (NOT real)",
			"predictedScore": v.PredictedScore,
			"hops":           v.Hops,
			"correlatedHops": v.CorrelatedHops,
		}
		if v.WeightBasis != "" {
			body["weightBasis"] = v.WeightBasis
		}
		if v.PredictedPriority != nil {
			body["predictedPriority"] = *v.PredictedPriority
		}
		if v.Outcome == validation.Confirmed {
			confirmed++
		}
		if v.Detected != nil {
			body["detected"] = *v.Detected
			if *v.Detected {
				detectedN++
			}
		}
		if err := postVerdict(client, *api, *token, body); err != nil {
			return fmt.Errorf("verdict %d: %w", i, err)
		}
		posted++
	}

	fmt.Printf("genverdicts[%s]: posted %d verdicts (%d confirmed, %d detected) → %s\n",
		*scenario, posted, confirmed, detectedN, *api)
	fmt.Printf("  read the diagnosis: curl -s %s/validations | jq '.calibration | {verdict,brier,brier_recalibrated,diagnosis}'\n", *api)
	return nil
}

// gradeHere grades the verdicts with the engine's own code, in a store of its own that ends with
// the process, and prints the part of the report that says what the scenario did to the scores.
func gradeHere(scenario string, verdicts []validation.SyntheticVerdict) error {
	ctx := context.Background()
	store, err := validation.New("")
	if err != nil {
		return err
	}
	for i, v := range verdicts {
		if _, err := store.Put(ctx, validation.Record{
			Tenant: auth.DefaultTenant, PathID: v.PathID, Outcome: v.Outcome, Source: syntheticSource + scenario,
			PredictedScore: v.PredictedScore, Hops: v.Hops, CorrelatedHops: v.CorrelatedHops,
			WeightBasis: v.WeightBasis, Detected: v.Detected, PredictedPriority: v.PredictedPriority,
			PredictedBy: validation.PredictedBySender, // as an engine records them, and says in the report
		}); err != nil {
			return fmt.Errorf("verdict %d: %w", i, err)
		}
	}
	cal, err := store.Calibration(ctx, auth.DefaultTenant)
	if err != nil {
		return err
	}
	fmt.Printf("genverdicts[%s]: %d synthetic verdicts graded in this process, no engine asked or changed\n", scenario, len(verdicts))
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	return out.Encode(struct {
		Samples           int                       `json:"samples"`
		Verdict           string                    `json:"verdict"`
		Brier             float64                   `json:"brier"`
		BrierRecalibrated float64                   `json:"brier_recalibrated"`
		Discrimination    validation.Discrimination `json:"discrimination"`
		Diagnosis         string                    `json:"diagnosis"`
	}{cal.Samples, cal.Verdict, cal.Brier, cal.BrierRecalibrated, cal.Discrimination, cal.Diagnosis})
}

// apiRequest performs one API call, backing off and retrying on 429 so a burst of
// verdicts rides through the per-IP rate limiter (it adapts to whatever the limit is,
// no config change needed).
func apiRequest(client *http.Client, method, url, token string, body []byte) (int, []byte, error) {
	if _, err := httpx.Address(url); err != nil {
		return 0, nil, err
	}
	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, url, rdr) // #nosec G704 -- the address that the operator gives to the command
		if err != nil {
			return 0, nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req) // #nosec G704 -- as above
		if err != nil {
			return 0, nil, err
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 10 {
			shift := attempt
			if shift > 7 {
				shift = 7
			}
			time.Sleep(time.Duration(15<<shift) * time.Millisecond) // 15ms → ~2s, capped
			continue
		}
		return resp.StatusCode, rb, nil
	}
}

func postVerdict(client *http.Client, api, token string, body map[string]any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	st, rb, err := apiRequest(client, http.MethodPost, api+"/validations", token, b)
	if err != nil {
		return err
	}
	if st >= 300 {
		return fmt.Errorf("POST /validations returned %d: %s", st, string(rb))
	}
	return nil
}

// existingVerdicts returns the ids of the verdicts the tenant holds: those this command made,
// and the others.
func existingVerdicts(client *http.Client, api, token string) (synthetic, others []string, err error) {
	st, rb, err := apiRequest(client, http.MethodGet, api+"/validations", token, nil)
	if err != nil {
		return nil, nil, err
	}
	if st >= 300 {
		return nil, nil, fmt.Errorf("GET /validations returned %d: %s", st, string(rb))
	}
	var list struct {
		Validations []struct {
			ID       string           `json:"id"`
			Source   string           `json:"source"`
			Scope    validation.Scope `json:"scope"`
			Replaced bool             `json:"replaced"`
		} `json:"validations"`
		Metrics validation.Metrics `json:"metrics"`
	}
	if err := json.Unmarshal(rb, &list); err != nil {
		return nil, nil, fmt.Errorf("GET /validations: %w", err)
	}
	// The list goes by the token's applications, the accuracy report by the whole tenant. The
	// list also has what the report does not count: replaced verdicts, and those of a CVE. What
	// it counts apart, on paths the engine does not list, is in the list too.
	seen := 0
	for _, v := range list.Validations {
		if !v.Replaced && v.Scope != validation.ScopeEdge {
			seen++
		}
	}
	held := list.Metrics.Tested + list.Metrics.Missed
	if !list.Metrics.UnlistedCounted {
		held += list.Metrics.Unlisted
	}
	if seen < held {
		return nil, nil, fmt.Errorf("this token sees %d of the %d verdicts %s holds, as one limited to some applications does: use one that is not", seen, held, api)
	}
	for _, v := range list.Validations {
		if strings.HasPrefix(v.Source, syntheticSource) {
			synthetic = append(synthetic, v.ID)
		} else {
			others = append(others, v.ID)
		}
	}
	return synthetic, others, nil
}

func deleteVerdicts(client *http.Client, api, token string, ids []string) error {
	for _, id := range ids {
		st, rb, err := apiRequest(client, http.MethodDelete, api+"/validations/"+id, token, nil)
		if err != nil {
			return err
		}
		if st >= 300 && st != http.StatusNotFound {
			return fmt.Errorf("DELETE /validations/%s returned %d: %s", id, st, string(rb))
		}
	}
	return nil
}

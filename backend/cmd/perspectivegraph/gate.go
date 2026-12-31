package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
)

// The exit codes are the whole interface: a CI runner reads them, not the prose.
//
// The one that matters is gateExitUnknown. Every other scanner in a pipeline has two
// outcomes, and a pipeline whose scanner output never arrived gets the same green light
// as a pipeline that is genuinely clean. That silent pass is the failure this tool exists
// to make visible, so "nobody looked at this commit" gets its own code and, by default,
// fails the build. Turning it into a pass is possible (-allow-unknown) but it is a
// decision an operator has to take on purpose.
const (
	gateExitClean   = 0
	gateExitBlocked = 1
	gateExitUnknown = 2
	gateExitError   = 3
)

// gateVerdict mirrors the prVerdict GraphQL type and the POST /gate/impact answer. It is
// the contract between the ways of reaching a verdict - asking a running engine, per
// commit or by comparison, or computing it here in local mode - so that everything
// downstream cannot tell them apart.
type gateVerdict struct {
	// Attribution is how routes were attributed to the change: "diff" (the routes it
	// opens or worsens, the default) or "commit" (every route through an asset stamped
	// with the commit, the rule before 1.22).
	Attribution   string     `json:"attribution"`
	Analysed      bool       `json:"analysed"`
	CriticalPaths int        `json:"criticalPaths"`
	AnalysedAt    string     `json:"analysedAt"`
	Paths         []gatePath `json:"paths"`

	// Diff attribution only. Preexisting counts routes through the change's assets that
	// were there before it; Recorded, that the engine already held the commit, so routes
	// through it counted per commit; Reachable, that some asset of the change can be
	// reached from an attack seed at all.
	Preexisting int  `json:"preexisting,omitempty"`
	Recorded    bool `json:"recorded,omitempty"`
	Reachable   bool `json:"reachable,omitempty"`

	// Incomplete is set (to the reason) when the estate was read only in part, which
	// local mode can detect and the server cannot. A path found on partial data is
	// still a real path, so BLOCKED survives - but "no path" on partial data is not
	// clean, it is unknown, and it is reported as such.
	Incomplete string `json:"incomplete,omitempty"`
	// Advice is what settles an unknown verdict, for whoever reads it as JSON.
	Advice string `json:"advice,omitempty"`

	// What the advice on an unknown verdict goes by in local mode, which knows it: the part
	// of the reason that is about the estate, not the change, and of that, what says that the
	// account read live is not the plan's; the notes outside the plan, all of them; and
	// whether a report was given, and an account read live.
	local         bool
	reported      bool
	unread, other string
	outside       []string
	readLive      bool
	// And in server mode: whether the report's account was left for the report to say.
	unnamed bool
}

type gatePath struct {
	ID       string     `json:"id"`
	Score    float64    `json:"score"`
	Priority float64    `json:"priority"`
	Nodes    []gateNode `json:"nodes"`
	// Diff attribution: why the route counts (introduced, worsened, recorded), the score
	// a worsened route had before, and whether its assets are hidden from this token.
	Change        string  `json:"change,omitempty"`
	PreviousScore float64 `json:"previousScore,omitempty"`
	Redacted      bool    `json:"redacted,omitempty"`
}

type gateNode struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// runGate is the merge gate: fail the build when the change puts a sensitive asset
// within reach.
//
// By default it asks what the change ADDS: the report is applied to a copy of the estate
// and the routes it opens or worsens are what count (-attribution diff; POST
// /gate/impact on a server, the same comparison in local mode). The rule before 1.22 -
// every route through an asset stamped with the commit - is -attribution commit: it
// ingests the report and waits for the engine's record of the commit, and it blocked a
// change for routes that were there before it (a rescanned image, a re-rendered
// deployment).
//
// It deliberately blocks on ATTACK PATHS, not on vulnerability counts. A critical CVE on
// a host nothing can route to does not fail the build; a medium one on a container that
// now reaches the production database does. That is the entire point, and it is why this
// runs against a live estate rather than inside the pipeline sandbox.
func runGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	report := fs.String("report", "", "scanner report to ingest (\"-\" for stdin). Empty polls only, for when something else already ingested.")
	source := fs.String("source", "trivy", "collector that parses -report (trivy, semgrep, ...); the /ingest/{source} route")
	local := fs.Bool("local", false, "compute the verdict in this process instead of polling a running engine: read the estate read-only, ingest -report, and answer here. Needs no deployment.")
	estate := fs.String("estate", "", "local mode: estate as an events JSON file, the format `awscollect -json` writes")
	awsRegion := fs.String("aws-region", "", "local mode: read the estate live from this AWS region (read-only)")
	awsRole := fs.String("aws-role", "", "local mode: cross-account read-only role to assume for -aws-region")
	var reports reportFlag
	fs.Var(&reports, "reports", "local mode: repeatable scanner report as source=path (e.g. -reports trivy=t.json -reports semgrep=s.json). Each Terraform plan is read by itself: what one names and only another holds counts as outside it")
	slug := fs.String("slug", os.Getenv("GITHUB_REPOSITORY"), "repository, \"owner/name\"")
	sha := fs.String("sha", os.Getenv("GITHUB_SHA"), "commit SHA under test")
	pr := fs.Int("pr", 0, "pull-request number, if any")
	repo := fs.String("repo", "", "repository identity for reports that carry file paths but not the repo (defaults to -slug)")
	account := fs.String("account", "", "the AWS account the report describes, for reports whose identifiers are unique only within one account (a Terraform plan's instances). A plan is of the account its resources are in, by their ARNs, or by the role its provider assumes or the aws_caller_identity it reads; this is for one that shows none of these, which in local mode is else taken to be of the account read, or of the estate's")
	cluster := fs.String("cluster", "", "the Kubernetes cluster the report describes, as the estate's dumps of it were ingested (?cluster=). Kubernetes names repeat across clusters, so the change meets the estate only under the same name")
	ingest := fs.String("ingest", envOr("INGEST_URL", "http://localhost:8081"), "ingest base URL")
	api := fs.String("api", envOr("API_URL", "http://localhost:8080"), "API base URL")
	token := fs.String("token", os.Getenv("API_TOKEN"), "bearer token, if API auth is on")
	secret := fs.String("hmac-secret", os.Getenv("INGEST_HMAC_SECRET"), "shared secret signing the ingest request, if the webhook requires it (sent as HMAC v2, which covers the time, path and commit parameters, and as v1 for engines older than 1.20)")
	timeout := fs.Duration("timeout", 5*time.Minute, "how long to wait for a verdict before reporting UNKNOWN")
	poll := fs.Duration("poll", 5*time.Second, "interval between verdict checks")
	maxCritical := fs.Int("max-critical", 0, "fail when the commit is on more than this many critical paths")
	allowUnknown := fs.Bool("allow-unknown", false, "pass the build when the commit was never analysed. This turns a broken ingest into a green check - reasonable while rolling the gate out, a liability afterwards.")
	asJSON := fs.Bool("json", false, "print the verdict as JSON instead of prose")
	attribution := fs.String("attribution", "diff", "which routes count against the change: \"diff\" - the ones it opens or worsens, compared with the estate as it stands, and nothing is written - or \"commit\" - every route through an asset stamped with the commit, the rule before 1.22")
	persist := fs.Bool("persist", false, "diff attribution, server mode: also send the report to the ingest webhook, so the live graph records the change (the engine's own PR comments need it). The verdict is computed first, on the estate without it")
	var baseReports reportFlag
	fs.Var(&baseReports, "base-reports", "local mode, diff attribution: repeatable source=path scan of what runs now (the base branch), applied to the estate before the comparison - without it a scanned image is compared with an estate that knows none of its findings")
	if err := fs.Parse(args); err != nil {
		return err
	}
	stdin, err := drainStdinReport(os.Stdin, *report, reports)
	if err != nil {
		return err
	}
	if *slug == "" || *sha == "" {
		return errors.New("-slug and -sha are required (GITHUB_REPOSITORY and GITHUB_SHA supply them on GitHub Actions)")
	}
	switch *attribution {
	case "diff", "commit":
	default:
		return fmt.Errorf("-attribution %q: want diff or commit", *attribution)
	}
	if c, ok := collectorFor(*source); ok && *persist {
		if _, change := c.(ingestion.ChangeParser); change {
			return fmt.Errorf("-persist does not apply to -source %s: a plan describes what is not deployed yet, and is never written into the live graph", *source)
		}
	}
	if !*local {
		switch {
		case len(baseReports) > 0 || *estate != "" || *awsRegion != "" || *awsRole != "":
			return errors.New("-base-reports, -estate, -aws-region and -aws-role are for local mode (-local): a server compares with the estate it already holds")
		case len(reports) > 0:
			return errors.New("-reports is for local mode (-local): a server is sent one report, -report")
		}
	}
	for _, b := range baseReports {
		if b.path == "-" {
			return errors.New("-base-reports cannot read stdin: it carries this change's report")
		}
	}

	// Local mode short-circuits every remote concern - no ingest, no polling, no
	// freshness floor, because the graph is built and read once in this process. From
	// here down the two modes converge: the same verdict shape, the same printing, the
	// same exit codes.
	if *local {
		if *report != "" {
			if err := reports.Set(*source + "=" + *report); err != nil {
				return err
			}
		}
		specs, err := reports.resolveSources(*source)
		if err != nil {
			return err
		}
		if *repo == "" {
			*repo = *slug
		}
		base, err := baseReports.resolveSources(*source)
		if err != nil {
			return err
		}
		v, err := localVerdict(context.Background(), localOpts{
			slug: *slug, sha: *sha, pr: *pr, repository: *repo,
			reports: specs, baseReports: base, estate: *estate,
			awsRegion: *awsRegion, awsRole: *awsRole, cluster: *cluster, account: *account,
			stdin: stdin, attribution: *attribution,
		})
		if err != nil {
			return err
		}
		reportAndExit(v, *slug, *sha, *maxCritical, *allowUnknown, *asJSON)
	}

	if *repo == "" {
		*repo = *slug
	}
	var body []byte
	if *report != "" {
		b, err := readGateReport(*report, stdin)
		if err != nil {
			return err
		}
		body = b
	}
	v, err := serverVerdict(serverOpts{
		client: &http.Client{Timeout: 30 * time.Second},
		api:    *api, ingest: *ingest, token: *token, secret: *secret,
		source: *source, slug: *slug, sha: *sha, repo: *repo, cluster: *cluster, account: *account, pr: *pr,
		report: body, attribution: *attribution, persist: *persist,
		timeout: *timeout, poll: *poll,
	}, os.Stderr)
	if err != nil {
		return err
	}
	reportAndExit(v, *slug, *sha, *maxCritical, *allowUnknown, *asJSON)
	return nil
}

// serverOpts is what asking a running engine for a verdict takes.
type serverOpts struct {
	client                     *http.Client
	api, ingest, token, secret string
	source, slug, sha, repo    string
	cluster, account           string
	pr                         int
	report                     []byte // nil: poll only, something else ingested
	attribution                string
	persist                    bool
	timeout, poll              time.Duration
}

// serverVerdict asks a running engine what it makes of the change: by comparison when
// there is a report and the engine can compare, otherwise from its record of the commit.
// Notes on how it got there go to log.
func serverVerdict(o serverOpts, log io.Writer) (gateVerdict, error) {
	attr := o.attribution
	if attr == "diff" && o.report == nil {
		// Poll-only: something else ingested the commit, and there is no report here to
		// compare. The engine's record of the commit is all there is to go on.
		fmt.Fprintln(log, "gate: no -report to compare with the estate, so this is the engine's record of the commit (-attribution commit)")
		attr = "commit"
	}
	if attr == "diff" {
		v, err := postImpact(o)
		switch {
		case errors.Is(err, errNoImpact):
			// An engine older than 1.22 has no comparison to offer. Falling back keeps the
			// pipeline working through an upgrade of the action ahead of the engine, and the
			// verdict says which rule produced it.
			fmt.Fprintln(log, "gate: this engine predates POST /gate/impact, so the verdict is its record of the commit (-attribution commit); upgrade it to compare")
		case err != nil:
			return gateVerdict{}, err
		default:
			if o.persist {
				if _, err := postGateReport(o); err != nil {
					// The verdict stands - it was computed without the report in the graph -
					// but whoever asked for the write must hear that it did not happen.
					fmt.Fprintf(log, "gate: the verdict stands, but -persist failed: %v\n", err)
				} else {
					fmt.Fprintf(log, "gate: recorded the %s report for %s@%s in the live graph\n", o.source, o.slug, shortSHA(o.sha))
				}
			}
			return v, nil
		}
	}

	// The freshness floor. A report can reach the graph as several messages, and a pass
	// that read the graph between them saw part of it: the commit is `analysed`, and the
	// paths describe only what had landed - possibly the clean part. Requiring a pass that
	// read the graph after the last of our report was applied closes that. Against an
	// older engine it also closes a wider gap: that one answered `analysed` from the live
	// graph and dated a pass when it ended, so the paths could predate the commit
	// entirely.
	//
	// It only applies when we ingested. On a steady graph the analyzer skips recomputing
	// for up to ten ticks, so in poll-only mode a floor would time out on a verdict that
	// was already correct, and turn a clean build red.
	var floor time.Time
	if o.report != nil {
		floor = time.Now().UTC()
		batch, err := postGateReport(o)
		if err != nil {
			return gateVerdict{}, err
		}
		fmt.Fprintf(log, "gate: ingested %s report for %s@%s\n", o.source, o.slug, shortSHA(o.sha))
		// A large report reaches the graph as several messages, and a pass that ran
		// between them analysed part of it - possibly the part that is clean. So the
		// floor moves to when the LAST message was applied. An engine too old to return a
		// batch keeps the floor at our own post, as before.
		if batch != "" {
			applied, done, err := waitForBatch(o.client, o.api, o.token, batch, deadlineFrom(o.timeout), o.poll)
			if err != nil {
				return gateVerdict{}, err
			}
			if !done {
				fmt.Fprintf(log, "gate: the report never fully reached the graph (batch %s)\n", batch)
				return gateVerdict{Attribution: "commit"}, nil
			}
			if applied.After(floor) {
				floor = applied
			}
		}
	}

	v, err := waitForVerdict(o.client, o.api, o.token, o.slug, o.sha, floor, o.timeout, o.poll)
	if err != nil {
		return gateVerdict{}, err
	}
	v.Attribution = "commit"
	return v, nil
}

// errNoImpact is an engine without POST /gate/impact - one older than 1.22.
var errNoImpact = errors.New("the engine has no /gate/impact")

// postImpact asks the engine what the change adds to the estate's attack paths: the
// report goes to POST /gate/impact with the same parameters the ingest webhook takes, and
// the answer is the verdict. The API authenticates it with the bearer token; nothing is
// written, so it needs no ingest signature.
func postImpact(o serverOpts) (gateVerdict, error) {
	q := url.Values{"source": {o.source}, "slug": {o.slug}, "sha": {o.sha}}
	if o.repo != "" {
		q.Set("repo", o.repo)
	}
	if o.account != "" {
		q.Set("account", o.account)
	}
	if o.cluster != "" {
		q.Set("cluster", o.cluster)
	}
	if o.pr > 0 {
		q.Set("pr", strconv.Itoa(o.pr))
	}
	endpoint := strings.TrimSuffix(o.api, "/") + "/gate/impact?" + q.Encode()
	if _, err := httpx.Address(endpoint); err != nil {
		return gateVerdict{}, fmt.Errorf("POST /gate/impact: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(o.report))
	if err != nil {
		return gateVerdict{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.token != "" {
		req.Header.Set("Authorization", "Bearer "+o.token)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return gateVerdict{}, fmt.Errorf("POST /gate/impact: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	// 404 or 405 without a JSON error of ours: the route does not exist, the engine is
	// older. A JSON 404 is ours - an unknown collector, the gate disabled - and an error.
	if (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) && !isJSONError(rb) {
		return gateVerdict{}, errNoImpact
	}
	if resp.StatusCode >= 300 {
		return gateVerdict{}, fmt.Errorf("POST /gate/impact returned %d: %s", resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	var v gateVerdict
	if err := json.Unmarshal(rb, &v); err != nil {
		return gateVerdict{}, fmt.Errorf("decode the gate's answer: %w", err)
	}
	v.unnamed = o.account == ""
	return v, nil
}

func isJSONError(b []byte) bool {
	var e struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(b, &e) == nil && e.Error != ""
}

// reportAndExit renders a verdict and turns it into this process's exit code. Both modes
// end here, which is what makes local mode a different way to OBTAIN the verdict rather
// than a second gate with its own opinions about what blocks a build.
func reportAndExit(v gateVerdict, slug, sha string, maxCritical int, allowUnknown, asJSON bool) {
	if asJSON {
		if v.unknown(maxCritical) {
			_, v.Advice = v.unsettled()
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			fmt.Fprintln(os.Stderr, "gate:", err)
			os.Exit(gateExitError)
		}
	} else {
		printGateVerdict(os.Stdout, v, slug, sha, maxCritical)
	}

	switch {
	case v.unknown(maxCritical):
		if allowUnknown {
			fmt.Fprintln(os.Stderr, "gate: UNKNOWN, passing anyway because -allow-unknown was set")
			os.Exit(gateExitClean)
		}
		os.Exit(gateExitUnknown)
	case v.CriticalPaths > maxCritical:
		os.Exit(gateExitBlocked)
	}
	os.Exit(gateExitClean)
}

// shownOutside are the notes outside the plan that a verdict's reason shows, and whether
// it holds more than it shows (impact.IncompleteReason).
func shownOutside(reason string) (notes []string, more bool) {
	_, rest, ok := strings.Cut(reason, impact.OutsideThePlan+" - ")
	if !ok {
		return nil, false
	}
	rest, _, _ = strings.Cut(rest, "; "+impact.ByNoFeed+" - ")
	for _, n := range strings.Split(rest, "; ") {
		if strings.HasPrefix(n, "and ") && strings.HasSuffix(n, " more") {
			more = true
			continue
		}
		notes = append(notes, n)
	}
	return notes, more
}

func shortSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func readGateReport(path string, stdin []byte) ([]byte, error) {
	if path == "-" {
		return stdin, nil // already drained by runGate, see drainStdinReport
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-supplied path to their own scanner output
	if err != nil {
		return nil, fmt.Errorf("read -report: %w", err)
	}
	return b, nil
}

// postGateReport sends the report to /ingest/{source} with the pull request's identity in
// the query string, which is what stamps repo_slug and commit_sha onto the asset node and
// so makes the commit findable later. It returns the batch id the engine gave the report -
// empty from an engine too old to track batches.
func postGateReport(o serverOpts) (string, error) {
	q := url.Values{"slug": {o.slug}, "sha": {o.sha}}
	if o.repo != "" {
		q.Set("repo", o.repo)
	}
	if o.cluster != "" {
		q.Set("cluster", o.cluster)
	}
	if o.pr > 0 {
		q.Set("pr", strconv.Itoa(o.pr))
	}
	path := "/ingest/" + url.PathEscape(o.source)
	endpoint := strings.TrimSuffix(o.ingest, "/") + path + "?" + q.Encode()
	if _, err := httpx.Address(endpoint); err != nil {
		return "", fmt.Errorf("POST /ingest/%s: %w", o.source, err)
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(o.report))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.token != "" {
		req.Header.Set("Authorization", "Bearer "+o.token)
	}
	if o.secret != "" {
		// v2 alone: it covers the timestamp, the path and the commit parameters. A v1
		// signature beside it - the body alone - used to keep an engine older than 1.20
		// accepting the report, and left every report carrying what a captured one could be
		// replayed with: strip the v2 header, and an engine still accepting v1 took it, at
		// any time and for any commit.
		ts := time.Now().Unix()
		req.Header.Set(auth.TimestampHeader, strconv.FormatInt(ts, 10))
		req.Header.Set(auth.SignatureV2Header, auth.SignV2(o.secret, ts, http.MethodPost, path, q, o.report))
	}

	resp, err := o.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("POST /ingest/%s: %w", o.source, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("POST /ingest/%s returned %d: %s", o.source, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	var accepted struct {
		Batch string `json:"batch"`
	}
	_ = json.Unmarshal(rb, &accepted) // an older engine's response has no batch
	return accepted.Batch, nil
}

func deadlineFrom(timeout time.Duration) time.Time { return time.Now().Add(timeout) }

const batchQuery = `query($id:String!){ingestBatch(id:$id){complete appliedAt}}`

// waitForBatch polls until every message of an ingest batch has been applied, returning
// when the last one was. done is false when the deadline passed first - or when the
// engine will not say, which the caller treats the same way: it cannot claim the verdict
// covers the whole report.
func waitForBatch(client *http.Client, base, token, id string, deadline time.Time, poll time.Duration) (applied time.Time, done bool, err error) {
	body, err := json.Marshal(map[string]any{"query": batchQuery, "variables": map[string]string{"id": id}})
	if err != nil {
		return time.Time{}, false, err
	}
	for {
		st, rb, err := apiRequest(client, http.MethodPost, strings.TrimSuffix(base, "/")+"/graphql", token, body)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("POST /graphql: %w", err)
		}
		if st >= 300 {
			return time.Time{}, false, fmt.Errorf("POST /graphql returned %d: %s", st, strings.TrimSpace(string(rb)))
		}
		var out struct {
			Data struct {
				IngestBatch *struct {
					Complete  bool   `json:"complete"`
					AppliedAt string `json:"appliedAt"`
				} `json:"ingestBatch"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rb, &out); err != nil {
			return time.Time{}, false, fmt.Errorf("decode batch: %w", err)
		}
		if b := out.Data.IngestBatch; b != nil && b.Complete {
			at, err := time.Parse(time.RFC3339Nano, b.AppliedAt)
			if err != nil {
				return time.Time{}, false, nil
			}
			return at, true, nil
		}
		if !time.Now().Add(poll).Before(deadline) {
			return time.Time{}, false, nil
		}
		time.Sleep(poll)
	}
}

const gateQuery = `query($slug:String!,$sha:String!){prVerdict(slug:$slug,sha:$sha){analysed criticalPaths analysedAt paths{id score priority nodes{name label}}}}`

// waitForVerdict polls until the engine has an answer about this commit, or gives up.
// Giving up is reported as "not analysed", so the caller's UNKNOWN handling covers a
// timeout too: an engine that never answered told us exactly as much as one that never
// saw the commit.
func waitForVerdict(client *http.Client, base, token, slug, sha string, floor time.Time, timeout, poll time.Duration) (gateVerdict, error) {
	deadline := time.Now().Add(timeout)
	var last gateVerdict
	for {
		v, err := fetchVerdict(client, base, token, slug, sha)
		if err != nil {
			return gateVerdict{}, err
		}
		last = v
		if v.Analysed && verdictIsFresh(v, floor) {
			return v, nil
		}
		if !time.Now().Add(poll).Before(deadline) {
			last.Analysed = false
			return last, nil
		}
		time.Sleep(poll)
	}
}

// verdictIsFresh reports whether the pass behind this verdict ran after the floor. An
// unparseable or absent timestamp counts as stale rather than fresh: the gate then waits
// and eventually reports UNKNOWN, which is the honest answer when the engine will not say
// when it looked.
func verdictIsFresh(v gateVerdict, floor time.Time) bool {
	if floor.IsZero() {
		return true
	}
	at, err := time.Parse(time.RFC3339Nano, v.AnalysedAt)
	if err != nil {
		return false
	}
	return at.After(floor)
}

func fetchVerdict(client *http.Client, base, token, slug, sha string) (gateVerdict, error) {
	body, err := json.Marshal(map[string]any{
		"query":     gateQuery,
		"variables": map[string]string{"slug": slug, "sha": sha},
	})
	if err != nil {
		return gateVerdict{}, err
	}
	st, rb, err := apiRequest(client, http.MethodPost, strings.TrimSuffix(base, "/")+"/graphql", token, body)
	if err != nil {
		return gateVerdict{}, fmt.Errorf("POST /graphql: %w", err)
	}
	if st >= 300 {
		return gateVerdict{}, fmt.Errorf("POST /graphql returned %d: %s", st, strings.TrimSpace(string(rb)))
	}

	var out struct {
		Data struct {
			PRVerdict gateVerdict `json:"prVerdict"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return gateVerdict{}, fmt.Errorf("decode verdict: %w", err)
	}
	if len(out.Errors) > 0 {
		return gateVerdict{}, fmt.Errorf("prVerdict: %s", out.Errors[0].Message)
	}
	return out.Data.PRVerdict, nil
}

// unknown reports whether the verdict is neither clean nor blocked: nobody analysed the
// change, or part of what it was judged against, or of the change, is not known. A route
// found all the same is a route - but for the per-commit rule's, where a verdict that is not
// this report's yet may list those of an earlier one.
func (v gateVerdict) unknown(maxCritical int) bool {
	if v.CriticalPaths > maxCritical && (v.Analysed || v.Attribution == "diff") {
		return false
	}
	return !v.Analysed || v.Incomplete != ""
}

// unsettled says why a verdict is unknown, line by line, and what would settle it.
func (v gateVerdict) unsettled() (why []string, advice string) {
	change := strings.TrimPrefix(strings.TrimPrefix(v.Incomplete, v.unread), "; ")
	afterApply := strings.Contains(change, impact.KnownAfterApply+" - ")
	beyond := strings.Contains(change, impact.OutsideThePlan+" - ")
	unfed := strings.Contains(change, impact.ByNoFeed+" - ")
	switch {
	case !v.Analysed && v.local && !v.reported && change == "":
		return []string{"No report was given, so there was nothing to judge."}, "Pass the report of this change with -report"
	// A plan may hold no asset, only what others are reached through: what it leaves
	// unknown then says why. And a comparison is of the report itself: it was read.
	case !v.Analysed && !afterApply && !beyond && !unfed && (v.local || v.Attribution == "diff"):
		return []string{"The report was read and holds nothing the gate places in the graph, so there was nothing to judge."},
			"Check that it is the report of this change"
	case !v.Analysed && !afterApply && !beyond && !unfed:
		return []string{"Nothing carrying this commit reached the engine, so nobody analysed it."},
			"Check that the scan ran and that the ingest URL, the HMAC secret and the -slug/-sha values are the ones this engine expects"
	case !afterApply && !beyond && !unfed:
		// Not clean: the engine found no route, but it did not see the whole estate, and
		// a route through the part it could not read looks exactly like no route at all.
		return []string{"The estate was read only in part, so \"no attack path\" cannot be trusted:", v.Incomplete}, advise(v.access())
	}
	var fixes []string
	if v.unread != "" {
		why = append(why, "The estate was read only in part: "+v.unread)
		fixes = v.access()
	}
	// What a plan cannot say: a policy built from a resource it also creates exists only
	// once that resource does, and a security group it opens may hold instances it does
	// not describe.
	of := "Part of the change is "
	if !afterApply && !beyond {
		of = "Part of what the change reaches is "
	}
	why = append(why, of+change+", so \"no attack path\" cannot be trusted.")
	byHand := false
	if beyond {
		// A live read settles what the account holds, not a network interface the plan
		// does not describe or an instance outside it: those are listed either way. And
		// there is what neither settles, a launch template or a bucket's policy.
		notes, more := v.outside, false
		if !v.local { // the notes its reason shows
			notes, more = shownOutside(change)
		}
		live, interfaces, rest := more, false, false
		for _, n := range notes {
			switch {
			case terraform.LiveReadSettles(n):
				live = true
			case terraform.AboutAnInterface(n):
				interfaces = true
			default:
				rest = true
			}
		}
		switch {
		case live && !v.local:
			fixes = append(fixes, "judge the plan in local mode with the account read (-local -aws-region), so it meets what it does not describe")
			if v.unnamed {
				fixes = append(fixes, "if its resources are all new, say which account it is of (-account)")
			}
		case live && !v.readLive:
			fixes = append(fixes, "read the account as well (-aws-region), so the plan meets what it does not describe")
		}
		if interfaces {
			fixes = append(fixes, "a live read settles neither the network interfaces nor the instances listed above: describe the interfaces with a data source read while planning, and manage the instances in the configuration")
		}
		byHand = rest || live && v.local && v.readLive && v.other == ""
	}
	if unfed && v.local {
		fixes = append(fixes, "add the feed that describes what is missing to the estate (-estate)")
	} else if unfed {
		fixes = append(fixes, "connect the feed that describes what is missing to the engine")
	}
	if afterApply {
		fixes = append(fixes, "plan again once what it refers to exists")
	}
	switch {
	case len(fixes) == 0:
		fixes = append(fixes, "check by hand what is listed above")
	case byHand:
		fixes = append(fixes, "check the rest by hand")
	}
	return why, advise(fixes) + ", or pass -allow-unknown"
}

// access is what gives the gate the part of the estate it could not read.
func (v gateVerdict) access() []string {
	var out []string
	if v.other != "" {
		out = append(out, "read the account the plan changes (-aws-role takes a read-only role in it), or give -account if it is the one read")
	}
	if v.unread != v.other || v.other == "" {
		out = append(out, "fix the estate access and run it again")
	}
	return out
}

// advise writes what settles a verdict as one sentence.
func advise(fixes []string) string {
	s := strings.Join(fixes, "; ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// printGateVerdict says what was decided and, when it blocks, what it blocked on. A gate
// that only reports that it blocked sends the engineer hunting; naming the route it found
// is the difference between a useful gate and an obstacle.
func printGateVerdict(w io.Writer, v gateVerdict, slug, sha string, maxCritical int) {
	found := fmt.Sprintf("%d critical attack path(s) run through this commit", v.CriticalPaths)
	switch {
	case v.Attribution == "diff" && v.Recorded:
		found = fmt.Sprintf("%d critical attack path(s) count against this change", v.CriticalPaths)
	case v.Attribution == "diff":
		found = fmt.Sprintf("this change opens or worsens %d critical attack path(s)", v.CriticalPaths)
	}
	switch {
	case v.unknown(maxCritical):
		why, advice := v.unsettled()
		fmt.Fprintf(w, "UNKNOWN  %s@%s\n", slug, shortSHA(sha))
		for _, line := range why {
			fmt.Fprintf(w, "  %s\n", line)
		}
		if v.CriticalPaths > 0 {
			fmt.Fprintf(w, "  Of what is known, %s, and -max-critical lets %d through:\n", found, maxCritical)
			printPaths(w, v.Paths)
		}
		fmt.Fprintf(w, "  This is NOT a clean result. %s.\n", advice)
	case v.CriticalPaths > maxCritical:
		fmt.Fprintf(w, "BLOCKED  %s@%s: %s\n", slug, shortSHA(sha), found)
		printPaths(w, v.Paths)
	case v.CriticalPaths > 0:
		// The limit lets it pass, and here is where a team learns that there is one more.
		fmt.Fprintf(w, "CLEAN    %s@%s: analysed, %s, and -max-critical lets %d through\n", slug, shortSHA(sha), found, maxCritical)
		printPaths(w, v.Paths)
	case v.Attribution == "diff":
		fmt.Fprintf(w, "CLEAN    %s@%s: analysed, this change opens or worsens no critical attack path\n", slug, shortSHA(sha))
	default:
		fmt.Fprintf(w, "CLEAN    %s@%s: analysed, no critical path reaches a sensitive asset through it\n", slug, shortSHA(sha))
	}
	if v.Attribution != "diff" || !v.Analysed {
		return
	}
	if v.Preexisting > 0 {
		fmt.Fprintf(w, "  %d existing route(s) run through the change's assets. They were there before it, so they do not count.\n", v.Preexisting)
	}
	if v.Recorded {
		fmt.Fprintln(w, "  The engine already held this commit (-persist, or another step posting the same scan), so the")
		fmt.Fprintln(w, "  comparison cannot tell its routes from older ones: routes through it count as the per-commit gate counts them.")
	}
	if !v.Reachable {
		fmt.Fprintln(w, "  None of the change's assets can be reached from an attack seed. For a scanned image that runs")
		fmt.Fprintln(w, "  somewhere, check that it is named as the workload runs it - a mismatch looks exactly like this.")
	}
}

// printPaths lists what a verdict blocked on, the first five of them.
func printPaths(w io.Writer, paths []gatePath) {
	for i, p := range paths {
		if i == 5 {
			fmt.Fprintf(w, "  ... and %d more\n", len(paths)-5)
			break
		}
		if p.Redacted {
			fmt.Fprintf(w, "  [P%.0f] %sa route outside the applications this token may read\n", p.Priority, changeLabel(p))
			continue
		}
		hops := make([]string, 0, len(p.Nodes))
		for _, n := range p.Nodes {
			hops = append(hops, n.Name)
		}
		fmt.Fprintf(w, "  [P%.0f] %s%s\n", p.Priority, changeLabel(p), strings.Join(hops, " -> "))
	}
}

// changeLabel says why a route counts, under diff attribution; nothing under commit.
func changeLabel(p gatePath) string {
	switch p.Change {
	case "introduced":
		return "new: "
	case "worsened":
		return fmt.Sprintf("worse, %.0f%% -> %.0f%%: ", p.PreviousScore*100, p.Score*100)
	case "recorded":
		return "through this commit: "
	}
	return ""
}

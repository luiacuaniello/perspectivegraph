package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// runIngest sends one scanner report to a running engine, signed the way its ingestion
// endpoint requires - the step every CI job and cron job used to rebuild by hand, with
// openssl and the five-line string the signature covers:
//
//	perspectivegraph ingest trivy trivy.json
//	perspectivegraph ingest -slug acme/app -sha "$GITHUB_SHA" -pr 42 semgrep semgrep.json
//	kubectl get … -A -o json > cluster.json && perspectivegraph ingest -cluster prod-eu k8s cluster.json
//
// The endpoint is INGEST_URL (-url); the secret is INGEST_HMAC_SECRET, or the file
// INGEST_HMAC_SECRET_FILE names (-hmac-secret). Only the v2 signature is sent: it covers the
// time, the path and the attribution parameters, so a captured request can be neither
// replayed nor pointed at another commit, and an engine can stop accepting v1 altogether.
// That needs an engine of 1.20 or later.
//
// Each attempt is signed afresh (deliver). -wait holds until the engine has applied the report
// to the graph, for a job whose next step reads it.
func runIngest(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	base := fs.String("url", envOr("INGEST_URL", "http://localhost:8081"), "ingestion base URL (INGEST_URL)")
	secret := fs.String("hmac-secret", "", "secret signing the request (default: INGEST_HMAC_SECRET, or the file INGEST_HMAC_SECRET_FILE names)")
	tenant := fs.String("tenant", "", "tenant the report belongs to (X-Tenant), when the engine keeps one secret per tenant")
	repo := fs.String("repo", "", "repository identity, for reports that carry file paths but not the repository")
	slug := fs.String("slug", "", "repository as \"owner/name\", attributing the report to a commit or pull request")
	sha := fs.String("sha", "", "commit SHA the report was produced from")
	pr := fs.Int("pr", 0, "pull-request number")
	account := fs.String("account", "", "AWS account the report describes, for identifiers unique only within one account")
	cluster := fs.String("cluster", "", "Kubernetes cluster the report describes: names repeat across clusters")
	snapshot := fs.String("snapshot", "", "declare the report complete for a scope (e.g. cluster:prod), so what it no longer lists is retracted; \"none\" for a filtered scan")
	retries := fs.Int("retries", 3, "attempts after the first, on a network error, a 429 or a 5xx")
	wait := fs.Bool("wait", false, "wait until the engine has applied the report to the graph")
	api := fs.String("api", envOr("API_URL", "http://localhost:8080"), "API base URL, for -wait (API_URL)")
	token := fs.String("token", os.Getenv("API_TOKEN"), "API bearer token, for -wait when the API requires one (API_TOKEN)")
	timeout := fs.Duration("timeout", 2*time.Minute, "how long -wait waits")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: perspectivegraph ingest [flags] <source> <file|->")
		var names []string
		for _, c := range ingestCollectors() {
			names = append(names, c.Source())
		}
		slices.Sort(names)
		fmt.Fprintf(fs.Output(), "  source: the collector, as in /ingest/{source}, one of\n    %s;\n    or events, for reports in the engine's own format\n", strings.Join(names, ", "))
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return errors.New("want a source and a file (or - for stdin)")
	}
	source, path := fs.Arg(0), fs.Arg(1)
	if *retries < 0 {
		return errors.New("-retries cannot be negative")
	}

	key, err := ingestSecret(*secret)
	if err != nil {
		return err
	}
	body, err := readReport(path, stdin)
	if err != nil {
		return err
	}

	q := url.Values{}
	for k, v := range map[string]string{"repo": *repo, "slug": *slug, "sha": *sha, "account": *account, "cluster": *cluster, "snapshot": *snapshot} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if *pr > 0 {
		q.Set("pr", strconv.Itoa(*pr))
	}

	client := &http.Client{Timeout: time.Minute}
	accepted, err := deliver(client, *base, source, *tenant, key, *retries, q, body)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ingested %s: %d event(s) accepted", source, accepted.Events)
	if accepted.Batch != "" {
		fmt.Fprintf(stdout, " (batch %s)", accepted.Batch)
	}
	fmt.Fprintf(stdout, ", %d node(s), %d edge(s)\n", accepted.Nodes, accepted.Edges)
	if len(accepted.Ignored) > 0 {
		var types []string
		for _, t := range slices.Sorted(maps.Keys(accepted.Ignored)) {
			types = append(types, fmt.Sprintf("%s (%d)", t, accepted.Ignored[t]))
		}
		fmt.Fprintf(stdout, "left out, of types this source does not read: %s\n", strings.Join(types, ", "))
	} else if accepted.Nodes == 0 && accepted.Edges == 0 {
		fmt.Fprintf(stdout, "warning: the report put nothing on the graph: it is empty, or not one that %s reads\n", source)
	}
	for _, w := range accepted.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	// The report was taken, but it is not what it was sent as. That ends in an error, for the
	// cron job nobody watches.
	var incomplete error
	if accepted.Incomplete != "" {
		incomplete = errors.New(accepted.Incomplete)
	}

	if !*wait {
		return incomplete
	}
	if accepted.Batch == "" {
		return errors.Join(incomplete, errors.New("-wait: this engine does not report batches, so there is nothing to wait for"))
	}
	applied, done, err := waitForBatch(client, *api, *token, accepted.Batch, deadlineFrom(*timeout), 2*time.Second)
	if err != nil {
		return errors.Join(incomplete, fmt.Errorf("-wait: %w", err))
	}
	if !done {
		return errors.Join(incomplete, fmt.Errorf("-wait: batch %s not applied within %s", accepted.Batch, *timeout))
	}
	fmt.Fprintf(stdout, "applied to the graph at %s\n", applied.UTC().Format(time.RFC3339))
	return incomplete
}

type ingestReply struct {
	Events     int            `json:"accepted_events"`
	Nodes      int            `json:"nodes"`
	Edges      int            `json:"edges"`
	Batch      string         `json:"batch"`
	Incomplete string         `json:"incomplete"`
	Ignored    map[string]int `json:"ignored"`
	Warnings   []string       `json:"warnings"`
	Status     string         `json:"-"` // the HTTP status, e.g. "202 Accepted"
}

// ingestSecret is the flag, else INGEST_HMAC_SECRET, else the file INGEST_HMAC_SECRET_FILE
// names - the server's own convention for keeping a secret out of the environment. A file
// that is named but cannot be read is an error, not an unsigned request.
func ingestSecret(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if v := os.Getenv("INGEST_HMAC_SECRET"); v != "" {
		return v, nil
	}
	if p := os.Getenv("INGEST_HMAC_SECRET_FILE"); p != "" {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- operator-supplied path to their own secret
		if err != nil {
			return "", fmt.Errorf("INGEST_HMAC_SECRET_FILE: %w", err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return "", nil
}

// readReport reads the report whole - it is signed whole - and refuses one the endpoint
// would refuse anyway, before sending it.
func readReport(path string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 G703 -- operator-supplied path to their own scanner output
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	body, err := io.ReadAll(io.LimitReader(r, ingestion.MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > ingestion.MaxBody {
		return nil, fmt.Errorf("%s is larger than the %d MiB the ingestion endpoint accepts", path, ingestion.MaxBody>>20)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return body, nil
}

// next is what an attempt that failed calls for.
type next int

const (
	giveUp    next = iota // a wrong secret, an unknown source, a report that does not parse: the answer stays the same
	tryAgain              // a network error, a 429 or a 5xx: it may pass
	signAgain             // the engine has accepted this very signature before
)

// deliver sends one report to an engine's ingestion endpoint, for every command that does, and
// tries again when that can help: up to retries times after a network error, a 429 or a 5xx.
//
// Each attempt is signed afresh. A v2 signature is accepted once, so resending the same one
// after a timeout or a 503 - which may have come after the engine accepted it - would be
// refused as a replay. For the same reason no two attempts share a second: the signature
// carries the time in whole seconds, and the same report signed twice within one is the same
// signature. That happens to two jobs of a pipeline that send the same report, too. Nothing is
// wrong then, so the one refused waits for the next second, whatever retries says - a bounded
// number of times, for an engine that would never have it.
func deliver(client *http.Client, base, source, tenant, secret string, retries int, q url.Values, body []byte) (ingestReply, error) {
	const maxSignAgain = 10
	for failed, refused := 0, 0; ; {
		accepted, then, err := sendReport(client, base, source, tenant, secret, q, body)
		switch {
		case then == tryAgain && failed < retries:
			time.Sleep(time.Duration(1<<min(failed, 3)) * time.Second)
			failed++
		case then == signAgain && refused < maxSignAgain:
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
			refused++
		default:
			return accepted, err
		}
	}
}

// sendReport makes one attempt, and says what to do next if it failed.
func sendReport(client *http.Client, base, source, tenant, secret string, q url.Values, body []byte) (ingestReply, next, error) {
	endpoint := strings.TrimSuffix(base, "/") + "/ingest/" + url.PathEscape(source)
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}
	if _, err := httpx.Address(endpoint); err != nil {
		return ingestReply{}, giveUp, fmt.Errorf("POST /ingest/%s: %w", source, err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ingestReply{}, giveUp, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set(auth.TenantHeader, tenant)
	}
	if secret != "" {
		ts := time.Now().Unix()
		req.Header.Set(auth.TimestampHeader, strconv.FormatInt(ts, 10))
		req.Header.Set(auth.SignatureV2Header, auth.SignV2(secret, ts, http.MethodPost, "/ingest/"+url.PathEscape(source), q, body))
	}

	resp, err := client.Do(req)
	if err != nil {
		return ingestReply{}, tryAgain, fmt.Errorf("POST /ingest/%s: %w", source, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		then := giveUp
		msg := strings.TrimSpace(string(rb[:min(len(rb), 4<<10)]))
		switch {
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			then = tryAgain
		case resp.StatusCode == http.StatusUnauthorized && secret == "":
			msg += " - the endpoint requires a signature: set INGEST_HMAC_SECRET"
		// The words every engine that checks v2 uses, before and since its refusals carry a code.
		case resp.StatusCode == http.StatusUnauthorized && strings.Contains(msg, "this signature was already used"):
			then = signAgain
		case resp.StatusCode == http.StatusNotFound && !strings.HasPrefix(msg, "unknown collector"):
			msg += " - is this the ingestion address? It is port 8081 by default; the API's port answers like this"
		}
		return ingestReply{}, then, fmt.Errorf("POST /ingest/%s returned %d: %s", source, resp.StatusCode, msg)
	}
	out := ingestReply{Status: resp.Status}
	_ = json.Unmarshal(rb, &out) // an older engine says less; what was accepted still was
	return out, giveUp, nil
}

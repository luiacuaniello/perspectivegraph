package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// engine stands in for the ingestion endpoint with the engine's own verifier in front -
// v1 refused, so only a correct v2 signature gets through - and records what reached the
// handler behind it. reply answers each request in turn; past the last, the last repeats.
func engine(t *testing.T, secrets map[string]string, reply ...int) (*httptest.Server, *[]*http.Request, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	var seen []*http.Request
	verifier := auth.NewHMACVerifier(secrets, ingestion.MaxBody, nil).WithAcceptV1(false)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		seen = append(seen, r)
		status := reply[min(n, len(reply))-1]
		w.WriteHeader(status)
		if status == http.StatusAccepted {
			_, _ = io.WriteString(w, `{"accepted_events":3,"batch":"0123456789abcdef0123456789abcdef"}`)
		} else {
			_, _ = io.WriteString(w, "temporarily unavailable")
		}
	})
	srv := httptest.NewServer(verifier.Require(nil, h))
	t.Cleanup(srv.Close)
	return srv, &seen, &calls
}

func report(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The report reaches the handler behind the engine's verifier, with every attribution
// parameter: v2 covers the query, so a parameter added after signing would be refused.
func TestIngestSignsTheReportAsTheEngineVerifies(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "s3cr3t")
	srv, seen, _ := engine(t, map[string]string{auth.DefaultTenant: "s3cr3t"}, http.StatusAccepted)
	var out bytes.Buffer
	err := runIngest([]string{"-url", srv.URL, "-slug", "acme/app", "-sha", "abc123", "-pr", "42", "-cluster", "prod-eu", "-snapshot", "cluster:prod-eu",
		"semgrep", report(t, `{"results":[]}`)}, nil, &out)
	if err != nil {
		t.Fatalf("an engine refusing v1 rejected the request: %v", err)
	}
	if len(*seen) != 1 {
		t.Fatalf("%d requests reached the handler, want 1", len(*seen))
	}
	r := (*seen)[0]
	if r.URL.Path != "/ingest/semgrep" {
		t.Errorf("path %q", r.URL.Path)
	}
	for k, want := range map[string]string{"slug": "acme/app", "sha": "abc123", "pr": "42", "cluster": "prod-eu", "snapshot": "cluster:prod-eu"} {
		if got := r.URL.Query().Get(k); got != want {
			t.Errorf("%s=%q, want %q", k, got, want)
		}
	}
	if r.Header.Get(auth.SignatureHeader) != "" {
		t.Error("a v1 signature was sent: it covers the body alone, so the request could be replayed without its v2 header")
	}
	if !strings.Contains(out.String(), "3 event(s) accepted (batch 0123456789abcdef0123456789abcdef)") {
		t.Errorf("output %q", out.String())
	}
}

// A per-tenant secret is chosen by X-Tenant: the request must carry it and be signed with
// that tenant's secret, not the default one.
func TestIngestSignsForTheTenantItNames(t *testing.T) {
	srv, seen, _ := engine(t, map[string]string{auth.DefaultTenant: "default-secret", "acme": "acme-secret"}, http.StatusAccepted)
	err := runIngest([]string{"-url", srv.URL, "-tenant", "acme", "-hmac-secret", "acme-secret", "trivy", report(t, `{"Results":[]}`)}, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got := (*seen)[0].Header.Get(auth.TenantHeader); got != "acme" {
		t.Errorf("X-Tenant %q", got)
	}
}

// A 503 after the engine verified the request is retried - and re-signed, because the
// first signature was accepted once already and the same one again is a replay.
func TestIngestRetriesWithAFreshSignature(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "s3cr3t")
	srv, seen, calls := engine(t, map[string]string{auth.DefaultTenant: "s3cr3t"}, http.StatusServiceUnavailable, http.StatusAccepted)
	if err := runIngest([]string{"-url", srv.URL, "trivy", report(t, `{"Results":[]}`)}, nil, io.Discard); err != nil {
		t.Fatalf("the retry was refused: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("%d attempts reached the handler, want 2", calls.Load())
	}
	if (*seen)[0].Header.Get(auth.SignatureV2Header) == (*seen)[1].Header.Get(auth.SignatureV2Header) {
		t.Error("the retry reused the first signature")
	}
}

// handlerTransport answers a client from a handler, without a network: a goroutine that waits
// on a socket would keep the fake clock of a synctest bubble from moving.
type handlerTransport struct{ http.Handler }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// The same report signed twice within one second - by two jobs of a pipeline - is one
// signature, which the engine accepts once. Nothing is wrong with the other job's credential:
// it waits for the next second and signs again.
func TestTheSameReportWithinOneSecondIsSignedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var taken atomic.Int32
		verifier := auth.NewHMACVerifier(map[string]string{auth.DefaultTenant: "s3cr3t"}, ingestion.MaxBody, nil)
		client := &http.Client{Transport: handlerTransport{verifier.Require(nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			taken.Add(1)
			w.WriteHeader(http.StatusAccepted)
		}))}}
		start := time.Now()
		var jobs sync.WaitGroup
		for range 4 {
			jobs.Go(func() {
				if _, err := deliver(client, "http://engine", "trivy", "", "s3cr3t", 0, nil, []byte(`{}`)); err != nil {
					t.Error(err)
				}
			})
		}
		jobs.Wait()
		if took := time.Since(start); taken.Load() != 4 || took != 3*time.Second {
			t.Errorf("%d of 4 reports accepted in %s, want one a second", taken.Load(), took)
		}

		var asked int
		client.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked++
			http.Error(w, "unauthorized: this signature was already used", http.StatusUnauthorized)
		})}
		if _, err := deliver(client, "http://engine", "trivy", "", "s3cr3t", 0, nil, []byte(`{}`)); err == nil || asked != 11 {
			t.Errorf("an engine that takes no signature was asked %d times: %v", asked, err)
		}
	})
}

// A mistyped source and the wrong port are answered with a 404 each. The first names the
// sources there are, as the command's help does, and the second asks about the address.
func TestIngestSaysWhatA404IsAbout(t *testing.T) {
	ingest := httptest.NewServer(ingestion.NewServer(nil, ingestCollectors()...).Handler())
	defer ingest.Close()
	api := httptest.NewServer(http.NotFoundHandler())
	defer api.Close()
	const hint = "is this the ingestion address? It is port 8081 by default"

	typo := runIngest([]string{"-url", ingest.URL, "trivvy", report(t, `{}`)}, nil, io.Discard)
	if typo == nil || !strings.Contains(typo.Error(), "unknown collector: trivvy") || strings.Contains(typo.Error(), hint) {
		t.Fatalf("a mistyped source: %v", typo)
	}
	_, _, help := runBinary(t, "ingest -h")
	usage, _, _ := strings.Cut(help, "\n  -")
	sources := []string{"events"}
	for _, c := range ingestCollectors() {
		sources = append(sources, c.Source())
	}
	for _, source := range sources {
		if !strings.Contains(typo.Error(), source) || !strings.Contains(usage, source) {
			t.Errorf("%s is missing from the 404 or from the help:\n%v\n%s", source, typo, usage)
		}
	}
	if err := runIngest([]string{"-url", api.URL, "trivy", report(t, `{}`)}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), hint) {
		t.Errorf("another port's 404: %v", err)
	}
}

// Every command that feeds the endpoint signs as this one does, with the same settings. A
// token for the API is not sent there: nothing reads it.
func TestTheOtherSendersSignToo(t *testing.T) {
	awsAccount{roles: 1}.signIn(t)
	t.Setenv("API_TOKEN", "the-api-token")
	small := []string{"-seeds", "1", "-jewels", "1", "-layers", "2", "-width", "1", "-fanout", "1"}
	for name, send := range map[string]func(url string) error{
		"genload":                       func(url string) error { return runGenload(append(small, "-url", url+"/ingest/events")) },
		"genload, to the base URL":      func(url string) error { return runGenload(append(small, "-url", url+"/")) },
		"genload, with an old -token":   func(url string) error { return runGenload(append(small, "-token", "t", "-url", url+"/ingest/events")) },
		"awscollect":                    func(url string) error { return runAwsCollect([]string{"-ingest", url}) },
		"awscollect, with an old token": func(url string) error { return runAwsCollect([]string{"-token", "t", "-ingest", url + "/"}) },
	} {
		t.Run(name, func(t *testing.T) {
			srv, seen, _ := engine(t, map[string]string{auth.DefaultTenant: "s3cr3t"}, http.StatusAccepted)
			t.Setenv("INGEST_HMAC_SECRET", "s3cr3t")
			if err := send(srv.URL); err != nil {
				t.Fatalf("an engine that checks signatures refused it: %v", err)
			}
			if r := (*seen)[0]; r.URL.Path != "/ingest/events" || r.Header.Get("Authorization") != "" {
				t.Errorf("sent to %s with Authorization %q", r.URL.Path, r.Header.Get("Authorization"))
			}

			t.Setenv("INGEST_HMAC_SECRET", "")
			t.Setenv("INGEST_HMAC_SECRET_FILE", "")
			if err := send(srv.URL); err == nil || !strings.Contains(err.Error(), "set INGEST_HMAC_SECRET") {
				t.Errorf("unsigned: %v, want the setting that is missing", err)
			}
			t.Setenv("INGEST_HMAC_SECRET_FILE", filepath.Join(t.TempDir(), "missing"))
			if err := send(srv.URL); err == nil || !strings.Contains(err.Error(), "INGEST_HMAC_SECRET_FILE") {
				t.Errorf("a secret file that cannot be read: %v", err)
			}
			if len(*seen) != 1 {
				t.Errorf("%d reports got through, want the signed one alone", len(*seen))
			}
		})
	}
}

// A refused signature is not retried: another attempt with the same secret is refused the
// same way, and the error says what to fix.
func TestIngestDoesNotRetryARefusal(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "")
	t.Setenv("INGEST_HMAC_SECRET_FILE", "")
	var calls atomic.Int32
	verifier := auth.NewHMACVerifier(map[string]string{auth.DefaultTenant: "s3cr3t"}, ingestion.MaxBody, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		verifier.Require(nil, http.NotFoundHandler()).ServeHTTP(w, r)
	}))
	defer srv.Close()
	err := runIngest([]string{"-url", srv.URL, "trivy", report(t, `{"Results":[]}`)}, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "set INGEST_HMAC_SECRET") {
		t.Fatalf("err = %v, want a 401 that names INGEST_HMAC_SECRET", err)
	}
	if calls.Load() != 1 {
		t.Errorf("%d attempts, want 1", calls.Load())
	}
}

// The secret can live in a file instead of the environment, as the engine's own can.
func TestIngestReadsTheSecretFromAFile(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "")
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("from-a-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INGEST_HMAC_SECRET_FILE", p)
	srv, _, _ := engine(t, map[string]string{auth.DefaultTenant: "from-a-file"}, http.StatusAccepted)
	if err := runIngest([]string{"-url", srv.URL, "trivy", report(t, `{"Results":[]}`)}, nil, io.Discard); err != nil {
		t.Fatalf("signed with the file's secret, refused: %v", err)
	}

	t.Setenv("INGEST_HMAC_SECRET_FILE", filepath.Join(t.TempDir(), "missing"))
	if err := runIngest([]string{"-url", srv.URL, "trivy", report(t, `{"Results":[]}`)}, nil, io.Discard); err == nil {
		t.Fatal("a secret file that cannot be read sent the report unsigned instead of failing")
	}
}

// "-" reads the report from stdin, so a scanner can be piped straight in.
func TestIngestReadsStdin(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "s3cr3t")
	srv, seen, _ := engine(t, map[string]string{auth.DefaultTenant: "s3cr3t"}, http.StatusAccepted)
	if err := runIngest([]string{"-url", srv.URL, "k8s", "-"}, strings.NewReader(`{"items":[]}`), io.Discard); err != nil {
		t.Fatal(err)
	}
	if (*seen)[0].URL.Path != "/ingest/k8s" {
		t.Errorf("path %q", (*seen)[0].URL.Path)
	}
}

// The command says what became of the report. A dump sent as a whole cluster and lacking
// what every cluster has is an error in the end, though the engine took what it holds: a
// cron job whose kubectl was refused has nobody to read its output. What a source does not
// read is said and is no error.
func TestIngestSaysWhatBecameOfTheReport(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "")
	t.Setenv("INGEST_HMAC_SECRET_FILE", "")
	srv := httptest.NewServer(ingestion.NewServer(taker{}, k8s.New(), custodian.New()).Handler())
	defer srv.Close()
	const pod = `{"kind":"Pod","metadata":{"name":"web","namespace":"shop"}}`
	for _, tc := range []struct {
		name    string
		args    []string
		body    string
		out     string
		wantErr string // "" = the command succeeds
	}{
		{"a part of a cluster", []string{"-cluster", "prod", "k8s"}, `{"items":[` + pod + `]}`,
			"ingested k8s: 1 event(s) accepted, 2 node(s), 1 edge(s)\n", ""},
		{"not the whole cluster it was sent as", []string{"-cluster", "prod", "-snapshot", "cluster:prod", "k8s"}, `{"items":[` + pod + `]}`,
			"ingested k8s: 1 event(s) accepted, 2 node(s), 1 edge(s)\n",
			"not the whole of cluster:prod: it has no Service, no ServiceAccount, no ClusterRole, no ClusterRoleBinding"},
		{"what kubectl prints when it is refused everything", []string{"-cluster", "prod", "-snapshot", "cluster:prod", "k8s"}, `{"kind":"List","items":[]}`,
			"", "returned 400: the dump sent as the whole of cluster:prod holds no object"},
		{"types the source does not read", []string{"custodian"},
			`{"policies":[{"resource":"aws.rds-cluster","resources":[{},{}]},{"resource":"aws.efs","resources":[{}]}]}`,
			"ingested custodian: 1 event(s) accepted, 0 node(s), 0 edge(s)\n" +
				"left out, of types this source does not read: aws.efs (1), aws.rds-cluster (2)\n", ""},
		{"nothing in it", []string{"custodian"}, `{"policies":[]}`,
			"ingested custodian: 1 event(s) accepted, 0 node(s), 0 edge(s)\n" +
				"warning: the report put nothing on the graph: it is empty, or not one that custodian reads\n", ""},
		{"a remark of the engine's", []string{"events"}, `{"nodes":[{"id":"a","label":"Container"}],"edgez":[]}`,
			"ingested events: 1 event(s) accepted, 1 node(s), 0 edge(s)\n" +
				"warning: nothing reads the field(s) \"edgez\"\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runIngest(append([]string{"-url", srv.URL, "-retries", "0"}, append(tc.args, report(t, tc.body))...), nil, &out)
			if out.String() != tc.out {
				t.Errorf("printed %q, want %q", out.String(), tc.out)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// taker is a bus that takes everything and keeps nothing.
type taker struct{}

func (taker) Publish(context.Context, ontology.Event) error { return nil }

// A report the endpoint would refuse is refused here, before it is sent: over the size
// limit, or empty.
func TestIngestRefusesWhatTheEndpointWould(t *testing.T) {
	srv, _, calls := engine(t, map[string]string{auth.DefaultTenant: "s3cr3t"}, http.StatusAccepted)
	big := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), ingestion.MaxBody+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runIngest([]string{"-url", srv.URL, "-hmac-secret", "s3cr3t", "trivy", big}, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Errorf("oversized report: err = %v", err)
	}
	if err := runIngest([]string{"-url", srv.URL, "-hmac-secret", "s3cr3t", "trivy", report(t, "  \n")}, nil, io.Discard); err == nil {
		t.Error("an empty report was sent")
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests sent, want none", calls.Load())
	}
}

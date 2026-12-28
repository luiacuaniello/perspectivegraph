package fuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/build"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/dataclass"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/eks"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/falco"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/lambda"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/semgrep"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/sso"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/supplychain"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/trivy"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The fuzzers explore random mutations. This does the complementary job: it aims the
// payloads an attacker reaches for FIRST at every collector at once, deterministically,
// on every `go test`. The ingest webhook is the one place this product turns
// attacker-influenceable bytes into graph structure, so "returns an error" is the only
// acceptable outcome for junk - never a panic, never an unbounded wait, never silent
// acceptance of a document that is not what it claims to be.

// hostilePayloads are named so a failure says which class of input broke a parser.
func hostilePayloads() map[string][]byte {
	deep := func(n int) []byte { // nesting bomb: stack exhaustion in a recursive decoder
		return []byte(strings.Repeat(`{"a":`, n) + `1` + strings.Repeat(`}`, n))
	}
	deepArray := func(n int) []byte {
		return []byte(strings.Repeat(`[`, n) + strings.Repeat(`]`, n))
	}
	wideArray := func(n int) []byte { // allocation amplification from a small body
		return []byte(`[` + strings.TrimSuffix(strings.Repeat(`{},`, n), `,`) + `]`)
	}
	dupKeys := func(n int) []byte { // last-wins ambiguity / quadratic map behaviour
		var b strings.Builder
		b.WriteString(`{`)
		for i := 0; i < n; i++ {
			b.WriteString(`"k":1,`)
		}
		b.WriteString(`"k":2}`)
		return []byte(b.String())
	}

	return map[string][]byte{
		"empty":                  {},
		"nul bytes":              {0, 0, 0, 0},
		"bare newline":           []byte("\n"),
		"not json":               []byte("<?xml version=\"1.0\"?><root/>"),
		"truncated object":       []byte(`{"results":[{"a":`),
		"json null":              []byte(`null`),
		"json true":              []byte(`true`),
		"json number":            []byte(`1e309`), // overflows float64
		"negative zero":          []byte(`-0`),
		"huge exponent":          []byte(`{"score": 1e999999}`),
		"nan literal":            []byte(`{"score": NaN}`),
		"nesting bomb 200k":      deep(200_000),
		"array nesting bomb":     deepArray(200_000),
		"wide array 200k":        wideArray(200_000),
		"duplicate keys 100k":    dupKeys(100_000),
		"invalid utf8":           {'{', '"', 'a', '"', ':', '"', 0xff, 0xfe, '"', '}'},
		"lone surrogate":         []byte(`{"name":"\ud800"}`),
		"null byte in string":    append([]byte(`{"name":"a`), append([]byte{0}, []byte(`b"}`)...)...),
		"path traversal name":    []byte(`{"name":"../../../../etc/passwd"}`),
		"template injection":     []byte(`{"name":"{{7*7}}${jndi:ldap://x/a}"}`),
		"yaml breakout in name":  []byte(`{"name":"x\": evil\ninjected: true"}`),
		"very long string":       []byte(`{"name":"` + strings.Repeat("A", 5<<20) + `"}`),
		"unicode direction mark": []byte("{\"name\":\"admin\u202egnp.exe\"}"),
	}
}

func parsers() map[string]parser {
	return map[string]parser{
		"build":       build.New(),
		"cloudnet":    cloudnet.New(),
		"custodian":   custodian.New(),
		"dataclass":   dataclass.New(),
		"eks":         eks.New(),
		"falco":       falco.New(),
		"iam":         iam.New(),
		"k8s":         k8s.New(),
		"lambda":      lambda.New(),
		"apigateway":  apigateway.New(),
		"semgrep":     semgrep.New(),
		"sso":         sso.New(),
		"supplychain": supplychain.New(),
		"trivy":       trivy.New(),
		"terraform":   terraform.New(),
	}
}

// A document that is not the source's own is refused. Read as a report with nothing in it,
// it was accepted, and one sent as a complete snapshot took away all the source had said.
func TestCollectorsRefuseADocumentThatIsNotTheirs(t *testing.T) {
	documents := map[string]string{
		"an empty object":          `{}`,
		"an object of nothing":     `[{}]`,
		"a proxy's error":          `{"message":"Forbidden"}`,
		"describe-instances":       `{"Reservations":[{"Instances":[{"InstanceId":"i-1"}]}]}`,
		"describe-security-groups": `{"SecurityGroups":[{"GroupId":"sg-1"}]}`,
		"list-roles":               `{"Roles":[{"RoleName":"web","Arn":"arn:aws:iam::111111111111:role/web"}]}`,
		"list-policies":            `{"Policies":[{"PolicyName":"web","Arn":"arn:aws:iam::111111111111:policy/web"}]}`,
		"SARIF":                    `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}},"results":[{"ruleId":"sqli"}]}]}`,
		"GitLab's SAST report":     `{"version":"15.0.4","scan":{"type":"sast"},"vulnerabilities":[]}`,
		"one Kubernetes object":    `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}`,
		"items of no kind":         `{"kind":"PodList","items":[{"metadata":{"name":"web"}}]}`,
	}
	for pname, p := range parsers() {
		for dname, doc := range documents {
			if pname == "custodian" && dname == "list-policies" {
				continue // a bundle's own field has that name
			}
			if _, err := p.Parse(strings.NewReader(doc), ingestion.Options{}); err == nil {
				t.Errorf("%s accepted %s: %s", pname, dname, doc)
			}
		}
	}

	// What a source writes when there is nothing to report is its document all the same: null
	// is what the AWS connector writes for a list with nothing in it.
	for pname, doc := range map[string]string{
		"apigateway": `{"account":"111111111111","region":"eu-west-1"}`,
		"cloudnet":   `{"provider":"aws","security_groups":null,"instances":null,"vpc_peerings":null}`,
		"custodian":  `{"provider":"aws","account_id":"111111111111","policies":[]}`,
		"eks":        `{"clusters":null}`,
		"falco":      `[]`,
		"iam":        `{"UserDetailList":null,"GroupDetailList":null,"RoleDetailList":null,"Policies":null}`,
		"k8s":        `{"apiVersion":"v1","items":[],"kind":"List","metadata":{"resourceVersion":""}}`,
		"lambda":     `{"functions":null}`,
		"semgrep":    `{"version":"1.99.0","results":[],"errors":[],"paths":{"scanned":["app.py"]}}`,
		"trivy":      `{"ArtifactName":"app:1.0","ArtifactType":"container_image","Results":[{"Target":"app","Class":"os-pkgs"}]}`,
	} {
		if _, err := parsers()[pname].Parse(strings.NewReader(doc), ingestion.Options{}); err != nil {
			t.Errorf("%s refused a report that found nothing: %v", pname, err)
		}
	}
}

// sampleOf is a report as the source writes it.
func sampleOf(t *testing.T, source string) []byte {
	t.Helper()
	sample := "../../../testdata/" + source + "-sample.json"
	if source == "terraform" {
		sample = "../terraform/testdata/web-create.json"
	}
	doc, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// A report is one document. Of two in one file - `cat a.json b.json`, one export for each
// account - only the first was read, and the answer was that all had been taken. (Falco also
// writes its alerts one after the other; its sample is a list of them.)
func TestCollectorsRefuseWhatFollowsTheReport(t *testing.T) {
	for pname, p := range parsers() {
		doc := sampleOf(t, pname)
		if _, err := p.Parse(strings.NewReader(string(doc)+"\n\n"), ingestion.Options{}); err != nil {
			t.Errorf("%s refused its own sample: %v", pname, err)
		}
		for what, rest := range map[string]string{"a second report": string(doc), "a line of text": "done\n"} {
			if _, err := p.Parse(strings.NewReader(string(doc)+"\n"+rest), ingestion.Options{}); err == nil {
				t.Errorf("%s read its report, passed over %s and said nothing", pname, what)
			}
		}
	}
}

// nowhere is a bus that takes everything and keeps nothing.
type nowhere struct{}

func (nowhere) Publish(context.Context, ontology.Event) error { return nil }

// What the engine makes of any source's report, as `awscollect -json` prints it, and the
// events that the repository and the Postman collection show how to write can be sent to
// /ingest/events as they are, without a remark: its checks refuse a slip, not a sender.
func TestEventsTakesWhatACarefulSenderSends(t *testing.T) {
	bodies := map[string][]byte{}
	for source, p := range parsers() {
		events, err := p.Parse(bytes.NewReader(sampleOf(t, source)), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if bodies["the events of "+source], err = json.Marshal(events); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"context.json", "gate-local-estate.json"} {
		body, err := os.ReadFile("../../../testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		bodies[file] = body
	}
	type item struct {
		Name    string
		Item    []item
		Request struct {
			URL  struct{ Raw string }
			Body struct{ Raw string }
		}
	}
	var collection item
	raw, err := os.ReadFile("../../../../docs/perspectivegraph.postman_collection.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &collection); err != nil {
		t.Fatal(err)
	}
	shown := 0
	for _, folder := range collection.Item {
		for _, it := range folder.Item {
			if strings.HasSuffix(it.Request.URL.Raw, "/ingest/events") {
				bodies["Postman: "+it.Name] = []byte(it.Request.Body.Raw)
				shown++
			}
		}
	}
	if shown == 0 {
		t.Error("the Postman collection has no request to /ingest/events")
	}

	h := ingestion.NewServer(nowhere{}).Handler()
	for name, body := range bodies {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ingest/events", bytes.NewReader(body)))
		if rec.Code != http.StatusAccepted || strings.Contains(rec.Body.String(), "warnings") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

// Every parser, every payload: no panic, no hang, and whatever comes back is either an
// error or a set of events - never a half-built one.
func TestCollectorsSurviveHostileInput(t *testing.T) {
	for pname, p := range parsers() {
		for hname, payload := range hostilePayloads() {
			t.Run(pname+"/"+hname, func(t *testing.T) {
				done := make(chan struct{})
				var events any
				var perr error
				go func() {
					defer func() {
						if r := recover(); r != nil {
							t.Errorf("PANIC on %s: %v", hname, r)
						}
						close(done)
					}()
					ev, err := p.Parse(bytes.NewReader(payload), ingestion.Options{})
					events, perr = ev, err
				}()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("Parse did not return within 10s on %q - an ingest webhook that "+
						"can be stalled by one body is a denial of service", hname)
				}
				// An error is the right answer for junk. Accepting it is only acceptable
				// if what came back is a well-formed (possibly empty) event set.
				if perr == nil && events == nil {
					t.Errorf("accepted %q with neither error nor events", hname)
				}
			})
		}
	}
}

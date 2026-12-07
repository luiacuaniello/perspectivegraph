package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/graphql-go/handler"
)

// transports are the ways the GraphQL handler takes a document from a request
// (handler.NewRequestOptions): from the URL's `query` first, for any method, then from a
// POST body as JSON, as application/graphql or as a form. The guard read only the first
// of the body forms and the URL of a GET, so the other shapes reached the executor
// unmeasured - each of them is here.
var transports = []struct {
	name string
	req  func(doc string) *http.Request
}{
	{"POST, JSON body", func(doc string) *http.Request {
		b, _ := json.Marshal(map[string]string{"query": doc})
		r := httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		return r
	}},
	{"POST, JSON body without a content type", func(doc string) *http.Request {
		b, _ := json.Marshal(map[string]string{"query": doc})
		return httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader(b))
	}},
	{"GET, query in the URL", func(doc string) *http.Request {
		return httptest.NewRequest(http.MethodGet, "/graphql?query="+url.QueryEscape(doc), nil)
	}},
	{"POST, query in the URL and a harmless JSON body", func(doc string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/graphql?query="+url.QueryEscape(doc),
			strings.NewReader(`{"query":"{ posture { criticalPaths } }"}`))
		r.Header.Set("Content-Type", "application/json")
		return r
	}},
	{"PUT, query in the URL", func(doc string) *http.Request {
		return httptest.NewRequest(http.MethodPut, "/graphql?query="+url.QueryEscape(doc), nil)
	}},
	{"POST, application/graphql body", func(doc string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(doc))
		r.Header.Set("Content-Type", "application/graphql")
		return r
	}},
	{"POST, application/graphql body with a charset", func(doc string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(doc))
		r.Header.Set("Content-Type", "application/graphql; charset=utf-8")
		return r
	}},
	{"POST, form body", func(doc string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader("query="+url.QueryEscape(doc)))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}},
}

// Whatever the transport, a document over a budget is refused before it runs. The guard
// read a POST's document from a JSON body alone, so the same document sent in the URL of
// a POST, as application/graphql or as a form was run unmeasured: no depth limit, no field
// budget, and introspection where it is switched off. A 209 KiB request of 9,000 aliases of
// attackPaths, refused as JSON, allocated 242 MiB for each path of the estate sent as
// application/graphql; 16,000 copies of one field cost 2.7 s of validation, which grows
// with the square of their number.
func TestEveryTransportTheHandlerReadsIsGuarded(t *testing.T) {
	documents := []struct {
		name, doc, want string
	}{
		{"too deep", strings.Repeat("{ a ", 40) + strings.Repeat("}", 40), "depth"},
		{"too many fields", "{ posture {" + strings.Repeat(" criticalPaths", maxQuerySelections+1) + " } }", "complexity"},
		{"introspection", "{ __schema { types { name } } }", "introspection"},
	}
	for _, tr := range transports {
		for _, d := range documents {
			t.Run(tr.name+"/"+d.name, func(t *testing.T) {
				reached := false
				h := withQueryGuard(false, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, tr.req(d.doc))
				if reached {
					t.Fatalf("the document reached the executor (status %d)", rec.Code)
				}
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), d.want) {
					t.Errorf("got %d %q, want 400 naming %q", rec.Code, rec.Body.String(), d.want)
				}
			})
		}
	}
}

// What the guard measures is what the handler runs: for every transport, a document within
// budget reaches the handler whole, and the handler reads from the request the very
// document the guard was given - so reading the body to measure it took nothing from the
// handler, and a document cannot be measured in one place and taken from another. A POST
// carrying one document in its URL and another in its body runs the URL's.
func TestTheGuardMeasuresTheDocumentTheHandlerRuns(t *testing.T) {
	const doc = "{ posture { activePaths } }"
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			var ran string
			reached := false
			h := withQueryGuard(false, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				reached = true
				ran = handler.NewRequestOptions(r).Query
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tr.req(doc))
			if !reached {
				t.Fatalf("a document within budget was refused: %d %s", rec.Code, rec.Body.String())
			}
			if ran != doc {
				t.Errorf("the handler read %q, the guard was sent %q", ran, doc)
			}
		})
	}
}

// End to end, through every layer the API puts in front of the executor: aliasing a list
// field thousands of times is refused whichever way the document arrives, and before it
// costs anything - sent as application/graphql it once ran, each alias handing back every
// path the estate has.
func TestAliasesSentAsAGraphQLBodyAreRefusedBeforeTheyRun(t *testing.T) {
	a := seededAPI(t)
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	var doc strings.Builder
	doc.WriteString("query {")
	for i := 0; i < 9000; i++ {
		fmt.Fprintf(&doc, " a%d:attackPaths{...P}", i)
	}
	doc.WriteString(" } fragment P on AttackPath { id score priority nodes { id name } }")

	for _, ct := range []string{"application/json", "application/graphql"} {
		body := doc.String()
		if ct == "application/json" {
			b, _ := json.Marshal(map[string]string{"query": body})
			body = string(b)
		}
		r := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
		r.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		start := time.Now()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "complexity") {
			t.Errorf("%s: got %d after %v (%d bytes of response), want 400 for exceeding the field budget",
				ct, rec.Code, time.Since(start), rec.Body.Len())
		}
	}
}

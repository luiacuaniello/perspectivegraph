package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/graphql-go/graphql"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
)

// guarded is the front of /graphql as Handler builds it, without the playground: the
// transport reads the request, the guard measures what it read.
func guarded(allowIntrospection bool, next http.Handler) http.Handler {
	return withGraphQLTransport(false, withQueryGuard(allowIntrospection, next))
}

// jsonPost is a POST of doc the way every client of this API sends one.
func jsonPost(doc string) *http.Request {
	b, _ := json.Marshal(map[string]string{"query": doc})
	return jsonBody(string(b))
}

// jsonBody is a POST of a raw JSON body, sent as application/json.
func jsonBody(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader([]byte(body)))
	r.Header.Set("Content-Type", "application/json")
	return r
}

// accepted are the shapes the transport reads: a GET with the document in its URL, and a
// POST with a JSON body sent as application/json.
var accepted = []struct {
	name string
	req  func(doc string) *http.Request
}{
	{"POST, JSON body", jsonPost},
	{"POST, JSON body with a UTF-8 charset", func(doc string) *http.Request {
		r := jsonPost(doc)
		r.Header.Set("Content-Type", "Application/JSON; Charset=UTF-8")
		return r
	}},
	{"GET, query in the URL", func(doc string) *http.Request {
		return httptest.NewRequest(http.MethodGet, "/graphql?query="+url.QueryEscape(doc), nil)
	}},
}

// Every other shape graphql-go/handler read - and a few more - is refused before anything
// is read from it, with a status that says why. These are the shapes the guard once missed
// (GHSA-87fv-fm57-qmf6): none of them reaches the guard, let alone the executor, now.
func TestOnlyAGETOrAJSONPOSTIsRead(t *testing.T) {
	const doc = "{ posture { activePaths } }"
	body := func(method, target, contentType, payload string) *http.Request {
		r := httptest.NewRequest(method, target, strings.NewReader(payload))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		return r
	}
	jsonDoc, _ := json.Marshal(map[string]string{"query": doc})
	q := url.QueryEscape(doc)
	cases := []struct {
		name   string
		req    *http.Request
		status int
		says   string
	}{
		{"JSON body without a content type", body("POST", "/graphql", "", string(jsonDoc)), 415, "application/json"},
		{"JSON body as text/plain", body("POST", "/graphql", "text/plain;charset=UTF-8", string(jsonDoc)), 415, "application/json"},
		{"application/graphql body", body("POST", "/graphql", "application/graphql", doc), 415, "application/json"},
		{"application/graphql body with a charset", body("POST", "/graphql", "application/graphql; charset=utf-8", doc), 415, "application/json"},
		{"form body", body("POST", "/graphql", "application/x-www-form-urlencoded", "query="+q), 415, "application/json"},
		{"multipart body", body("POST", "/graphql", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"query\"\r\n\r\n"+doc+"\r\n--x--\r\n"), 415, "application/json"},
		{"JSON body in another charset", body("POST", "/graphql", "application/json; charset=latin1", string(jsonDoc)), 415, "UTF-8"},
		{"POST naming the document in its URL too", body("POST", "/graphql?query="+q, "application/json", `{"query":"{ posture { criticalPaths } }"}`), 400, "URL"},
		{"POST naming it in its URL alone", body("POST", "/graphql?query="+q, "application/json", `{}`), 400, "URL"},
		{"PUT", body("PUT", "/graphql?query="+q, "", ""), 405, "GET and POST"},
		{"DELETE", body("DELETE", "/graphql?query="+q, "", ""), 405, "GET and POST"},
		{"HEAD", body("HEAD", "/graphql?query="+q, "", ""), 405, ""},
		{"GET naming the document twice", body("GET", "/graphql?query="+q+"&query="+url.QueryEscape("{ __schema { types { name } } }"), "", ""), 400, "more than once"},
		{"GET without a document", body("GET", "/graphql", "", ""), 400, "needs a query"},
		{"GET with variables that are not an object", body("GET", "/graphql?query="+q+"&variables="+url.QueryEscape("[1,2]"), "", ""), 400, "variables"},
		{"JSON body without a query", body("POST", "/graphql", "application/json", `{"variables":{}}`), 400, "needs a query"},
		{"JSON body whose query is not a string", body("POST", "/graphql", "application/json", `{"query":{"a":1}}`), 400, "JSON object"},
		{"a batch", body("POST", "/graphql", "application/json", `[{"query":"{ posture { activePaths } }"}]`), 400, "JSON object"},
		{"a body that is not JSON", body("POST", "/graphql", "application/json", `query={ posture { activePaths } }`), 400, "JSON object"},
		{"variables that are a list", body("POST", "/graphql", "application/json", `{"query":"{ posture { activePaths } }","variables":[1]}`), 400, "variables"},
		{"variables in a string that is not an object", body("POST", "/graphql", "application/json", `{"query":"{ posture { activePaths } }","variables":"[1]"}`), 400, "variables"},
		{"a body over the limit", body("POST", "/graphql", "application/json", `{"query":"{ posture { activePaths } }","pad":"`+strings.Repeat("x", maxBodyBytes)+`"}`), 413, "too large"},
		{"a URL over the limit", body("GET", "/graphql?query="+q+"&pad="+strings.Repeat("x", maxBodyBytes), "", ""), 414, "too long"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reached := false
			h := guarded(true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, c.req)
			if reached {
				t.Fatalf("the request reached the executor (status %d)", rec.Code)
			}
			if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.says) {
				t.Errorf("got %d %s, want %d naming %q", rec.Code, rec.Body.String(), c.status, c.says)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("the refusal is sent as %q, not as JSON", ct)
			}
			if c.status == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != "GET, POST" {
				t.Errorf("a 405 without Allow: GET, POST (got %q)", rec.Header().Get("Allow"))
			}
		})
	}
}

// Whatever the transport, a document over a budget is refused before it runs. A 209 KiB
// request of 9,000 aliases of attackPaths, refused as JSON, once allocated 242 MiB for
// each path of the estate sent as application/graphql; 16,000 copies of one field cost
// 2.7 s of validation, which grows with the square of their number.
func TestEveryTransportReadIsGuarded(t *testing.T) {
	documents := []struct {
		name, doc, want string
	}{
		{"too deep", strings.Repeat("{ a ", 40) + strings.Repeat("}", 40), "depth"},
		{"too many fields", "{ posture {" + strings.Repeat(" criticalPaths", maxQuerySelections+1) + " } }", "complexity"},
		{"introspection", "{ __schema { types { name } } }", "introspection"},
	}
	for _, tr := range accepted {
		for _, d := range documents {
			t.Run(tr.name+"/"+d.name, func(t *testing.T) {
				reached := false
				h := guarded(false, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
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

// What the guard measures is what the executor runs: one reading of the request, handed to
// both. For every transport a document within budget reaches the executor as it was sent,
// with its variables and its operation.
func TestTheExecutorRunsTheRequestTheGuardMeasured(t *testing.T) {
	const doc = "query Q($n: Int) { attackPaths(limit: $n) { id } }"
	requests := map[string]*http.Request{
		"POST": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/graphql",
				strings.NewReader(`{"query":"query Q($n: Int) { attackPaths(limit: $n) { id } }","variables":{"n":3},"operationName":"Q","extensions":{"persistedQuery":null}}`))
			r.Header.Set("Content-Type", "application/json")
			return r
		}(),
		"GET": httptest.NewRequest(http.MethodGet, "/graphql?query="+url.QueryEscape(doc)+
			"&variables="+url.QueryEscape(`{"n":3}`)+"&operationName=Q", nil),
	}
	want := graphqlRequest{Query: doc, Variables: map[string]any{"n": float64(3)}, OperationName: "Q"}
	for name, r := range requests {
		t.Run(name, func(t *testing.T) {
			var ran graphqlRequest
			reached := false
			h := guarded(false, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				ran, reached = graphqlRequestFrom(r.Context())
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if !reached {
				t.Fatalf("a document within budget was refused: %d %s", rec.Code, rec.Body.String())
			}
			if !reflect.DeepEqual(ran, want) {
				t.Errorf("the executor was handed %+v, the client sent %+v", ran, want)
			}
		})
	}
}

// Variables arrive as an object, as null, absent - or, from some clients, as a string
// holding the object, which graphql-go/handler took and so is still taken.
func TestVariablesAreReadInEveryFormTheHandlerTook(t *testing.T) {
	cases := map[string]map[string]any{
		`"variables":{"n":2}`:     {"n": float64(2)},
		`"variables":"{\"n\":2}"`: {"n": float64(2)},
		`"variables":null`:        nil,
		`"variables":""`:          nil,
		`"x":0`:                   nil,
	}
	for member, want := range cases {
		t.Run(member, func(t *testing.T) {
			got, err := fromJSON([]byte(`{"query":"{ posture { activePaths } }",` + member + `}`))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !reflect.DeepEqual(got.Variables, want) {
				t.Errorf("variables = %#v, want %#v", got.Variables, want)
			}
		})
	}
}

// The guard cannot be reached without the transport in front of it, and does not wave a
// request through when it is: with nothing read, nothing runs.
func TestTheGuardFailsClosedWithoutATransport(t *testing.T) {
	reached := false
	h := withQueryGuard(true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, jsonPost("{ posture { activePaths } }"))
	if reached || rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d, reached %v: the guard let through a request nobody read", rec.Code, reached)
	}
	rec = httptest.NewRecorder()
	executeGraphQL(mustSchema(t)).ServeHTTP(rec, jsonPost("{ posture { activePaths } }"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("the executor ran a request the transport never read: %d %s", rec.Code, rec.Body.String())
	}
}

func mustSchema(t *testing.T) graphql.Schema {
	t.Helper()
	sc, err := seededAPI(t).Schema()
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// End to end, through every layer the API puts in front of the executor: aliasing a list
// field thousands of times is refused before it costs anything - as JSON by the guard, and
// as application/graphql, which once ran with each alias handing back every path of the
// estate, by the transport before the body is read.
func TestAliasesAreRefusedBeforeTheyRun(t *testing.T) {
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

	for ct, want := range map[string]struct {
		status int
		says   string
	}{
		"application/json":    {http.StatusBadRequest, "complexity"},
		"application/graphql": {http.StatusUnsupportedMediaType, "application/json"},
	} {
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
		if rec.Code != want.status || !strings.Contains(rec.Body.String(), want.says) {
			t.Errorf("%s: got %d after %v (%d bytes of response), want %d naming %q",
				ct, rec.Code, time.Since(start), rec.Body.Len(), want.status, want.says)
		}
	}
}

// A query runs over GET and over POST and comes back as graphql-go/handler wrote it: 200,
// JSON, indented with tabs - clients that compare bodies, or read them by line, see no
// change.
func TestAQueryRunsOverGETAndPOST(t *testing.T) {
	a := seededAPI(t)
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	const doc = "{ posture { nodes } }"
	for name, r := range map[string]*http.Request{
		"POST": jsonPost(doc),
		"GET":  httptest.NewRequest(http.MethodGet, "/graphql?query="+url.QueryEscape(doc), nil),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("%s: Content-Type %q", name, ct)
		}
		if !strings.HasPrefix(rec.Body.String(), "{\n\t\"data\": {\n\t\t\"posture\": {") {
			t.Errorf("%s: the body is not the indented JSON the handler wrote: %q", name, rec.Body.String())
		}
	}
}

// The playground is served to a browser while the API is open, and only then; a client
// asking for JSON, or adding `raw`, gets the API.
func TestThePlaygroundIsServedToABrowserWhileTheAPIIsOpen(t *testing.T) {
	const browser = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	get := func(target, accept string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Header.Set("Accept", accept)
		return r
	}
	page := func(h http.Handler, r *http.Request) bool {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code == http.StatusOK && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") &&
			strings.Contains(rec.Body.String(), `id="graphiql"`)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })

	open := withGraphQLTransport(true, next)
	if !page(open, get("/graphql", browser)) {
		t.Error("an open API did not serve the playground to a browser")
	}
	if !page(open, get("/graphql?query="+url.QueryEscape("{ posture { nodes } }"), browser)) {
		t.Error("a link with a query did not open the playground")
	}
	for name, r := range map[string]*http.Request{
		"Accept: application/json": get("/graphql?query=x", "application/json"),
		"Accept: both":             get("/graphql?query=x", "text/html, application/json"),
		"raw":                      get("/graphql?raw&query=x", browser),
		"POST":                     func() *http.Request { r := jsonPost("x"); r.Header.Set("Accept", browser); return r }(),
	} {
		if page(open, r) {
			t.Errorf("%s: got the playground instead of the API", name)
		}
	}
	if page(withGraphQLTransport(false, next), get("/graphql", browser)) {
		t.Error("a secured API served the playground")
	}

	// And through Handler: once a credential is required, a signed-in browser gets the API.
	a := seededAPI(t)
	a.authn = auth.NewTokenStore("tok:admin")
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	r := get("/graphql", browser)
	r.Header.Set("Authorization", "Bearer tok")
	if page(h, r) {
		t.Error("an API that requires a credential served the playground")
	}
}

// A link to the playground carries its query, and its variables, in the URL. GraphiQL takes
// them as `query` and `variables`, and opens them in the tab that holds them or in a new one
// beside the tabs the browser has saved. Handed over as `defaultQuery`, a link opened the
// saved tabs instead whenever there were any. What GraphiQL does with them is checked in a
// browser; this keeps the page from going back.
func TestAPlaygroundLinkOpensItsQuery(t *testing.T) {
	for _, want := range []string{`query: params.get("query")`, `variables: params.get("variables")`} {
		if !strings.Contains(graphiqlBootCode, want) {
			t.Errorf("the GraphiQL page does not hand GraphiQL %s", want)
		}
	}
	if strings.Contains(graphiqlBootCode, "defaultQuery") {
		t.Error("the GraphiQL page hands a link's query over as defaultQuery, which GraphiQL drops once tabs are saved")
	}
}

// The playground loads its code from a CDN, so the page is only as safe as the files it
// is allowed to run. Each one is pinned to an exact version and carries the hash the
// browser checks it against (Subresource Integrity); the Content-Security-Policy names
// those files and the page's one inline script, by hash, and nothing else; and the page
// sends no Referer, which would hand the CDN the query in its URL.
func TestTheGraphiQLPageChecksEveryFileItLoads(t *testing.T) {
	rec := httptest.NewRecorder()
	serveGraphiQL(rec)
	page, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")

	external := regexp.MustCompile(`<(script|link)\b[^>]*\b(src|href)="([^"]+)"[^>]*>`)
	pinned := regexp.MustCompile(`^https://cdn\.jsdelivr\.net/npm/(@[a-z0-9-]+/)?[a-z0-9.-]+@\d+\.\d+\.\d+/[^@]+$`)
	matches := external.FindAllStringSubmatch(page, -1)
	if len(matches) != 4 {
		t.Fatalf("the page loads %d files, want the 4 it is written for: %q", len(matches), matches)
	}
	for _, m := range matches {
		tag, src := m[0], m[3]
		if !pinned.MatchString(src) {
			t.Errorf("%s is not an exact version on jsDelivr", src)
		}
		if !regexp.MustCompile(`\bintegrity="sha(256|384|512)-[A-Za-z0-9+/]{43,}={0,2}"`).MatchString(tag) {
			t.Errorf("%s has no integrity hash", src)
		}
		if !strings.Contains(tag, `crossorigin="anonymous"`) {
			t.Errorf("%s is loaded without crossorigin=anonymous, so its integrity cannot be checked", src)
		}
		if !strings.Contains(csp, src) {
			t.Errorf("the CSP does not name %s", src)
		}
	}

	inline := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(page, -1)
	if len(inline) != 1 {
		t.Fatalf("the page has %d inline scripts, want 1", len(inline))
	}
	if !strings.Contains(csp, "'"+scriptHash(inline[0][1])+"'") {
		t.Errorf("the CSP does not allow the page's inline script by its hash: %s", csp)
	}
	for _, directive := range []string{"default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("the CSP lacks %q: %s", directive, csp)
		}
	}
	if strings.Contains(csp, "unsafe-eval") || regexp.MustCompile(`script-src[^;]*'unsafe-inline'`).MatchString(csp) {
		t.Errorf("the CSP lets scripts run unchecked: %s", csp)
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(page, `<meta name="referrer" content="no-referrer">`) {
		t.Error("the page would send its URL, query included, to the CDN as a Referer")
	}
}

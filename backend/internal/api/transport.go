package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/graphql-go/graphql"
)

// The GraphQL transport: how a document, its variables and the operation to run are taken
// from an HTTP request.
//
// It used to be graphql-go/handler, which takes the document from the URL's `query` first,
// for any method, then from a POST body read as JSON, as application/graphql or as a form,
// and as JSON again whatever the content type. The guard in front of it read the document
// its own way, and every shape the two read differently reached the executor unmeasured
// (GHSA-87fv-fm57-qmf6). 1.43.2 made the guard read with the handler's function; this
// removes the second reader altogether. The request is read here, once, and the guard and
// the executor both take it from the request's context - neither looks at the URL or the
// body again, so there is no reading of the request they could disagree on.
//
// It takes what the GraphQL-over-HTTP specification asks a server to take: a GET with the
// parameters in the URL, and a POST whose body is a JSON object sent as application/json.
// Anything else is refused with a status that says why, before it is read.

// graphqlRequest is one GraphQL request as the transport read it.
type graphqlRequest struct {
	Query         string
	Variables     map[string]any
	OperationName string
}

type graphqlRequestKey struct{}

// graphqlRequestFrom returns the request withGraphQLTransport read, if it read one.
func graphqlRequestFrom(ctx context.Context) (graphqlRequest, bool) {
	req, ok := ctx.Value(graphqlRequestKey{}).(graphqlRequest)
	return req, ok
}

// transportError is a request the transport refuses, and the status that says why.
type transportError struct {
	status int
	msg    string
}

func (e *transportError) Error() string { return e.msg }

func refuse(status int, msg string) *transportError { return &transportError{status, msg} }

// withGraphQLTransport reads the GraphQL request and hands it on in the context. With
// graphiql set, a browser asking for HTML is served the GraphiQL page instead.
func withGraphQLTransport(graphiql bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if graphiql && wantsGraphiQL(r) {
			serveGraphiQL(w)
			return
		}
		req, err := readGraphQLRequest(w, r)
		if err != nil {
			if err.status == http.StatusMethodNotAllowed {
				w.Header().Set("Allow", "GET, POST")
			}
			writeGraphQLError(w, err.status, err.msg)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), graphqlRequestKey{}, req)))
	})
}

// readGraphQLRequest is the one place a GraphQL request is read from HTTP.
func readGraphQLRequest(w http.ResponseWriter, r *http.Request) (graphqlRequest, *transportError) {
	switch r.Method {
	case http.MethodGet:
		// The document travels in the URL, so it gets the body's budget there: the server
		// takes headers up to 1 MiB, four times what a POST may carry.
		if len(r.URL.RawQuery) > maxBodyBytes {
			return graphqlRequest{}, refuse(http.StatusRequestURITooLong, "the query string is too long")
		}
		params, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return graphqlRequest{}, refuse(http.StatusBadRequest, "the query string cannot be read")
		}
		return fromParameters(params)

	case http.MethodPost:
		// One place for the document. A POST that also names one in its URL is refused
		// rather than read either way: which of the two counts is exactly the question two
		// readers once answered differently.
		if _, inURL := r.URL.Query()["query"]; inURL {
			return graphqlRequest{}, refuse(http.StatusBadRequest, "send the query in the body of a POST, not in its URL")
		}
		if err := requireJSON(r.Header.Get("Content-Type")); err != nil {
			return graphqlRequest{}, err
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				return graphqlRequest{}, refuse(http.StatusRequestEntityTooLarge, "request body too large")
			}
			return graphqlRequest{}, refuse(http.StatusBadRequest, "the request body could not be read")
		}
		return fromJSON(body)

	default:
		return graphqlRequest{}, refuse(http.StatusMethodNotAllowed, "GraphQL is served over GET and POST")
	}
}

// requireJSON accepts application/json, with a UTF-8 charset or none. A body sent without
// a content type, or as text/plain, application/graphql or a form, is refused: those are
// also the types a browser sends cross-site without asking the server first.
func requireJSON(contentType string) *transportError {
	const want = "send the query as a JSON body with Content-Type: application/json"
	if contentType == "" {
		return refuse(http.StatusUnsupportedMediaType, want)
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "application/json" {
		return refuse(http.StatusUnsupportedMediaType, want)
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return refuse(http.StatusUnsupportedMediaType, "a JSON body is UTF-8; charset "+cs+" is not accepted")
	}
	return nil
}

// fromParameters reads a GET's URL. Each parameter may appear once: a document named twice
// is one that two readers could take differently.
func fromParameters(params url.Values) (graphqlRequest, *transportError) {
	for name, values := range params {
		if len(values) > 1 {
			return graphqlRequest{}, refuse(http.StatusBadRequest, "the parameter "+strconv.Quote(name)+" is given more than once")
		}
	}
	req := graphqlRequest{Query: params.Get("query"), OperationName: params.Get("operationName")}
	if req.Query == "" {
		return graphqlRequest{}, refuse(http.StatusBadRequest, "a GraphQL request needs a query")
	}
	if v := params.Get("variables"); v != "" {
		vars, err := variablesFrom(json.RawMessage(v))
		if err != nil {
			return graphqlRequest{}, err
		}
		req.Variables = vars
	}
	return req, nil
}

// fromJSON reads a POST body: an object with a string `query`, optional `variables` and an
// optional string `operationName`. Other members, such as `extensions`, are ignored.
func fromJSON(body []byte) (graphqlRequest, *transportError) {
	var in struct {
		Query         *string         `json:"query"`
		Variables     json.RawMessage `json:"variables"`
		OperationName *string         `json:"operationName"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return graphqlRequest{}, refuse(http.StatusBadRequest, "the body must be one JSON object with a string query")
	}
	if in.Query == nil || *in.Query == "" {
		return graphqlRequest{}, refuse(http.StatusBadRequest, "a GraphQL request needs a query")
	}
	req := graphqlRequest{Query: *in.Query}
	if in.OperationName != nil {
		req.OperationName = *in.OperationName
	}
	vars, err := variablesFrom(in.Variables)
	if err != nil {
		return graphqlRequest{}, err
	}
	req.Variables = vars
	return req, nil
}

// variablesFrom reads `variables`: a JSON object or null. A string holding a JSON object is
// taken too - some clients send it that way, and graphql-go/handler accepted it.
func variablesFrom(raw json.RawMessage) (map[string]any, *transportError) {
	const want = "variables must be a JSON object"
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		if asString == "" {
			return nil, nil
		}
		raw = json.RawMessage(asString)
	}
	var vars map[string]any
	if err := json.Unmarshal(raw, &vars); err != nil || vars == nil {
		return nil, refuse(http.StatusBadRequest, want)
	}
	return vars, nil
}

// executeGraphQL runs the request the transport read and writes the result as JSON, always
// with 200 once the request was read, as graphql-go/handler did: errors in the document or
// in a resolver are in the body's `errors`.
func executeGraphQL(schema graphql.Schema) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, ok := graphqlRequestFrom(r.Context())
		if !ok {
			// Unreachable through Handler, which always reads first. Refused rather than run
			// with nothing, so a wiring mistake shows up as an error and not as a document
			// that skipped the guard.
			writeGraphQLError(w, http.StatusInternalServerError, "the GraphQL request was not read")
			return
		}
		result := graphql.Do(graphql.Params{
			Schema:         schema,
			RequestString:  req.Query,
			VariableValues: req.Variables,
			OperationName:  req.OperationName,
			Context:        r.Context(),
		})
		body, err := json.MarshalIndent(result, "", "\t")
		if err != nil {
			writeGraphQLError(w, http.StatusInternalServerError, "the result could not be encoded")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// writeGraphQLError answers with a GraphQL-shaped error body.
func writeGraphQLError(w http.ResponseWriter, status int, msg string) {
	body, _ := json.Marshal(map[string]any{"errors": []map[string]string{{"message": msg}}})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// ── GraphiQL ─────────────────────────────────────────────────────────────────────────

// wantsGraphiQL reports whether r is a browser asking for the page: a GET that accepts HTML
// and not JSON, without `raw` in its URL - the rule graphql-go/handler served it by.
func wantsGraphiQL(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if _, raw := r.URL.Query()["raw"]; raw {
		return false
	}
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

// The GraphiQL page loads its code from jsDelivr at pinned versions, each file checked
// against its SHA-256 by the browser (Subresource Integrity): a copy changed on the CDN is
// refused, not run. GraphiQL 4.1 is the last line published as a script a page can load
// without a bundler, and it runs on React 18, the last React published that way.
//
// graphql-go/handler's page loaded GraphiQL 0.11.11 and React 15.4.2 from the same CDN with
// no integrity check, so whatever the CDN served ran in the API's origin.
//
// To move a version: change the URL and take the new file's hash from
// https://data.jsdelivr.com/v1/packages/npm/<package>@<version>?structure=flat
// ("hash" is the base64 SHA-256). A wrong hash fails closed - the browser refuses the file
// and the page stays empty - and TestTheGraphiQLPageChecksEveryFileItLoads keeps each file
// pinned and checked.
const (
	graphiqlCSS     = "https://cdn.jsdelivr.net/npm/graphiql@4.1.2/graphiql.min.css"
	graphiqlCSSHash = "sha256-MEh+B2NdMSpj9kexQNN3QKc8UzMrCXW/Sx/phcpuyIU="
	reactJS         = "https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js"
	reactJSHash     = "sha256-2Unxw2h67a3O2shSYYZfKbF80nOZfn9rK/xTsvnUxN0="
	reactDOMJS      = "https://cdn.jsdelivr.net/npm/react-dom@18.3.1/umd/react-dom.production.min.js"
	reactDOMJSHash  = "sha256-NfT5dPSyvNRNpzljNH+JUuNB+DkJ5EmCJ9Tia5j2bw0="
	graphiqlJS      = "https://cdn.jsdelivr.net/npm/graphiql@4.1.2/graphiql.min.js"
	graphiqlJSHash  = "sha256-hnImuor1znlJkD/FOTL3jayfS/xsyNoP04abi8bFJWs="
	// A link's `query` and `variables` are handed to GraphiQL as `query` and `variables`:
	// it opens them in the tab that already holds them, or in a new one beside the tabs the
	// browser has saved. As `defaultQuery` they were dropped whenever tabs were saved.
	graphiqlBootCode = `
const params = new URLSearchParams(window.location.search);
ReactDOM.createRoot(document.getElementById("graphiql")).render(
  React.createElement(GraphiQL, {
    fetcher: GraphiQL.createFetcher({ url: window.location.pathname }),
    query: params.get("query") || undefined,
    variables: params.get("variables") || undefined,
  }),
);
`
)

var graphiqlPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>PerspectiveGraph - GraphiQL</title>
<link rel="stylesheet" href="` + graphiqlCSS + `" integrity="` + graphiqlCSSHash + `" crossorigin="anonymous">
<style>html, body, #graphiql { height: 100%; margin: 0; }</style>
</head>
<body>
<div id="graphiql">Loading GraphiQL…</div>
<script src="` + reactJS + `" integrity="` + reactJSHash + `" crossorigin="anonymous"></script>
<script src="` + reactDOMJS + `" integrity="` + reactDOMJSHash + `" crossorigin="anonymous"></script>
<script src="` + graphiqlJS + `" integrity="` + graphiqlJSHash + `" crossorigin="anonymous"></script>
<script>` + graphiqlBootCode + `</script>
</body>
</html>
`

// graphiqlCSP lets the page run exactly its four files and its own inline script (by
// hash), talk to this API only, and be framed by nothing. Styles may be inline: GraphiQL's
// editor sets them per element.
var graphiqlCSP = "default-src 'none'" +
	"; script-src " + reactJS + " " + reactDOMJS + " " + graphiqlJS + " '" + scriptHash(graphiqlBootCode) + "'" +
	"; style-src " + graphiqlCSS + " 'unsafe-inline'" +
	"; img-src data:; font-src data:; connect-src 'self'" +
	"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// scriptHash is the CSP source for an inline script's text.
func scriptHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// serveGraphiQL writes the page. It reads nothing from the request: the editor takes a
// link's `query` and `variables` from the URL in the browser, and runs them with a POST
// like any other client.
func serveGraphiQL(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", graphiqlCSP)
	// The URL can hold a query; the CDN has no business seeing it.
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, graphiqlPage)
}

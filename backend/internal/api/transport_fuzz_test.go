package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"unicode/utf8"
)

// FuzzReadGraphQLRequest holds the one reader of a GraphQL request to what the transport
// promises, whatever the method, URL, content type and body: a refusal says why, with one of
// the statuses it documents; a request it reads has a query; a GET is read from its URL
// alone and a POST from its body alone; and a request it reads reads the same when sent the
// other way - a GET as the JSON POST that says the same thing, a POST as that GET - so the
// two ways in cannot take one request two ways.
//
// Deep run: go test ./internal/api -run '^$' -fuzz '^FuzzReadGraphQLRequest$' -fuzztime 5m
func FuzzReadGraphQLRequest(f *testing.F) {
	f.Add("GET", "query=%7B__typename%7D", "", []byte(nil))
	f.Add("GET", "query=%7B__typename%7D&variables=%7B%22a%22%3A1%7D&operationName=Q", "text/plain", []byte(`{"query":"{ other }"}`))
	f.Add("GET", "query=a&query=b", "", []byte(nil))
	f.Add("GET", "variables=%22%7B%7D%22&query=x", "", []byte(nil))
	f.Add("GET", "query=%zz", "", []byte(nil))
	f.Add("GET", "query=%FF%FE", "", []byte(nil))
	f.Add("POST", "", "application/json", []byte(`{"query":"{ __typename }","variables":{"a":[1,2.5,"x",null,{"b":true}]},"operationName":"Q"}`))
	f.Add("POST", "variables=%7B%7D&operationName=URL", "application/json; charset=UTF-8", []byte(`{"query":"q","variables":"{\"a\":1}"}`))
	f.Add("POST", "", "application/json; charset=latin1", []byte(`{"query":"q"}`))
	f.Add("POST", "query=q", "application/json", []byte(`{"query":"q"}`))
	f.Add("POST", "", "text/plain", []byte(`{"query":"q"}`))
	f.Add("POST", "", "application/graphql", []byte(`{ __typename }`))
	f.Add("POST", "", "application/json", []byte(`[{"query":"q"}]`))
	f.Add("POST", "", "application/json", []byte(`{"query":"q","variables":[1]}`))
	f.Add("POST", "", "application/json", []byte(`{"query":""}`))
	f.Add("PUT", "", "application/json", []byte(`{"query":"q"}`))

	refusals := map[int]bool{
		http.StatusBadRequest:            true,
		http.StatusMethodNotAllowed:      true,
		http.StatusRequestEntityTooLarge: true,
		http.StatusRequestURITooLong:     true,
		http.StatusUnsupportedMediaType:  true,
	}
	f.Fuzz(func(t *testing.T, method, rawQuery, contentType string, body []byte) {
		got, err := readParts(method, rawQuery, contentType, body)
		if err != nil {
			if !refusals[err.status] || err.msg == "" {
				t.Fatalf("%s ?%q as %q: refused with %d %q", method, rawQuery, contentType, err.status, err.msg)
			}
			return
		}
		if got.Query == "" {
			t.Fatalf("%s ?%q: read with no query", method, rawQuery)
		}

		var other, otherQuery, otherType string
		var otherBody []byte
		switch method {
		case http.MethodGet:
			// From the URL alone: no body or content type changes what a GET says.
			if again, err := readParts(method, rawQuery, "", nil); err != nil || !reflect.DeepEqual(again, got) {
				t.Fatalf("GET ?%q read %+v with a body, and %+v, %v without", rawQuery, got, again, err)
			}
			// JSON carries text alone: a document in a URL that is not UTF-8 has no POST
			// that says the same thing.
			if !utf8.ValidString(got.Query) || !utf8.ValidString(got.OperationName) {
				return
			}
			other, otherType, otherBody = http.MethodPost, "application/json", asJSONBody(t, got)
		case http.MethodPost:
			// From the body alone: what the URL holds besides a query changes nothing.
			if again, err := readParts(method, "", contentType, body); err != nil || !reflect.DeepEqual(again, got) {
				t.Fatalf("POST ?%q read %+v, and %+v, %v without the URL's parameters", rawQuery, got, again, err)
			}
			other, otherQuery = http.MethodGet, asURLQuery(t, got)
			if len(otherQuery) > maxBodyBytes {
				return // past what a URL may carry; the body could
			}
		default:
			t.Fatalf("%s read as a GraphQL request: %+v", method, got)
		}
		again, err := readParts(other, otherQuery, otherType, otherBody)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("%s read %+v; sent as a %s (?%q, body %q) it read %+v, %v",
				method, got, other, otherQuery, otherBody, again, err)
		}
	})
}

// readParts runs readGraphQLRequest on a request built from its parts.
func readParts(method, rawQuery, contentType string, body []byte) (graphqlRequest, *transportError) {
	r := &http.Request{
		Method: method,
		URL:    &url.URL{Path: "/graphql", RawQuery: rawQuery},
		Header: http.Header{},
		Body:   io.NopCloser(bytes.NewReader(body)),
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return readGraphQLRequest(httptest.NewRecorder(), r)
}

// asJSONBody is req as the body of a JSON POST.
func asJSONBody(t *testing.T, req graphqlRequest) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"query": req.Query, "variables": req.Variables, "operationName": req.OperationName})
	if err != nil {
		t.Fatalf("encoding %+v: %v", req, err)
	}
	return b
}

// asURLQuery is req as the query string of a GET.
func asURLQuery(t *testing.T, req graphqlRequest) string {
	t.Helper()
	params := url.Values{"query": {req.Query}}
	if req.OperationName != "" {
		params.Set("operationName", req.OperationName)
	}
	if req.Variables != nil {
		vars, err := json.Marshal(req.Variables)
		if err != nil {
			t.Fatalf("encoding the variables of %+v: %v", req, err)
		}
		params.Set("variables", string(vars))
	}
	return params.Encode()
}

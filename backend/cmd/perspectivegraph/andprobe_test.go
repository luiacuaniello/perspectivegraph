package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// andprobe reads every edge into a node on a critical path. The graph query is capped, so
// it asks for the routes' neighbourhood - graph(around:) - rather than the whole graph,
// which on a real estate would come back cut at the cap and miss edges silently.
func TestAndProbeAsksForTheRoutesNeighbourhood(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		q, _ := body["query"].(string)
		switch {
		case strings.Contains(q, "attackPaths"):
			_, _ = io.WriteString(w, `{"data":{"attackPaths":[{"nodes":[{"id":"lb","name":"edge","label":"LoadBalancer"},{"id":"svc","name":"payments","label":"Container"}]}]}}`)
		default:
			_, _ = io.WriteString(w, `{"data":{"graph":{"total":3,"nodes":[{"id":"lb"},{"id":"svc"},{"id":"cve"}],`+
				`"edges":[{"type":"EXPOSES","from":"lb","to":"svc"},{"type":"AFFECTS","from":"cve","to":"svc"}]}}}`)
		}
	}))
	defer srv.Close()

	if err := runAndProbe([]string{"--api", srv.URL}); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 {
		t.Fatalf("andprobe sent %d queries, want the paths and then the graph", len(bodies))
	}
	q, _ := bodies[1]["query"].(string)
	if !strings.Contains(q, "graph(around: $around)") {
		t.Fatalf("andprobe asked for the graph without around: %s", q)
	}
	vars, _ := bodies[1]["variables"].(map[string]any)
	if got := vars["around"]; !reflect.DeepEqual(got, []any{"lb", "svc"}) {
		t.Fatalf("around = %v, want the routes' nodes", got)
	}

	// --all-nodes explores the whole topology: the graph itself, as far as the cap goes.
	bodies = nil
	if err := runAndProbe([]string{"--api", srv.URL, "--all-nodes"}); err != nil {
		t.Fatal(err)
	}
	if q, _ := bodies[1]["query"].(string); strings.Contains(q, "around") {
		t.Fatalf("--all-nodes asked for a neighbourhood: %s", q)
	}
}

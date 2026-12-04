package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/andprobe"
	"github.com/luiacuaniello/perspectivegraph/internal/api"
)

// runAndProbe is the #6 (Bayesian Attack Graph) DECISION tool: does your environment
// actually have attack steps with AND semantics (a compromise requiring several
// distinct prerequisites at once), or is it pure OR-reachability (which the Monte
// Carlo already models)? It scans the live graph and counts, on critical paths, the
// nodes whose incoming edges span >= 2 distinct prerequisite categories (network /
// vulnerability / identity / escape) - the places where the current OR assumption
// MIGHT be wrong and a BAG could add signal.
//
//	perspectivegraph andprobe --api http://localhost:8080
//
// HONESTY: this is an *upper-bound heuristic*. A pure attack graph cannot tell AND
// from OR structurally - that is precisely what a BAG adds - so many flagged nodes
// are really OR (multiple independent entry points). The number bounds the question
// and names the candidates; the GROUND TRUTH is your real `refuted` verdicts: a
// refuted path that in reality needed an extra, missing precondition is a confirmed
// AND node. Use this to decide whether #6 is worth building, not as proof it is.
func runAndProbe(args []string) error {
	fs := flag.NewFlagSet("andprobe", flag.ContinueOnError)
	apiURL := fs.String("api", "http://localhost:8080", "API base URL")
	token := fs.String("token", os.Getenv("API_TOKEN"), "bearer token, if API auth is on")
	top := fs.Int("top", 10, "how many candidate nodes to list")
	allNodes := fs.Bool("all-nodes", false, "analyze every graph node (topology exploration), not just critical-path nodes (the #6 decision)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 30 * time.Second}
	var paths struct {
		AttackPaths []struct {
			Nodes []probeNode `json:"nodes"`
		} `json:"attackPaths"`
	}
	if err := probeQuery(client, *apiURL, *token, `{ attackPaths { nodes { id name label } } }`, nil, &paths); err != nil {
		return err
	}
	if !*allNodes && len(paths.AttackPaths) == 0 {
		return fmt.Errorf("no attack paths surfaced yet (seed the graph, or use --all-nodes to inspect the whole topology)")
	}

	// The edges to read: every edge into a node on a critical path, which graph(around:)
	// returns with the routes' nodes and their neighbours - or, with --all-nodes, the whole
	// graph, as much of it as one query returns.
	query, vars := `{ graph { edges { type from to } nodes { id name label } total } }`, map[string]any(nil)
	if !*allNodes {
		var around []string
		for _, p := range paths.AttackPaths {
			for _, n := range p.Nodes {
				around = append(around, n.ID)
			}
		}
		query = `query($around: [String!]) { graph(around: $around) { edges { type from to } nodes { id name label } total } }`
		vars = map[string]any{"around": around}
	}
	var g struct {
		Graph struct {
			Edges []struct {
				Type, From, To string
			} `json:"edges"`
			Nodes []probeNode `json:"nodes"`
			Total int         `json:"total"`
		} `json:"graph"`
	}
	if err := probeQuery(client, *apiURL, *token, query, vars, &g); err != nil {
		return err
	}
	if len(g.Graph.Nodes) >= api.MaxGraphNodes {
		fmt.Printf("andprobe: the graph query stopped at %d of %d nodes, so some incoming edges are missing "+
			"and the counts below are a lower bound\n", len(g.Graph.Nodes), g.Graph.Total)
	}

	info := map[string]probeNode{}
	for _, n := range g.Graph.Nodes {
		info[n.ID] = n
	}
	// Incoming prerequisite categories per node (from the whole graph), plus the raw
	// edge types feeding it (for display).
	cats := map[string]map[string]bool{}
	etypes := map[string]map[string]bool{}
	for _, e := range g.Graph.Edges {
		c := edgeCategory[e.Type]
		if c == "" {
			continue
		}
		if cats[e.To] == nil {
			cats[e.To] = map[string]bool{}
			etypes[e.To] = map[string]bool{}
		}
		cats[e.To][c] = true
		etypes[e.To][e.Type] = true
	}

	// The node set to judge: every graph node (--all-nodes, topology exploration) or
	// just the nodes reached after a seed on a critical path (the #6 decision).
	targets := map[string]bool{}
	if *allNodes {
		for _, n := range g.Graph.Nodes {
			targets[n.ID] = true
		}
	} else {
		for _, p := range paths.AttackPaths {
			for i := 1; i < len(p.Nodes); i++ {
				targets[p.Nodes[i].ID] = true
			}
		}
	}

	pathsThrough := 0
	for _, p := range paths.AttackPaths {
		for i := 1; i < len(p.Nodes); i++ {
			if len(cats[p.Nodes[i].ID]) >= 2 {
				pathsThrough++
				break
			}
		}
	}

	var candidates []string
	for id := range targets {
		if len(cats[id]) >= 2 {
			candidates = append(candidates, id)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if len(cats[candidates[i]]) != len(cats[candidates[j]]) {
			return len(cats[candidates[i]]) > len(cats[candidates[j]])
		}
		return info[candidates[i]].Name < info[candidates[j]].Name
	})

	nPaths := len(paths.AttackPaths)
	frac := 0.0
	if nPaths > 0 {
		frac = float64(pathsThrough) / float64(nPaths)
	}
	scope := "critical-path"
	if *allNodes {
		scope = "all-graph"
	}

	fmt.Printf("andprobe [%s]: %d nodes analyzed (%d critical paths in the graph)\n", scope, len(targets), nPaths)
	fmt.Printf("  AND-candidate nodes (>=2 distinct incoming prerequisite categories): %d\n", len(candidates))
	if !*allNodes {
		fmt.Printf("  critical paths through an AND candidate: %d/%d (%.0f%%)\n", pathsThrough, nPaths, frac*100)
		fmt.Printf("  verdict: %s\n", andprobe.Verdict(frac, len(candidates)))
	}
	if len(candidates) > 0 {
		fmt.Printf("  --- top candidates (a human/verdict must confirm each is really AND, not just multiple OR entry points) ---\n")
		for i, id := range candidates {
			if i >= *top {
				break
			}
			fmt.Printf("    %-34s [%s]  needs: %s  (edges: %s)\n",
				trunc(info[id].Name, 34), info[id].Label, joinSet(cats[id]), joinSet(etypes[id]))
		}
	}
	fmt.Printf("  NOTE: upper-bound heuristic - a pure graph can't tell AND from OR. Confirm with real\n")
	fmt.Printf("        `refuted` verdicts: a path refuted because a precondition was missing = a true AND node.\n")
	return nil
}

type probeNode struct {
	ID, Name, Label string
}

// probeQuery posts a GraphQL query and decodes its data into out.
func probeQuery(client *http.Client, api, token, query string, vars map[string]any, out any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	st, rb, err := apiRequest(client, http.MethodPost, api+"/graphql", token, body)
	if err != nil {
		return err
	}
	if st >= 300 {
		return fmt.Errorf("graphql returned %d: %s", st, string(rb))
	}
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rb, &resp); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("graphql: %s", resp.Errors[0].Message)
	}
	return json.Unmarshal(resp.Data, out)
}

// edgeCategory maps an edge type to the kind of attacker prerequisite it represents.
// A node fed by >= 2 distinct categories is a place where "reachable via OR" might
// really be "requires all of these (AND)".
var edgeCategory = map[string]string{
	"HOSTS": "network", "CONNECTS_TO": "network", "EXPOSES": "network", "ROUTES_TO": "network",
	"DEPENDS_ON": "vulnerability", "COMPILED_INTO": "vulnerability", "BUILT_FROM": "vulnerability",
	"AFFECTS": "vulnerability", "EXPLOITS": "vulnerability",
	"ASSUMES": "identity", "HAS_PERMISSION": "identity", "CAN_ESCALATE_TO": "identity", "AUTHENTICATES": "identity",
	"ESCAPES_TO": "escape",
}

func joinSet(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// Package graphcopy carries a tenant's graph from the Apache AGE store into plain tables
// (docs/adr/0001-graph-storage.md): what `perspectivegraph copy-graph` runs.
//
// The AGE graph is read whole under its write lock and never written. The copy goes into an
// empty graph in one transaction, and is read back and compared with what was read before
// that transaction commits, so it either lands whole and checked or not at all.
package graphcopy

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Source is a graph that can be read whole at one moment: the AGE store.
type Source interface {
	Dump(ctx context.Context, fn func(graph.Dump) error) error
}

// Target is a graph that can be filled whole and checked before it commits: the
// plain-table store.
type Target interface {
	Load(ctx context.Context, d graph.Dump, check func(graph.Dump) error, commit bool) error
}

// Result is what a copy carried, or with Committed false would have carried.
type Result struct {
	Nodes, Edges, Parked, Origins int
	// MergedNodes counts the vertices AGE kept besides a node's first, one for each other
	// label it was written under; one row now stands for all of them. MergedEdges counts
	// the edges that, hanging off those vertices, were there twice.
	MergedNodes, MergedEdges int
	// Dropped counts what lies outside the ontology, or hangs off a node that does: the
	// write path drops it too (graph.ApplyEvent).
	Dropped int
	// Legacy is set when the AGE graph kept no provenance, and every element was given the
	// origin nobody recorded, as the AGE store gives it on its next write.
	Legacy bool
	// Version is the copy's graph version: past the AGE graph's.
	Version   int64
	Committed bool
}

// Copy reads from whole and loads it into to, which must hold nothing yet. With commit false
// everything is done and checked, and then rolled back.
func Copy(ctx context.Context, from Source, to Target, commit bool) (Result, error) {
	var res Result
	err := from.Dump(ctx, func(d graph.Dump) error {
		want, r := normalize(d, time.Now())
		res = r
		return to.Load(ctx, want, func(got graph.Dump) error {
			if err := compare(want, got); err != nil {
				return fmt.Errorf("the copy does not match the AGE graph, nothing was written: %w", err)
			}
			res.Version = got.Version
			return nil
		}, commit)
	})
	if err != nil {
		return Result{}, err
	}
	res.Committed = commit
	return res, nil
}

// normalize turns an AGE dump into the graph the plain-table store keeps.
//
// AGE keeps a vertex per label, so a node written again under another label is two
// vertices with one id; the tables keep one row per id, as the in-memory store keeps one
// node. Its copies are merged as successive writes of one node merge (graph.MergeProps),
// oldest first: the newest label and name win, and every property any copy had stays. Edges
// are not merged but replaced, as the Store contract replaces them: of an edge's copies the
// newest stated one stands, or the newest guess if none is stated (graph.Supersedes), with
// the newest last_seen of them all.
func normalize(d graph.Dump, now time.Time) (graph.Dump, Result) {
	var r Result
	out := graph.Dump{Version: d.Version, RemovalEpoch: d.RemovalEpoch, Provenance: true}

	byID := map[string][]ontology.Node{}
	for _, n := range d.Nodes {
		if !ontology.IsValidLabel(n.Label) {
			r.Dropped++
			continue
		}
		byID[n.ID] = append(byID[n.ID], n)
	}
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		copies := byID[id]
		slices.SortStableFunc(copies, func(a, b ontology.Node) int {
			return cmp.Or(cmp.Compare(stamp(a.Properties), stamp(b.Properties)), cmp.Compare(a.Label, b.Label))
		})
		n := copies[0]
		for _, c := range copies[1:] {
			n.Label = c.Label
			if c.Name != "" {
				n.Name = c.Name
			}
			n.Properties = graph.MergeProps(n.Properties, c.Properties)
		}
		r.MergedNodes += len(copies) - 1
		out.Nodes = append(out.Nodes, n)
	}

	type key struct{ src, typ, dst string }
	byKey := map[key][]ontology.Edge{}
	for _, e := range d.Edges {
		if !ontology.IsValidEdgeType(e.Type) || byID[e.From] == nil || byID[e.To] == nil {
			r.Dropped++
			continue
		}
		k := key{e.From, string(e.Type), e.To}
		byKey[k] = append(byKey[k], e)
	}
	keys := slices.SortedFunc(maps.Keys(byKey), func(a, b key) int {
		return cmp.Or(strings.Compare(a.src, b.src), strings.Compare(a.typ, b.typ), strings.Compare(a.dst, b.dst))
	})
	for _, k := range keys {
		copies := byKey[k]
		slices.SortStableFunc(copies, func(a, b ontology.Edge) int {
			return cmp.Compare(stamp(a.Properties), stamp(b.Properties))
		})
		won := copies[0]
		for _, c := range copies[1:] {
			if graph.Supersedes(c, won) {
				won = c
			}
		}
		if last := copies[len(copies)-1]; stamp(last.Properties) > stamp(won.Properties) {
			p := maps.Clone(won.Properties)
			if p == nil {
				p = map[string]any{}
			}
			p[ontology.PropLastSeen] = last.Properties[ontology.PropLastSeen]
			won.Properties = p
		}
		r.MergedEdges += len(copies) - 1
		out.Edges = append(out.Edges, won)
	}

	for _, pe := range d.Parked {
		if !ontology.IsValidEdgeType(pe.Edge.Type) {
			r.Dropped++
			continue
		}
		out.Parked = append(out.Parked, pe)
	}

	out.Origins = d.Origins
	if !d.Provenance {
		// The AGE store gives every element it holds this origin the first time it keeps
		// provenance (prepareProvenance there). Without it, the first complete source to
		// assert an element would look like its only one, and could sweep away what another
		// feed still reports.
		r.Legacy = true
		seen := now.UTC().Truncate(time.Microsecond)
		for _, n := range out.Nodes {
			out.Origins = append(out.Origins, graph.OriginRecord{Kind: "n", A: n.ID, Seen: seen})
		}
		for _, e := range out.Edges {
			out.Origins = append(out.Origins, graph.OriginRecord{Kind: "e", A: string(e.Type), B: e.From, C: e.To, Seen: seen})
		}
		for _, pe := range out.Parked {
			out.Origins = append(out.Origins, graph.OriginRecord{Kind: "e", A: string(pe.Edge.Type), B: pe.Edge.From, C: pe.Edge.To, Seen: seen})
		}
	}

	r.Nodes, r.Edges, r.Parked, r.Origins = len(out.Nodes), len(out.Edges), len(out.Parked), len(out.Origins)
	return out, r
}

// stamp is an element's last_seen, or -1 when it has none: an unstamped copy is the oldest.
func stamp(props map[string]any) int64 {
	if ls, ok := graph.LastSeen(props); ok {
		return ls
	}
	return -1
}

// compare reports how got differs from want, naming the first few differences.
func compare(want, got graph.Dump) error {
	var diffs []string
	diff := func(format string, args ...any) {
		if len(diffs) < 5 {
			diffs = append(diffs, fmt.Sprintf(format, args...))
		}
	}
	compareSets("node", canonNodes(want.Nodes), canonNodes(got.Nodes), diff)
	compareSets("edge", canonEdges(want.Edges), canonEdges(got.Edges), diff)
	compareSets("parked edge", canonParked(want.Parked), canonParked(got.Parked), diff)
	compareSets("origin", canonOrigins(want.Origins), canonOrigins(got.Origins), diff)
	if got.Version <= want.Version {
		diff("version %d, want one past %d", got.Version, want.Version)
	}
	if got.RemovalEpoch <= want.RemovalEpoch {
		diff("removal epoch %d, want one past %d", got.RemovalEpoch, want.RemovalEpoch)
	}
	if len(diffs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(diffs, "; "))
}

func compareSets(what string, want, got map[string]string, diff func(string, ...any)) {
	if len(want) != len(got) {
		diff("%d %ss, want %d", len(got), what, len(want))
	}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if g, ok := got[k]; !ok {
			diff("%s %s is missing", what, k)
		} else if g != want[k] {
			diff("%s %s is %s, want %s", what, k, g, want[k])
		}
	}
	for _, k := range slices.Sorted(maps.Keys(got)) {
		if _, ok := want[k]; !ok {
			diff("%s %s was not in the AGE graph", what, k)
		}
	}
}

// canon writes a value as JSON after a round trip through it, so that the same number reads
// the same whichever type a store gave it back as - an int64, a float64, a json.Number.
func canon(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("unencodable: %v", err)
	}
	var back any
	if err := json.Unmarshal(raw, &back); err != nil {
		return fmt.Sprintf("undecodable: %v", err)
	}
	raw, _ = json.Marshal(back) // decoded JSON always encodes
	return string(raw)
}

// props is a property map with last_seen apart, both canonical. A nil map and an empty one
// are the same map.
func props(m map[string]any) string {
	rest := map[string]any{}
	for k, v := range m {
		if k != ontology.PropLastSeen {
			rest[k] = v
		}
	}
	return canon(rest) + " last_seen=" + strings.TrimSpace(canon(m[ontology.PropLastSeen]))
}

func canonNodes(nodes []ontology.Node) map[string]string {
	out := make(map[string]string, len(nodes))
	for _, n := range nodes {
		out[canon(n.ID)] = fmt.Sprintf("%s %s %s", n.Label, canon(n.Name), props(n.Properties))
	}
	return out
}

func edgeName(e ontology.Edge) string {
	return canon(e.From) + "-" + string(e.Type) + "->" + canon(e.To)
}

func canonEdges(edges []ontology.Edge) map[string]string {
	out := make(map[string]string, len(edges))
	for _, e := range edges {
		out[edgeName(e)] = fmt.Sprintf("p=%v %s", e.ExploitProbability, props(e.Properties))
	}
	return out
}

func canonParked(parked []graph.ParkedEdge) map[string]string {
	out := make(map[string]string, len(parked))
	for _, pe := range parked {
		out[edgeName(pe.Edge)] = fmt.Sprintf("p=%v %s parked %s", pe.Edge.ExploitProbability,
			canon(pe.Edge.Properties), pe.ParkedAt.UTC().Format(time.RFC3339Nano))
	}
	return out
}

func canonOrigins(origins []graph.OriginRecord) map[string]string {
	out := make(map[string]string, len(origins))
	for _, o := range origins {
		k := canon([]string{o.Kind, o.A, o.B, o.C, o.Source, o.Scope})
		out[k] = o.Seen.UTC().Format(time.RFC3339Nano)
	}
	return out
}

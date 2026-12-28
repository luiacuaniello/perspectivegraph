package normalization

import (
	"context"
	"fmt"
	"math"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// storedCVEs reads these CVEs from the graph, by id. One that is not there is left out.
func storedCVEs(ctx context.Context, store graph.Store, ids []string) (map[string]ontology.Node, error) {
	out := map[string]ontology.Node{}
	reader, ok := graph.As[graph.NodeReader](store)
	if len(ids) == 0 || !ok {
		return out, nil
	}
	nodes, err := reader.NodesByID(ctx, ontology.LabelCVE, ids)
	if err != nil {
		return nil, fmt.Errorf("read the CVEs the graph knows: %w", err)
	}
	for _, n := range nodes {
		out[n.ID] = n
	}
	return out, nil
}

// stampIntel puts on a CVE's properties what the feeds that were read say of it. "Not in
// KEV" is written, for it may have been. No EPSS score is not: it would read as a measured
// probability of nothing.
func stampIntel(props map[string]any, in threatintel.Intel) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	if in.KEVRead {
		props[ontology.PropKEV] = in.KEV
	}
	if in.EPSSRead && in.EPSS > 0 {
		props[ontology.PropEPSS] = in.EPSS
		props[ontology.PropEPSSPercentile] = in.Percentile
	}
	return props
}

// orStored completes what the feeds say of a CVE with what the graph holds from the last
// time they were read, for a feed that could not be read now.
func orStored(in threatintel.Intel, stored ontology.Node) threatintel.Intel {
	if !in.KEVRead {
		in.KEV = stored.Bool(ontology.PropKEV)
	}
	if !in.EPSSRead {
		in.EPSS, _ = stored.Properties[ontology.PropEPSS].(float64)
		in.Percentile, _ = stored.Properties[ontology.PropEPSSPercentile].(float64)
	}
	return in
}

// weighByIntel gives an edge into a CVE the weight its intel makes, and records that the
// weight rests on it (kev/epss) and not on a severity guess, so that the score can show its
// provenance. With no such evidence the weight stays, and a basis left from when there was
// is taken off: a store may merge an edge's properties with the ones it has.
func weighByIntel(e *ontology.Edge, in threatintel.Intel) {
	if e.Properties == nil {
		e.Properties = map[string]any{}
	}
	if basis := in.Basis(); basis != "" {
		e.ExploitProbability = in.EdgeProbability(e.ExploitProbability)
		e.Properties[ontology.PropWeightBasis] = basis
	} else if _, own := e.Properties[ontology.PropWeightBasis]; !own {
		e.Properties[ontology.PropWeightBasis] = nil
	}
}

// RefreshIntel looks up again every CVE in a tenant's graph, and writes back what changed:
// the CVE's properties, and the weight of the edges into it. Otherwise a CVE that enters
// KEV stays as it was until something that has it is scanned again.
//
// It reports how many nodes and edges changed, and whether the feeds could be read: what a
// feed that could not be would have said is left as it is.
func (n *Normalizer) RefreshIntel(ctx context.Context, tenant string) (changed int, read bool, err error) {
	store, err := n.manager.For(ctx, tenant)
	if err != nil {
		return 0, false, err
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		return 0, false, err
	}
	var names []string
	cves := map[string]ontology.Node{}
	for _, node := range snap.Nodes {
		if node.Label == ontology.LabelCVE && node.Name != "" {
			names = append(names, node.Name)
			cves[node.ID] = node
		}
	}
	intel := n.intel.Scores(ctx, names)

	read = true
	var nodes []ontology.Node
	for id, node := range cves {
		in := intel[node.Name]
		read = read && in.KEVRead && in.EPSSRead
		if props := correction(node, in); len(props) > 0 {
			nodes = append(nodes, ontology.Node{ID: id, Label: node.Label, Properties: props})
		}
	}
	var edges []ontology.Edge
	for _, e := range snap.Edges {
		node, ok := cves[e.To]
		if !ok || e.Type != ontology.EdgeAffects {
			continue
		}
		in := orStored(intel[node.Name], node)
		was, _ := e.Properties[ontology.PropWeightBasis].(string)
		p, basis := in.EdgeProbability(e.ExploitProbability), in.Basis()
		if basis == "" {
			if was != "kev" && was != "epss" {
				continue // no feed ever weighed it
			}
			severity, of := e.Properties[ontology.PropSeverity].(string) // of the package at its other end
			if !of {
				severity, _ = node.Properties[ontology.PropSeverity].(string)
			}
			p = ingestion.SeverityProbability(severity) // what a scan would give it now
		}
		if basis == was && same(p, e.ExploitProbability) {
			continue
		}
		e.ExploitProbability, e.Properties = p, map[string]any{ontology.PropWeightBasis: nil}
		if basis != "" {
			e.Properties[ontology.PropWeightBasis] = basis
		}
		edges = append(edges, e)
	}
	if len(nodes)+len(edges) == 0 {
		return 0, read, nil
	}
	changed, err = store.Amend(ctx, nodes, edges)
	return changed, read, err
}

// correction is the properties of a CVE that are no longer what the feeds say, and what
// they say now. A feed that was not read corrects nothing.
func correction(node ontology.Node, in threatintel.Intel) map[string]any {
	out := map[string]any{}
	if in.KEVRead && in.KEV != node.Bool(ontology.PropKEV) {
		out[ontology.PropKEV] = in.KEV
	}
	if !in.EPSSRead {
		return out
	}
	for k, v := range map[string]float64{ontology.PropEPSS: in.EPSS, ontology.PropEPSSPercentile: in.Percentile} {
		stored, has := node.Properties[k].(float64)
		if in.EPSS > 0 && !(has && same(stored, v)) {
			out[k] = v
		} else if in.EPSS <= 0 && has {
			out[k] = nil // no longer scored
		}
	}
	return out
}

// same compares two numbers with room for how a store rounds them.
func same(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

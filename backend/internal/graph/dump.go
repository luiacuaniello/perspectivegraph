package graph

import (
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Dump is the whole of a graph as a store keeps it, read at one moment: its nodes and edges,
// the edges parked for an endpoint, who asserted what, and its version and removal epoch.
// It is what `perspectivegraph copy-graph` carries from the Apache AGE store to the
// plain-table one.
type Dump struct {
	Nodes  []ontology.Node
	Edges  []ontology.Edge
	Parked []ParkedEdge
	// Origins is the graph's provenance (OriginWriter), row by row. Provenance says false
	// for a graph that never kept any - one written only before provenance existed - whose
	// elements all count as asserted by a source nobody recorded.
	Origins      []OriginRecord
	Provenance   bool
	Version      int64
	RemovalEpoch int64
}

// ParkedEdge is an edge waiting for an endpoint (EdgeParker), and when it was parked:
// PendingEdgeTTL counts from then.
type ParkedEdge struct {
	Edge     ontology.Edge
	ParkedAt time.Time
}

// OriginRecord is one row of a graph's provenance: an element - a node (Kind "n", A its
// id) or an edge (Kind "e", A its type, B and C its ends) - and one origin that asserted it.
// Kind "c" is a claim: A the id of the node, B the key of the property (ClaimKeys). Kind "s"
// is no element: Seen is when the last snapshot applied to Scope was taken.
type OriginRecord struct {
	Kind, A, B, C string
	Source, Scope string
	Seen          time.Time
}

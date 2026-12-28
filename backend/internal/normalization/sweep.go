package normalization

import (
	"context"
	"log/slog"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// Sweep applies the omissions of a complete snapshot, once every message of the ingest
// that carried it has reached the graph: whatever source asserted in scope before taken
// and did not assert again is retracted, and an element nobody asserts any more leaves
// the graph (graph.Sweeper). The broker calls it; it is the only way the engine forgets
// an asset before staleness pruning would.
func (n *Normalizer) Sweep(ctx context.Context, tenant, source, scope string, taken time.Time) error {
	store, err := n.manager.For(ctx, tenant)
	if err != nil {
		return err
	}
	former := formerImageScope(scope)
	scope = CanonicalScope(scope) // as Handle recorded it
	stats, err := store.Sweep(ctx, source, scope, taken)
	if err == nil && former != "" {
		// Nothing is recorded under this name any more. What was goes with the first scan
		// after the upgrade: by default nothing else would ever take it away.
		var old graph.SweepStats
		old, err = store.Sweep(ctx, source, former, taken)
		stats.Nodes, stats.Edges, stats.Parked = stats.Nodes+old.Nodes, stats.Edges+old.Edges, stats.Parked+old.Parked
		stats.Claims += old.Claims
	}
	if err != nil {
		metrics.GraphSweeps.WithLabelValues(source, "error").Inc()
		return err
	}
	metrics.GraphSweeps.WithLabelValues(source, "ok").Inc()
	metrics.GraphSwept.WithLabelValues("node").Add(float64(stats.Nodes))
	metrics.GraphSwept.WithLabelValues("edge").Add(float64(stats.Edges))
	metrics.GraphSwept.WithLabelValues("parked").Add(float64(stats.Parked))
	metrics.GraphSwept.WithLabelValues("claim").Add(float64(stats.Claims))
	if stats.Removed() {
		slog.Info("complete snapshot applied: retracted what the source no longer lists",
			"tenant", tenant, "source", source, "scope", scope,
			"nodes", stats.Nodes, "edges", stats.Edges, "parked", stats.Parked, "claims", stats.Claims)
	}
	return nil
}

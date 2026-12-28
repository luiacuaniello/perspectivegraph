package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
)

// intelRetry is how soon a tenant's CVEs are looked up again after a pass in which a feed
// could not be read. A pass reads the whole graph, so it is not much sooner.
const intelRetry = time.Hour

// refreshIntel keeps what the graphs say of their CVEs as the exploit feeds say it, for as
// long as ctx lives. An event is enriched when it arrives, and never again: a CVE added to
// KEV the day after a scan stayed unexploited here until the next scan. A tenant's pass
// runs on the replica that acts for it (holds), as often as the feeds are read anew, and
// uses the answers the events of the last hours already asked for.
func refreshIntel(ctx context.Context, n *normalization.Normalizer, manager *graph.Manager, holds func(context.Context, string) bool) {
	// It looks every few minutes, so a tenant taken over is not left a whole period. The
	// first look is not at once: a process that restarts again and again does not ask the
	// feeds about every CVE each time.
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	next := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			intelRound(ctx, n, manager, holds, next)
		}
	}
}

// intelRound refreshes each tenant this replica holds and whose time has come, and notes in
// next when it comes again. The period starts when the pass ends: by then what the feeds
// answered during it is out of date, and they are asked again.
func intelRound(ctx context.Context, n *normalization.Normalizer, manager *graph.Manager, holds func(context.Context, string) bool, next map[string]time.Time) {
	for _, tenant := range manager.Tenants() {
		if time.Now().Before(next[tenant]) || !holds(ctx, tenant) {
			continue
		}
		changed, read, err := n.RefreshIntel(ctx, tenant)
		wait := threatintel.TTL
		if err != nil || !read {
			wait = intelRetry
		}
		next[tenant] = time.Now().Add(wait)
		if err != nil {
			slog.Warn("threat intel: the graph's CVEs could not be refreshed", "tenant", tenant, "err", err, "retry_after", wait)
		} else if changed > 0 {
			slog.Info("threat intel: the feeds changed what is known of the graph's CVEs", "tenant", tenant, "nodes_and_edges", changed)
		}
	}
}

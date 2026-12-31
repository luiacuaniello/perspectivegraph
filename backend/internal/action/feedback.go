// Package action is the feedback layer. It consumes critical attack paths and
// turns them into something actionable: a line in the log, a comment on the GitHub
// pull request or GitLab merge request that opened one, a commit status on GitHub,
// and, when somebody asks for it, a pull request with the generated fix.
// repoguard.go decides which repositories any of it may write to.
package action

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	remediationpkg "github.com/luiacuaniello/perspectivegraph/internal/remediation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// MultiSink fans a single analysis result out to several sinks (e.g. console
// logging + GitHub PR comments).
type MultiSink []analyzer.Sink

func (m MultiSink) OnCriticalPaths(ctx context.Context, tenant string, paths []analyzer.AttackPath) {
	for _, s := range m {
		s.OnCriticalPaths(ctx, tenant, paths)
	}
}

// WhileHeld lets the sinks that tell a forge ask, before each thing they say, whether this
// replica still acts for the tenant: what waits for the forge can outlast that.
func (m MultiSink) WhileHeld(held func(ctx context.Context, tenant string) bool) {
	for _, s := range m {
		if d, ok := s.(interface {
			whileHeld(func(ctx context.Context, tenant string) bool)
		}); ok {
			d.whileHeld(held)
		}
	}
}

// ConsoleSink renders critical paths to the log. It satisfies analyzer.Sink.
type ConsoleSink struct {
	// Draw prints a drawing of each path under its line, for a person at a terminal. It is
	// not JSON, so it has no place in a log a pipeline reads.
	Draw bool
}

func (c ConsoleSink) OnCriticalPaths(ctx context.Context, _ string, paths []analyzer.AttackPath) {
	// The drawing belongs to the line, and goes with it where the log level leaves it out.
	draw := c.Draw && slog.Default().Enabled(ctx, slog.LevelWarn)
	for _, p := range paths {
		slog.Warn("critical attack path detected",
			"id", p.ID,
			"score", fmt.Sprintf("%.2f", p.Score),
			"source", p.Source().Name,
			"target", p.Target().Name,
			"hops", len(p.Steps),
		)
		if draw {
			fmt.Print(RenderPath(p))
		}
	}
}

// RenderPath returns a human-readable, tree-style diagram of an attack path,
// suitable for a PR comment body or terminal output.
func RenderPath(p analyzer.AttackPath) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n🚨 Critical Attack Path  (score %.2f, %d hops)\n", p.Score, len(p.Steps))

	for i, n := range p.Nodes {
		indent := strings.Repeat("   ", i)
		fmt.Fprintf(&b, "%s%s [%s] %s%s\n", indent, connector(i), n.Label, remediationpkg.OneLine(n.Name), badges(n))
		if i < len(p.Steps) {
			st := p.Steps[i]
			fmt.Fprintf(&b, "%s   └─%s (p=%.2f)─▶\n", indent, st.EdgeType, st.Probability)
		}
	}
	return b.String()
}

func connector(i int) string {
	if i == 0 {
		return "●"
	}
	return "↳"
}

func badges(n ontology.Node) string {
	var out string
	if n.InternetExposed() {
		out += "  🌐 internet-exposed"
	}
	if n.Bool(ontology.PropCrownJewel) {
		out += "  💎 sensitive asset"
	}
	if sev, ok := n.Properties[ontology.PropSeverity].(string); ok && sev != "" {
		out += "  ⚠️ " + sev
	}
	return out
}

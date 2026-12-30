package api

import (
	"context"
	"fmt"
	"sync"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
)

// partRisk is the risk of the caller's part of the graph, simulated once for each pass and not
// for each page. It stops at the point estimates. The band and the attacker profiles are nine
// tenths of a simulation, seconds of a core on a graph of ten thousand assets, and every team
// with an access of its own asks after every pass: the figures that are not there are null, and
// a query that names its iterations gets them.
func (v view) partRisk() (analyzer.RiskSimulation, error) {
	pass := v.status().Fingerprint
	run := v.a.partRisks.of(fmt.Sprintf("%q %q", v.tenant, v.apps))

	// One request simulates, and one that wants the same waits for it.
	select {
	case run.busy <- struct{}{}:
		defer func() { <-run.busy }()
	case <-v.ctx.Done():
		return analyzer.RiskSimulation{}, v.ctx.Err()
	}
	if run.pass == pass {
		return run.risk, nil
	}
	snap, err := v.snapshot()
	if err != nil {
		return analyzer.RiskSimulation{}, err
	}
	// The iterations and the seed of the pass's own, so each asset has the same figure in both.
	risk, err := v.a.heavy(v.ctx, "partrisk", func(ctx context.Context) (any, error) {
		return analyzer.SimulateRiskWith(ctx, snap, analyzer.DefaultRiskIterations, 1, analyzer.RiskOptions{PointOnly: true})
	})
	if err != nil {
		return analyzer.RiskSimulation{}, err
	}
	run.pass, run.risk = pass, risk.(analyzer.RiskSimulation)
	return run.risk, nil
}

// partRisks keeps the last simulation of each part that callers are limited to.
type partRisks struct {
	mu   sync.Mutex
	runs map[string]*partRiskRun
}

// maxPartRisks bounds how many are kept. The applications can come from a claim of the identity
// provider, so nothing else does.
const maxPartRisks = 1000

type partRiskRun struct {
	busy chan struct{} // held by the request that simulates, or reads what is below
	pass string        // the pass that risk is of (analyzer.Status.Fingerprint)
	risk analyzer.RiskSimulation
}

func (p *partRisks) of(key string) *partRiskRun {
	p.mu.Lock()
	defer p.mu.Unlock()
	run := p.runs[key]
	if run == nil {
		if p.runs == nil || len(p.runs) >= maxPartRisks {
			p.runs = map[string]*partRiskRun{}
		}
		run = &partRiskRun{busy: make(chan struct{}, 1)}
		p.runs[key] = run
	}
	return run
}

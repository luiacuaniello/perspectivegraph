package analyzer

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/policy"
)

// Partition decides which tenants this replica analyses, and whether it still holds one when
// a pass's side effects are due. The default analyses every tenant and leaves the side
// effects to the leader (WithLeader); leader.Leases gives each tenant to one replica, which
// both analyses it and acts on it.
type Partition interface {
	// Assign returns the tenants, among those given, that this replica analyses until the
	// next call.
	Assign(ctx context.Context, tenants []string) []string
	// Holds reports whether this replica still holds the tenant.
	Holds(ctx context.Context, tenant string) bool
}

// everyTenant analyses every tenant, and acts on them while it is the leader.
type everyTenant struct{ leader Leader }

func (p everyTenant) Assign(_ context.Context, tenants []string) []string { return tenants }
func (p everyTenant) Holds(ctx context.Context, _ string) bool            { return p.leader.IsLeader(ctx) }

// PassStore keeps each tenant's latest passes where every replica reads them: the replica
// that analyses a tenant saves its passes, and the others load them rather than compute the
// same passes again. A pass is saved in the two steps it is published in (see Pass): its
// paths and the commits it saw as soon as they are known, the rest once its risk is.
type PassStore interface {
	// SaveGate saves a pass's first step and returns its number, larger than any the tenant
	// had. It saves nothing, and returns 0, when the tenant has a pass that read the graph
	// later: a replica that lost the tenant during a pass does not put its older pass over a
	// newer one.
	SaveGate(ctx context.Context, tenant string, p SavedPass) (int64, error)
	// Complete saves a pass's second step, and drops the tenant's passes before it.
	Complete(ctx context.Context, tenant string, seq int64, rest []byte) error
	// Heads returns, per tenant, the number of its latest pass and of its latest complete one.
	Heads(ctx context.Context) (map[string]PassHeads, error)
	// Load returns a saved pass, with its first step's payload only when gate is true. found
	// is false for a pass that is gone: a later one completed and dropped it.
	Load(ctx context.Context, tenant string, seq int64, gate bool) (p SavedPass, found bool, err error)
}

// PassHeads numbers a tenant's latest saved pass, and its latest complete one (0: none yet).
type PassHeads struct{ Gate, Complete int64 }

// SavedPass is a pass as the replicas share it. Gate and Rest are the analyzer's encoding,
// which the store keeps as it is given.
type SavedPass struct {
	Seq          int64
	GraphVersion int64
	AnalyzedAt   time.Time
	Gate         []byte // the paths, and the commits the pass saw
	Rest         []byte // the violations, the risk and the counters; nil until complete
}

// PassResumer is a pass observer whose recorded state a replica can load back for one tenant,
// replacing what it holds of it. A replica calls it for a tenant another replica analyses,
// after loading one of its passes, and for a tenant it takes over, before its first pass.
type PassResumer interface {
	ResumePass(ctx context.Context, tenant string) error
}

// WithPartition shares the tenants out among the replicas: this one analyses those p assigns
// it, and performs their side effects while it holds them. Without one it analyses every
// tenant, and the leader performs the side effects. Returns the service for chaining.
func (s *Service) WithPartition(p Partition) *Service {
	s.part = p
	return s
}

// WithPassStore shares the passes: this replica saves the passes it computes in ps, and
// serves those of the tenants it does not analyse from there. Returns the service for
// chaining.
func (s *Service) WithPassStore(ps PassStore) *Service {
	s.passes = ps
	return s
}

func (s *Service) partition() Partition {
	if s.part != nil {
		return s.part
	}
	return everyTenant{s.leader}
}

// Holds reports whether this replica acts for the tenant: the commit statuses and comments,
// the drift alerts, the history, the pruning and the passes it shares - and the work done once
// per tenant outside the analyzer, such as the KEV holdout. With a partition, the replica that
// holds the tenant's lease; without one, the leader.
func (s *Service) Holds(ctx context.Context, tenant string) bool {
	return s.partition().Holds(ctx, tenant)
}

// HoldsForSink is Holds for what the sink still has to say of a pass, and drops on a no: another
// pass runs then, even if nothing was written, and hands it over again.
func (s *Service) HoldsForSink(ctx context.Context, tenant string) bool {
	if s.Holds(ctx, tenant) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.states[tenant]; st != nil {
		st.dropped()
	}
	return false
}

// assign asks the partition for the tenants to analyse until the next tick, and readies the
// tenants that changed hands: those taken over, and those let go.
func (s *Service) assign(ctx context.Context) []string {
	mine := s.partition().Assign(ctx, s.manager.Tenants())
	metrics.AnalyzerTenants.Set(float64(len(mine)))

	s.mu.Lock()
	owned := make(map[string]bool, len(mine))
	var taken, released []string
	for _, t := range mine {
		owned[t] = true
		if !s.owned[t] {
			taken = append(taken, t)
		}
	}
	for t := range s.owned {
		if !owned[t] {
			released = append(released, t)
		}
	}
	s.owned = owned
	s.mu.Unlock()

	for _, t := range released {
		s.release(t)
	}
	for _, t := range taken {
		s.takeOver(ctx, t)
	}
	return mine
}

// takeOver readies a tenant this replica has just started to analyse. What it holds of the
// tenant was loaded from another replica, or is a pass of its own from before another
// replica held it: its first pass runs whatever the version says, on a full read of the
// graph, and the impact ledger resumes from what the last holder recorded.
func (s *Service) takeOver(ctx context.Context, tenant string) {
	s.mu.Lock()
	if st := s.states[tenant]; st != nil {
		st.hasRun, st.skips = false, 0
		st.again, st.owed = false, time.Time{} // the history says what was told since
		st.cacheNodes, st.cacheEdges, st.cacheValid = nil, nil, false
	}
	s.mu.Unlock()
	if r, ok := s.observer.(PassResumer); ok {
		if err := r.ResumePass(ctx, tenant); err != nil {
			slog.Warn("analyzer: the pass observer's state was not resumed for a tenant taken over; its first pass starts from what this replica holds",
				"tenant", tenant, "err", err)
		}
	}
}

// release lets go of a tenant another replica analyses from now on: its resident graph is
// freed, and its gauges are left to the new holder, so a sum over the replicas counts each
// tenant once.
func (s *Service) release(tenant string) {
	s.mu.Lock()
	if st := s.states[tenant]; st != nil {
		st.cacheNodes, st.cacheEdges, st.cacheValid = nil, nil, false
	}
	s.mu.Unlock()
	metrics.AnalyzerCriticalPaths.DeleteLabelValues(tenant)
	metrics.AnalyzerGraphNodes.DeleteLabelValues(tenant)
	metrics.AnalyzerGraphEdges.DeleteLabelValues(tenant)
	metrics.GraphPendingEdges.DeleteLabelValues(tenant)
}

// gatePayload is a pass's first step: what the merge gate reads.
type gatePayload struct {
	Paths   []AttackPath   `json:"paths"`
	Commits []savedCommits `json:"commits"`
}

// savedCommits is one commit's entry in a pass's commit index.
type savedCommits struct {
	Repo   string   `json:"repo"`
	Commit string   `json:"commit"`
	Nodes  []string `json:"nodes"`
}

// restPayload is a pass's second step: the rest of what the API serves. An earlier release
// that reads it does not know Beside, Decided, Took and DueBy, and serves the pass without.
type restPayload struct {
	Violations   []policy.Violation `json:"violations"`
	Risk         RiskSimulation     `json:"risk"`
	Shared       bool               `json:"shared"`
	Passes       int64              `json:"passes"`
	Assets       *int               `json:"assets"` // nil from an earlier release: it does not say
	AlertEnd     time.Time          `json:"alert_end"`
	Took         time.Duration      `json:"took"`
	DueBy        time.Time          `json:"due_by"`
	PrunedNodes  int                `json:"pruned_nodes"`
	PrunedEdges  int                `json:"pruned_edges"`
	LastPrunedAt time.Time          `json:"last_pruned_at"`
	Beside       []AttackPath       `json:"beside,omitempty"`  // listed with the first step's
	Decided      []string           `json:"decided,omitempty"` // of all listed, those decided on
}

// encodePayload is a payload as it is stored: JSON, gzip-compressed. A large tenant's paths
// are megabytes of repetitive JSON, and every replica reads them.
func encodePayload(v any) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodePayload(b []byte, v any) error {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	return json.NewDecoder(zr).Decode(v)
}

// savedCommitsOf lists a commit index in a fixed order, so one pass always encodes alike.
func savedCommitsOf(idx map[commitRef][]string) []savedCommits {
	out := make([]savedCommits, 0, len(idx))
	for ref, nodes := range idx {
		out = append(out, savedCommits{Repo: ref.slug, Commit: ref.sha, Nodes: nodes})
	}
	slices.SortFunc(out, func(a, b savedCommits) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Commit, b.Commit))
	})
	return out
}

func commitIndexOf(saved []savedCommits) map[commitRef][]string {
	idx := make(map[commitRef][]string, len(saved))
	for _, c := range saved {
		idx[commitRef{c.Repo, c.Commit}] = c.Nodes
	}
	return idx
}

// saveGate shares a pass's first step and returns its number: 0 when it was not saved, and
// the other replicas keep serving the pass before it.
func (s *Service) saveGate(ctx context.Context, tenant string, version int64, p Pass) int64 {
	gate, err := encodePayload(gatePayload{Paths: p.Paths, Commits: savedCommitsOf(p.commits)})
	if err == nil {
		var seq int64
		seq, err = s.passes.SaveGate(ctx, tenant, SavedPass{GraphVersion: version, AnalyzedAt: p.AnalyzedAt, Gate: gate})
		if err == nil {
			return seq
		}
	}
	slog.Warn("analyzer: the pass was not shared; the other replicas serve the one before it", "tenant", tenant, "err", err)
	return 0
}

// saveComplete shares a pass's second step, and reports whether it did.
func (s *Service) saveComplete(ctx context.Context, tenant string, seq int64, rest restPayload) bool {
	b, err := encodePayload(rest)
	if err == nil {
		err = s.passes.Complete(ctx, tenant, seq, b)
	}
	if err != nil {
		slog.Warn("analyzer: the pass's risk was not shared; the other replicas serve the complete pass before it", "tenant", tenant, "err", err)
	}
	return err == nil
}

// followEvery is how often a replica looks for the passes the others published. It bounds
// how far a replica's answers trail the holder's - the merge gate polls every few seconds.
const followEvery = 2 * time.Second

// follow loads the passes published for the tenants this replica does not analyse, until ctx
// ends.
func (s *Service) follow(ctx context.Context) {
	t := time.NewTicker(s.followEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.followOnce(ctx)
		}
	}
}

// followOnce loads, for each tenant this replica does not analyse, the passes published since
// it last looked.
func (s *Service) followOnce(ctx context.Context) {
	heads, err := s.passes.Heads(ctx)
	if err != nil {
		if !s.followFailing {
			slog.Warn("analyzer: the passes other replicas publish cannot be read; serving the last ones loaded", "err", err)
		}
		s.followFailing = true
		return
	}
	if s.followFailing {
		slog.Info("analyzer: the passes other replicas publish can be read again")
		s.followFailing = false
	}
	for _, tenant := range s.manager.Tenants() {
		if h, ok := heads[tenant]; ok {
			s.followTenant(ctx, tenant, h)
		}
	}
}

// loadedPass is a saved pass, decoded.
type loadedPass struct {
	seq        int64
	version    int64
	analyzedAt time.Time
	gate       *gatePayload // nil when not loaded
	rest       *restPayload // nil when the pass is not complete
}

// followTenant loads a tenant's passes published since this replica last did, and serves
// them: the newest as the merge gate's view, the newest complete one as the rest of the API's.
func (s *Service) followTenant(ctx context.Context, tenant string, h PassHeads) {
	s.mu.RLock()
	owned := s.owned[tenant]
	var haveGate, haveAPI int64
	if st := s.states[tenant]; st != nil {
		haveGate, haveAPI = st.gateSeq, st.apiSeq
	}
	s.mu.RUnlock()
	if owned || (h.Gate <= haveGate && h.Complete <= haveAPI) {
		return
	}

	var gate, api *loadedPass
	if h.Gate > haveGate {
		gate = s.loadPass(ctx, tenant, h.Gate, true)
	}
	if h.Complete > haveAPI {
		if gate != nil && gate.seq == h.Complete {
			api = gate
		} else {
			// A complete pass's paths are those of the gate view of the same number, which
			// this replica may already serve: they are not read twice.
			api = s.loadPass(ctx, tenant, h.Complete, h.Complete != haveGate)
		}
	}

	s.mu.Lock()
	if s.owned[tenant] { // taken over meanwhile: its own passes are newer
		s.mu.Unlock()
		return
	}
	st := s.states[tenant]
	if st == nil {
		st = &tenantState{}
		s.states[tenant] = st
	}
	movedGate, movedAPI := false, false
	served, servedSeq := st.gate.Paths, st.gateSeq // the gate view before this look
	if gate != nil && gate.seq > st.gateSeq {
		st.gate = Pass{Paths: gate.gate.Paths, AnalyzedAt: gate.analyzedAt, commits: commitIndexOf(gate.gate.Commits)}
		st.gateSeq, movedGate = gate.seq, true
	}
	if api != nil && api.rest != nil && api.seq > st.apiSeq && (api.gate != nil || api.seq == servedSeq) {
		paths := served
		if api.gate != nil {
			paths = api.gate.Paths
		}
		r := api.rest
		st.latest, st.violations, st.risk = withBeside(oncePerID(slices.Clone(paths)), r.Beside), r.Violations, r.Risk
		st.decided = make(map[string]bool, len(r.Decided))
		for _, id := range r.Decided {
			st.decided[id] = true
		}
		st.analyzedAt, st.version, st.shared, st.passes, st.assets = api.analyzedAt, api.version, r.Shared, r.Passes, -1
		if r.Assets != nil {
			st.assets = *r.Assets
		}
		st.alertEnd, st.took, st.dueBy = r.AlertEnd, r.Took, r.DueBy
		st.prunedNodes, st.prunedEdges, st.lastPrunedAt = r.PrunedNodes, r.PrunedEdges, r.LastPrunedAt
		st.apiSeq, movedAPI = api.seq, true
	}
	s.mu.Unlock()

	if movedGate {
		metrics.AnalyzerPassesLoaded.WithLabelValues("gate").Inc()
		// The holder recorded the observer's state before it published the pass, so what is
		// loaded now is at least as new as the pass.
		if r, ok := s.observer.(PassResumer); ok {
			if err := r.ResumePass(ctx, tenant); err != nil {
				slog.Warn("analyzer: the pass observer's state was not loaded with the pass", "tenant", tenant, "err", err)
			}
		}
	}
	if movedAPI {
		metrics.AnalyzerPassesLoaded.WithLabelValues("complete").Inc()
	}
}

// loadPass reads and decodes a saved pass: nil when it is gone or cannot be read, and the
// next look tries again.
func (s *Service) loadPass(ctx context.Context, tenant string, seq int64, withGate bool) *loadedPass {
	sp, found, err := s.passes.Load(ctx, tenant, seq, withGate)
	if err != nil || !found {
		if err != nil {
			slog.Warn("analyzer: a published pass could not be read", "tenant", tenant, "pass", seq, "err", err)
		}
		return nil
	}
	lp := &loadedPass{seq: seq, version: sp.GraphVersion, analyzedAt: sp.AnalyzedAt.UTC()}
	if withGate {
		lp.gate = &gatePayload{}
		if err := decodePayload(sp.Gate, lp.gate); err != nil {
			slog.Warn("analyzer: a published pass could not be decoded", "tenant", tenant, "pass", seq, "err", err)
			return nil
		}
	}
	if sp.Rest != nil {
		lp.rest = &restPayload{}
		if err := decodePayload(sp.Rest, lp.rest); err != nil {
			slog.Warn("analyzer: a published pass could not be decoded", "tenant", tenant, "pass", seq, "err", err)
			return nil
		}
	}
	return lp
}

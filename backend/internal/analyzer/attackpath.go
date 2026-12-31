// Package analyzer turns the graph into ranked attack paths.
//
// An attack path P is a sequence of nodes v₁ → … → vₖ from an internet-exposed
// seed to a crown-jewel target. Each edge carries an exploit probability
// p ∈ (0,1]; the path score is the product S(P) = ∏ p. We convert each edge to
// a cost w = -ln(p) so that maximizing S(P) becomes a shortest-path problem
// (minimizing Σ w), which we solve with Dijkstra from every seed.
//
// The product assumes the hops are independent. When they share a common cause
// (the same weakness gating several steps) they are positively correlated, and
// the product is then a *lower* bound for "all hops succeed"; the comonotonic
// upper bound is the weakest single hop, min p. We expose both (Score and
// ScoreUpperBound) plus a CorrelatedHops flag rather than pretending the point
// estimate is exact - see AttackPath.
package analyzer

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Step is one hop along an attack path.
type Step struct {
	EdgeType    ontology.EdgeType `json:"edge_type"`
	From        string            `json:"from"`
	To          string            `json:"to"`
	Probability float64           `json:"probability"`
	// Identity-resolution provenance for *this hop*: set when the join was
	// inferred by the normalizer (e.g. a container stitched to its image), so a
	// reader can flag - and distrust - a heuristic correlation. Confidence < 1
	// means "verify this link"; it also already discounts Probability above.
	ResolutionMethod     string  `json:"resolution_method,omitempty"`
	ResolutionConfidence float64 `json:"resolution_confidence,omitempty"`
	// WeightBasis records where this hop's probability came from - kev | epss |
	// runtime (evidence) vs cvss | severity | heuristic (estimate) - and
	// WeightConfidence how much to trust it [0,1]. So the score can say which hops
	// rest on observed exploitation and which are educated guesses.
	WeightBasis      string  `json:"weight_basis,omitempty"`
	WeightConfidence float64 `json:"weight_confidence,omitempty"`
	// EvidenceCount is the number of independent observations behind this hop's
	// probability (from the edge's evidence_count), when known. Each one adds to the
	// concentration the basis gives the hop's Beta posterior. 0 ⇒ the basis alone.
	EvidenceCount int `json:"evidence_count,omitempty"`
	// WeightCause is the shared cause behind this hop's probability - a CVE, a leaked
	// credential (the edge's weight_cause). Hops resting on one cause succeed or fail
	// together, so a path counts that cause once, at its weakest hop: the same coupling
	// the risk simulation samples. Empty ⇒ the hop is its own cause.
	WeightCause string `json:"weight_cause,omitempty"`
	// Via is what the source says gives this hop, for whoever has to take it away: the
	// properties of the edge named in viaProps. Nil when it says nothing. See Why.
	Via map[string]string `json:"via,omitempty"`
}

// AttackPath is a scored route from an exposed seed to a crown jewel.
type AttackPath struct {
	ID    string          `json:"id"`
	Score float64         `json:"score"` // S(P) = ∏ p, in (0,1]
	Nodes []ontology.Node `json:"nodes"`
	Steps []Step          `json:"steps"`
	// RuntimeConfirmed is true when some node on the path carries a live Falco
	// runtime alert (graph.SetAlertWindow) - the path isn't just reachable, it's being
	// exercised.
	RuntimeConfirmed bool `json:"runtime_confirmed"`
	// Confidence is how much to trust this path's Score given how its edge weights
	// were derived: the mean of the hops' WeightConfidence, in [0,1]. ConfidenceLabel
	// is the qualitative band (high|medium|low) - an honest answer to "why 58%?"
	// that distinguishes an evidence-backed estimate from a pile of severity guesses.
	Confidence      float64 `json:"confidence,omitempty"`
	ConfidenceLabel string  `json:"confidence_label,omitempty"`
	// ScoreUpperBound is the path score if its hops share a common cause instead of
	// being independent: the weakest single hop's probability - the comonotonic
	// (Fréchet) upper bound for "all hops succeed". The headline Score multiplies the
	// hops as if independent, which is a *lower* bound once they are positively
	// correlated, so the true exploitability lies in [Score, ScoreUpperBound]. A wide
	// gap means the independence assumption behind Score is doing a lot of the work.
	ScoreUpperBound float64 `json:"score_upper_bound,omitempty"`
	// CorrelatedHops is true when two or more hops rest on the same weight basis
	// (several heuristic topology defaults, two runtime-confirmed hops, …): a
	// concrete reason the hops may not be independent, so the band above is grounded
	// rather than theoretical. It does not change Score - it tells the reader the
	// product may understate the real risk.
	CorrelatedHops bool `json:"correlated_hops,omitempty"`
	// PosteriorMean, ScoreCILow and ScoreCIHigh are the ONE coherent posterior of the
	// path's success probability: a single Monte Carlo that composes epistemic
	// uncertainty (each hop's probability is a Beta posterior whose width reflects its
	// evidence) with the attacker-capability mixture (Σ_c P(c)·∏ p(e|c), which
	// reintroduces the positive correlation the bare product drops). PosteriorMean is
	// its mean - the coherent point estimate that even corrects the Jensen gap the
	// plug-in MixtureScore ignores - and [ScoreCILow, ScoreCIHigh] is its 90% credible
	// interval, which now brackets that mean rather than the independent product. The
	// four numbers now cohere around one distribution instead of describing different
	// quantities: PosteriorMean sits inside its own interval. MixtureScore lies between
	// Score and ScoreUpperBound (the Fréchet ceiling) for any priors, the profiles being
	// anchored to each hop's own probability; PosteriorMean, being sampled, can lie outside
	// the two. "55% [38-71%]" ⇒ soft inputs; "55% [52-58%]" ⇒ evidence-backed.
	PosteriorMean float64 `json:"posterior_mean,omitempty"`
	ScoreCILow    float64 `json:"score_ci_low,omitempty"`
	ScoreCIHigh   float64 `json:"score_ci_high,omitempty"`
	// MixtureScore is the deterministic plug-in of the attacker-capability mixture,
	// Σ P(c)·∏ p(e|c) at the point probabilities - the fast closed form; PosteriorMean
	// above is its sampled, epistemic-aware counterpart (the two are close). ProfileScores
	// is the per-profile breakdown - the "72% vs an APT, 18% vs commodity" read that says
	// whether a path is trivial for an APT but stops a commodity actor. Both are an
	// interpretive lens, NOT the triage axis: the ordering a team works through comes from
	// Priority below, which blends the naive Score. The naive Score is kept as the
	// independent baseline; these are the correlation-aware lens layered on top.
	MixtureScore  float64        `json:"mixture_score,omitempty"`
	ProfileScores []ProfileScore `json:"profile_scores,omitempty"`
	// Priority is a composite triage score in [0,100] blending the signals an
	// analyst actually weighs - exploitability (Score) and how much to trust it
	// (Confidence), whether it's runtime-confirmed, whether a KEV weakness sits on
	// the route, how sensitive the target is, and the entry's blast radius - so a
	// small team can sort by ONE number and fix the top few instead of triaging
	// every path. PriorityLabel is the band (P1|P2|P3); PriorityFactors are the
	// human-readable reasons (for explainability, like the rest of the scoring).
	Priority        float64  `json:"priority,omitempty"`
	PriorityLabel   string   `json:"priority_label,omitempty"`
	PriorityFactors []string `json:"priority_factors,omitempty"`
	// PriorityReason says, in one sentence, why the path is in its band when a fact put
	// it there - "a runtime alert fired on this route" - rather than the blend of weights.
	// Empty when the band is the blended number's alone.
	PriorityReason string `json:"priority_reason,omitempty"`
	// DirectAccess marks a crown jewel the attacker holds without crossing an edge - a
	// bucket anyone may read, a role anyone may assume (ontology.Node.HeldByAttacker). Its
	// path is the jewel alone: no hops, Score 1, because nothing stands in the way. It is
	// listed so the path list agrees with the risk simulation, which counts such a jewel
	// as compromised in every trial.
	DirectAccess bool `json:"direct_access,omitempty"`
	// Beside is the id of the route this one stands behind, when that is the only reason it is
	// listed: the two join the same entry and asset, that one is the likelier, and somebody
	// suppressed or refuted it. The merge gate and the commit statuses, which take no
	// notice of such decisions, take none of these routes.
	Beside string `json:"beside,omitempty"`
}

// Seed and target node of the path, for convenience.
func (p AttackPath) Source() ontology.Node { return p.Nodes[0] }
func (p AttackPath) Target() ontology.Node { return p.Nodes[len(p.Nodes)-1] }

// Route is the path as people read it, its node names joined: "seed → … → jewel".
func (p AttackPath) Route() string {
	names := make([]string, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		names = append(names, n.Name)
	}
	return strings.Join(names, " → ")
}

// WeakestBasis is the basis of the path's least-evidenced hop (lowest WeightConfidence) -
// the provenance class calibration recalibrates the path under, a path being only as
// trustworthy as its weakest hop. Empty when no hop carries a basis. A verdict records it,
// so the API's and the red-team oracle's verdicts segment alike.
func (p AttackPath) WeakestBasis() string {
	basis, best := "", 2.0
	for _, st := range p.Steps {
		if st.WeightBasis != "" && st.WeightConfidence < best {
			basis, best = st.WeightBasis, st.WeightConfidence
		}
	}
	return basis
}

// pathWorkers configures how many goroutines fan out the per-seed shortest-path
// searches in FindCriticalPaths. Each internet-exposed seed gets an independent
// Dijkstra over the same immutable adjacency, so the work parallelizes cleanly
// across cores - the dominant per-pass cost on a large graph with many entry
// points. 0 (the default) means "auto" = GOMAXPROCS. Set once at startup from
// ANALYZER_WORKERS via SetPathWorkers; atomic so a benchmark can vary it safely.
var pathWorkers atomic.Int64

// SetPathWorkers configures the per-seed pathfinding parallelism. n <= 0 selects
// the automatic default (GOMAXPROCS). Safe to call concurrently.
func SetPathWorkers(n int) {
	if n < 0 {
		n = 0
	}
	pathWorkers.Store(int64(n))
}

// resolvedWorkers caps the configured worker count to something useful for this
// pass: never more than the number of seeds (extra goroutines would idle), never
// less than 1, and "auto" resolves to GOMAXPROCS.
func resolvedWorkers(seeds int) int {
	w := int(pathWorkers.Load())
	if w <= 0 {
		w = runtime.GOMAXPROCS(0)
	}
	if w > seeds {
		w = seeds
	}
	if w < 1 {
		w = 1
	}
	return w
}

// FindCriticalPaths returns, for every (seed, crown-jewel) pair that is
// reachable, the single highest-probability path, sorted by score descending.
//
// The per-seed Dijkstra searches are independent reads over a shared, immutable
// adjacency, so they fan out across a bounded worker pool (see pathWorkers). The
// result is assembled in seed order before the final sort, so the output is
// byte-for-byte identical to a sequential run regardless of how many workers ran
// - parallelism is a speedup, never a behavior change. Nor does it depend on the order
// the store lists the graph in: the seeds and the jewels are taken by id, and where two
// routes are as likely the search has a rule (see dijkstra).
func FindCriticalPaths(snap graph.Snapshot) []AttackPath {
	g := searched(snap)
	nodes := g.nodes

	var seeds, jewels []string
	listed := make(map[string]bool, len(snap.Nodes))
	for _, n := range snap.Nodes {
		// A node listed twice - duplicate vertices written before 1.19 - is one seed and one
		// jewel, not two: counted twice it returned every one of its paths twice.
		if listed[n.ID] {
			continue
		}
		listed[n.ID] = true
		n = nodes[n.ID]
		// A path may originate from internet exposure (the default), from a node open to
		// anyone, or, when the operator opts in, from a credential-origin seed (an identity
		// whose creds could leak).
		if n.IsSeed() {
			seeds = append(seeds, n.ID)
		}
		if n.Bool(ontology.PropCrownJewel) {
			jewels = append(jewels, n.ID)
		}
	}
	slices.Sort(seeds)
	slices.Sort(jewels)
	direct := directAccessPaths(snap)
	if len(seeds) == 0 || len(jewels) == 0 {
		return direct
	}

	// One result bucket per seed, filled in place so the flattened order matches
	// the original sequential nested loop (and thus the post-sort output) exactly.
	perSeed := make([][]AttackPath, len(seeds))
	eachOf(len(seeds), func(i int, sc *scratch) {
		perSeed[i] = pathsFromSeed(seeds[i], jewels, g, sc)
	})

	paths := direct
	for _, ps := range perSeed {
		paths = append(paths, ps...)
	}

	sortFound(paths)
	return paths
}

// sortFound puts the runtime-confirmed paths first, then the likelier, then by id: the same
// paths are always in the same order. Two paths of one id - the same route through two
// replicas (ontology.RouteKey) - stay in the order they were found in.
func sortFound(paths []AttackPath) {
	sort.SliceStable(paths, func(i, j int) bool {
		if paths[i].RuntimeConfirmed != paths[j].RuntimeConfirmed {
			return paths[i].RuntimeConfirmed
		}
		if paths[i].Score != paths[j].Score {
			return paths[i].Score > paths[j].Score
		}
		return paths[i].ID < paths[j].ID
	})
}

// oncePerID keeps the first path of each id. Two paths of one id are one finding, seen
// through two replicas of a workload.
func oncePerID(paths []AttackPath) []AttackPath {
	had := make(map[string]bool, len(paths))
	return slices.DeleteFunc(paths, func(p AttackPath) bool {
		repeated := had[p.ID]
		had[p.ID] = true
		return repeated
	})
}

// eachOf runs do for every index below n over the pool of workers, each with a scratch of
// its own.
func eachOf(n int, do func(i int, sc *scratch)) {
	workers := resolvedWorkers(n)
	if workers <= 1 {
		sc := getScratch()
		defer putScratch(sc)
		for i := range n {
			do(i, sc)
		}
		return
	}
	var wg sync.WaitGroup
	work := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := getScratch() // per-worker: sharing one would race
			defer putScratch(sc)
			for i := range work {
				do(i, sc)
			}
		}()
	}
	for i := range n {
		work <- i
	}
	close(work)
	wg.Wait()
}

// pathsFromSeed runs one seed's Dijkstra and reconstructs the best route to every
// reachable jewel. It owns its dist/prev maps and only reads the shared adjacency
// and node index, so many of these run concurrently without coordination.
func pathsFromSeed(seed string, jewels []string, g searchable, sc *scratch) []AttackPath {
	dist, prev := dijkstra(seed, g, sc)
	var out []AttackPath
	for _, jewel := range jewels {
		if seed == jewel {
			continue
		}
		at, ok := dist[jewel]
		if !ok || math.IsInf(at.d, 1) {
			continue // unreachable
		}
		out = append(out, reconstruct(seed, jewel, prev, g))
	}
	return out
}

// dbPathTimeout bounds a DB-side path query from the client side, on top of the
// store's own statement_timeout, so a pathological variable-length enumeration
// can never hang the analyzer - it deadlines and falls back to Dijkstra.
const dbPathTimeout = 10 * time.Second

// CriticalPathsVia returns ranked critical paths. By default it uses the
// in-process Dijkstra over the snapshot - a polynomial, bounded algorithm that is
// the right engine for the per-pass "all paths" computation. When useDB is set
// and the store supports it (graph.PathStore - AGE, via a Cypher variable-length
// match), it computes them in the database instead, but defensively: a tight
// timeout means a runaway enumeration falls back to Dijkstra rather than hanging.
func CriticalPathsVia(ctx context.Context, store graph.Store, snap graph.Snapshot, maxHops int, useDB bool) []AttackPath {
	if useDB {
		if pf, ok := graph.As[graph.PathStore](store); ok {
			qctx, cancel := context.WithTimeout(ctx, dbPathTimeout)
			defer cancel()
			if raws, err := pf.CriticalPaths(qctx, maxHops); err == nil {
				return rankRawPaths(raws, directAccessPaths(snap))
			} else {
				slog.Warn("db pathfinder failed/timed out, falling back to in-process Dijkstra", "err", err)
			}
		}
	}
	return FindCriticalPaths(snap)
}

// rankRawPaths scores raw DB paths, keeps the highest-probability one per
// (source, target) - of several as likely, the one the in-process search takes -
// and sorts them like FindCriticalPaths. The direct-access paths, which have no edge
// for a database match to find, are ranked in with them.
func rankRawPaths(raws []graph.RawPath, direct []AttackPath) []AttackPath {
	best := map[string]AttackPath{}
	for _, ap := range direct {
		best[ap.Source().ID+"\x00"+ap.Target().ID] = ap
	}
	for _, rp := range raws {
		ap, ok := attackPathFromRaw(rp)
		if !ok {
			continue
		}
		key := ap.Source().ID + "\x00" + ap.Target().ID
		if cur, exists := best[key]; !exists || goesFirst(ap, cur) {
			best[key] = ap
		}
	}
	out := make([]AttackPath, 0, len(best))
	for _, key := range slices.Sorted(maps.Keys(best)) {
		out = append(out, best[key])
	}
	sortFound(out)
	return out
}

// goesFirst is the in-process search's choice between two routes that join the same two
// assets, both at hand: the likelier, then the one of the lower rank (hopRank), then, from
// the asset back to the entry, the one that comes from the smaller route key, the smaller
// id and over the smaller type of relationship.
func goesFirst(a, b AttackPath) bool {
	rank := func(p AttackPath) (r int64) {
		for _, n := range p.Nodes[1:] {
			r += hopRank(n)
		}
		return r
	}
	c := cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(rank(a), rank(b)))
	for i := len(a.Steps) - 1; c == 0 && i >= 0; i-- { // the same rank, so the same number of hops
		c = cmp.Or(cmp.Compare(ontology.RouteKey(a.Nodes[i]), ontology.RouteKey(b.Nodes[i])),
			cmp.Compare(a.Nodes[i].ID, b.Nodes[i].ID), cmp.Compare(a.Steps[i].EdgeType, b.Steps[i].EdgeType))
	}
	return c < 0
}

func attackPathFromRaw(rp graph.RawPath) (AttackPath, bool) {
	if len(rp.Nodes) < 2 || len(rp.Edges) != len(rp.Nodes)-1 {
		return AttackPath{}, false
	}
	steps := make([]Step, 0, len(rp.Edges))
	nodes := slices.Clone(rp.Nodes)
	for i, e := range rp.Edges {
		if !e.Type.Walkable() {
			return AttackPath{}, false
		}
		if e.Type == ontology.EdgeAffects {
			nodes[i+1], _ = asReported(e, nodes[i+1])
		}
		p := graph.ClampProbability(e.ExploitProbability)
		method, conf := resolutionOf(e.Properties)
		basis, basisConf, evid := weightBasisOf(e, rp.Nodes[i], rp.Nodes[i+1])
		steps = append(steps, Step{EdgeType: e.Type, From: e.From, To: e.To, Probability: p, ResolutionMethod: method, ResolutionConfidence: conf, WeightBasis: basis, WeightConfidence: basisConf, EvidenceCount: evid, WeightCause: weightCauseOf(e, rp.Nodes[i+1]), Via: viaOf(e.Properties)})
	}
	return assembleAttackPath(nodes, steps), true
}

// directAccessConfidence is how much to trust a direct-access path: the grant that makes
// the jewel open to anyone was read from the provider's own configuration, an observed
// fact rather than an estimate - trusted like a KEV entry.
const directAccessConfidence = 0.95

// directAccessPath is the path of a crown jewel the attacker already holds: the jewel on
// its own, no hops, Score 1.
func directAccessPath(jewel ontology.Node) AttackPath {
	ap := assembleAttackPath([]ontology.Node{jewel}, nil)
	ap.DirectAccess = true
	ap.Confidence, ap.ConfidenceLabel = directAccessConfidence, "high"
	return ap
}

// directAccessPaths lists the direct-access path of every crown jewel the attacker holds,
// each once however many times the snapshot lists it, by the jewel's id.
func directAccessPaths(snap graph.Snapshot) []AttackPath {
	var out []AttackPath
	var index map[string]ontology.Node
	seen := map[string]bool{}
	for _, n := range snap.Nodes {
		if seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		if index == nil {
			index = snap.NodeByID()
		}
		if n = index[n.ID]; n.Bool(ontology.PropCrownJewel) && n.HeldByAttacker() {
			out = append(out, directAccessPath(n))
		}
	}
	slices.SortFunc(out, func(a, b AttackPath) int { return cmp.Compare(a.Source().ID, b.Source().ID) })
	return out
}

// assembleAttackPath is the ONE place a scored AttackPath is built from its
// ordered nodes and steps. Both entry points funnel through it - the in-process
// Dijkstra (reconstruct) and the database pathfinder (attackPathFromRaw) - so the
// score, the correlation bound, the confidence, the posterior and the mixture can
// never silently drift apart between the two. Callers own only the shape-specific
// work: turning their own representation into (nodes, steps).
func assembleAttackPath(nodes []ontology.Node, steps []Step) AttackPath {
	if len(nodes) == 0 {
		return AttackPath{}
	}
	probs := make([]float64, len(steps))
	minP := 1.0 // weakest hop → the comonotonic (shared-cause) upper bound on the path
	for i, st := range steps {
		probs[i] = st.Probability
		if st.Probability < minP {
			minP = st.Probability
		}
	}
	score := chainProbability(steps, probs)
	runtime := false
	for _, n := range nodes {
		if n.Bool(ontology.PropRuntimeAlert) {
			runtime = true
			break
		}
	}
	conf, label := pathConfidence(steps)
	id := pathID(nodes)
	postMean, ciLo, ciHi := unifiedScorePosterior(id, steps, currentProfiles(), score)
	mix, profs := attackerMixture(steps)
	return AttackPath{
		ID:               id,
		Score:            score,
		Nodes:            nodes,
		Steps:            steps,
		RuntimeConfirmed: runtime,
		Confidence:       conf,
		ConfidenceLabel:  label,
		ScoreUpperBound:  minP,
		CorrelatedHops:   hopsCorrelated(steps),
		PosteriorMean:    postMean,
		ScoreCILow:       ciLo,
		ScoreCIHigh:      ciHi,
		MixtureScore:     mix,
		ProfileScores:    profs,
	}
}

// chainProbability is the probability that every hop of a path succeeds, hop i with
// probability p[i], under the coupling the risk simulation samples: hops resting on one
// weight cause stand or fall together - the cause holds or it does not - so each cause
// counts once, at its weakest hop, and the rest multiply. Without a shared cause it is
// the plain product, computed in the same order, bit for bit.
//
// The path search still ranks routes by the plain product (-ln p is additive, a
// weakest-hop-per-cause score is not), so on a graph with shared causes the route it
// picks is the best by the product and scored by this - never lower than its product.
func chainProbability(steps []Step, p []float64) float64 {
	prod := 1.0
	for i, st := range steps {
		if st.WeightCause == "" {
			prod *= p[i]
			continue
		}
		first, weakest := true, p[i]
		for j, other := range steps {
			if other.WeightCause != st.WeightCause {
				continue
			}
			if j < i {
				first = false // counted at its first hop
				break
			}
			weakest = math.Min(weakest, p[j])
		}
		if first {
			prod *= weakest
		}
	}
	return prod
}

// hopsCorrelated reports whether the path leans on a repeated weight basis - the
// concrete, data-driven signal that its hops may share a common cause and so
// violate the independence the product score assumes. Two hops resting on the
// same basis (e.g. two heuristic topology defaults, or two runtime-confirmed
// hops) are the realistic correlation; a single hop, or all-distinct bases,
// leaves the product defensible. This is a deliberately conservative proxy: it
// never inflates Score, it only flags when the [Score, ScoreUpperBound] band is
// worth reading.
func hopsCorrelated(steps []Step) bool {
	if len(steps) < 2 {
		return false
	}
	causes := make(map[string]bool, len(steps))
	for _, s := range steps {
		if s.WeightCause == "" {
			continue
		}
		if causes[s.WeightCause] {
			return true // two hops on one declared cause: correlated by construction
		}
		causes[s.WeightCause] = true
	}
	seen := make(map[string]int, len(steps))
	for _, s := range steps {
		if s.WeightBasis == "" {
			continue
		}
		seen[s.WeightBasis]++
		if seen[s.WeightBasis] >= 2 {
			return true
		}
	}
	return false
}

// ── Dijkstra ────────────────────────────────────────────────────────

type outEdge struct {
	to        string
	typ       ontology.EdgeType
	weight    float64 // -ln(p)
	rank      int64   // hopRank of the asset it leads to
	prob      float64
	resMethod string
	resConf   float64
	basis     string  // provenance of `prob` (kev|epss|runtime|cvss|severity|heuristic)
	basisConf float64 // how much to trust `prob`, [0,1]
	evid      int     // independent observations behind `prob` (0 = unknown)
	cause     string  // shared cause behind `prob` (weight_cause), "" when its own
	via       map[string]string
}

// viaProps are the edge properties a generated fix goes by, and Why.
var viaProps = []string{
	ontology.PropPrimitives, ontology.PropReason, ontology.PropK8sEscalation,
	ontology.PropK8sBindings, ontology.PropAWSAuth, ontology.PropAccessPolicy,
	ontology.PropUnverified,
}

// viaOf is what an edge's source says gives it (Step.Via).
func viaOf(props map[string]any) (via map[string]string) {
	for _, key := range viaProps {
		if s, _ := props[key].(string); s != "" {
			if via == nil {
				via = map[string]string{}
			}
			via[key] = s
		}
	}
	return via
}

// weightCauseOf is an edge's shared weight cause (ontology.PropWeightCause): the one
// weakness its probability rests on, so that every edge resting on it holds or fails with
// it. A cause the feed declares wins.
//
// Otherwise an AFFECTS edge into a CVE takes that CVE as its cause, because its probability
// is a property of the vulnerability - KEV, EPSS or a severity - and not of the edge. No
// built-in source stamped a cause, so this coupling never ran on their data: a CVE that Trivy
// reports on two packages of one image (libssl3 and openssl, libc6 and libc-bin, the way
// Debian splits a library) reached the CVE over two edges drawn independently, as if the
// attacker had two separate chances at one weakness. The CVE id is upper-cased so that it
// matches the cause a feed would stamp for it.
//
// The edge out of a CVE (EXPLOITS: what exploiting it reaches) is a different event - given
// that the exploit works, does it lead there - and keeps its own draw.
func weightCauseOf(e ontology.Edge, to ontology.Node) string {
	if c, _ := e.Properties[ontology.PropWeightCause].(string); c != "" {
		return c
	}
	if e.Type == ontology.EdgeAffects && to.Label == ontology.LabelCVE {
		if name := strings.ToUpper(strings.TrimSpace(to.Name)); name != "" {
			return name
		}
		return to.ID
	}
	return ""
}

// weightBasisOf classifies where an edge's exploit probability came from and how
// much to trust it. Threat-intel stamps kev/epss directly; otherwise we infer:
// a runtime-confirmed endpoint is observed evidence, a vuln edge with a CVSS
// score is severity-derived but anchored, a bare severity label is a guess, and
// everything else (topology/identity defaults) is an assumed heuristic.
func weightBasisOf(e ontology.Edge, from, to ontology.Node) (string, float64, int) {
	n := evidenceCountOf(e)
	if b, ok := e.Properties[ontology.PropWeightBasis].(string); ok && b != "" {
		return b, basisConfidence(b), n
	}
	b := "runtime"
	if !from.Bool(ontology.PropRuntimeAlert) && !to.Bool(ontology.PropRuntimeAlert) {
		b = unalertedBasis(e.Type, from, to)
	}
	return b, basisConfidence(b), n
}

// unalertedBasis is the basis of an edge that no feed stamped one on, without a runtime alert.
func unalertedBasis(t ontology.EdgeType, from, to ontology.Node) string {
	switch t {
	case ontology.EdgeAffects, ontology.EdgeExploits:
		if to.CVSS() > 0 || from.CVSS() > 0 {
			return "cvss"
		}
		return "severity"
	default:
		return "heuristic"
	}
}

// evidenceCountOf reads an edge's evidence_count (independent observations behind its
// probability) as a non-negative int - 0 when absent or malformed. Handles the numeric
// shapes a property can arrive as (int from the in-memory store, float64/json.Number
// from a JSON/AGE round-trip).
func evidenceCountOf(e ontology.Edge) int {
	switch v := e.Properties[ontology.PropEvidenceCount].(type) {
	case int:
		if v > 0 {
			return v
		}
	case int64:
		if v > 0 {
			return int(v)
		}
	case float64:
		if v > 0 {
			return int(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n > 0 {
			return int(n)
		}
	}
	return 0
}

// basisConfidence maps a weight's provenance to how much to trust it. Observed
// exploitation (kev/runtime) tops the scale; data-driven prediction (epss) is
// close; a CVSS-anchored guess is middling; a bare severity label or an assumed
// topology default is low - the honest discount on invented probabilities.
func basisConfidence(basis string) float64 {
	switch basis {
	case "kev":
		return 0.95
	case "runtime":
		return 0.9
	case "epss":
		return 0.85
	case "cvss":
		return 0.6
	case "severity":
		return 0.4
	case "heuristic":
		return 0.35
	default:
		return 0.3
	}
}

// pathConfidence summarizes how trustworthy a path's score is from its hops'
// weight provenance: the mean hop confidence, plus a qualitative band so a CISO
// gets "55%, low confidence" rather than false precision.
func pathConfidence(steps []Step) (float64, string) {
	if len(steps) == 0 {
		return 0, ""
	}
	sum := 0.0
	for _, st := range steps {
		sum += st.WeightConfidence
	}
	c := sum / float64(len(steps))
	switch {
	case c >= 0.7:
		return c, "high"
	case c >= 0.45:
		return c, "medium"
	default:
		return c, "low"
	}
}

func buildAdjacency(edges []ontology.Edge, nodes map[string]ontology.Node) map[string][]outEdge {
	adj := make(map[string][]outEdge)
	for _, e := range edges {
		if !e.Type.Walkable() {
			continue
		}
		p := graph.ClampProbability(e.ExploitProbability)
		method, conf := resolutionOf(e.Properties)
		to := nodes[e.To]
		basis, basisConf, evid := weightBasisOf(e, nodes[e.From], to)
		adj[e.From] = append(adj[e.From], outEdge{
			to:        e.To,
			typ:       e.Type,
			weight:    -math.Log(p),
			rank:      hopRank(to),
			prob:      p,
			resMethod: method,
			resConf:   conf,
			basis:     basis,
			basisConf: basisConf,
			evid:      evid,
			cause:     weightCauseOf(e, to),
			via:       viaOf(e.Properties),
		})
	}
	return adj
}

// resolutionOf extracts identity-resolution provenance from an edge's property
// bag, tolerating the numeric types both graph stores hand back (memory: float64;
// AGE agtype: float64/json.Number/int). Returns ("", 0) when the join wasn't
// inferred - the common case for hard, tool-asserted edges.
func resolutionOf(props map[string]any) (method string, confidence float64) {
	if props == nil {
		return "", 0
	}
	method, _ = props[ontology.PropResolutionMethod].(string)
	switch v := props[ontology.PropResolutionConfidence].(type) {
	case float64:
		confidence = v
	case float32:
		confidence = float64(v)
	case int:
		confidence = float64(v)
	case int64:
		confidence = float64(v)
	}
	return method, confidence
}

// scratch holds the working set of one shortest-path run so it can be REUSED across
// seeds instead of reallocated per seed. Profiling put 75% of the analyzer's allocated
// bytes inside dijkstra: with one Dijkstra per seed, each call grew a dist map, a prev
// map of nine-field Steps, and a heap from empty to |V| - so a 64-seed pass paid 64
// rounds of map growth and rehashing for structures of identical shape. clear() keeps
// the buckets, so the second seed onward reuses what the first paid for.
//
// One scratch per WORKER, never shared: seeds are fanned out across a goroutine pool,
// and a shared scratch would be a data race and, worse, would silently mix two seeds'
// shortest-path trees.
type scratch struct {
	dist map[string]reach
	prev map[string]Step
	pq   minHeap
}

// newScratch deliberately does NOT pre-size to the graph. The win here is REUSE - the
// second seed onward inherits the buckets the first grew - not preallocation. Sizing to
// len(adj) was measurably worse on small estates, where each worker paid for a
// graph-sized map it would never fill: +46% bytes and +38% time on the 8-seed case,
// to buy 6% on the 64-seed one. Most estates are the small case.
func newScratch() *scratch {
	return &scratch{
		dist: map[string]reach{},
		prev: map[string]Step{},
		pq:   minHeap{},
	}
}

func (s *scratch) reset() {
	clear(s.dist)
	clear(s.prev)
	s.pq = s.pq[:0]
}

// scratchPool carries the grown maps from one PASS into the next. Reuse between seeds
// was already in place (one scratch per worker, reset between seeds); the remaining cost
// was that every pass started from empty maps and regrew them to the size of the graph.
// After the heap fix that regrowth became the single largest source of bytes in a pass -
// 111 MB of 276 MB in the 64-seed profile - and it is pure repetition: the analyzer
// re-runs on a timer against a graph whose size barely moves between runs.
//
// A sync.Pool rather than a fixed cache, because the GC may reclaim its contents between
// cycles. An idle deployment hands the memory back instead of pinning graph-sized maps
// forever; a busy one keeps hitting the warm path. Correctness does not depend on a hit:
// dijkstra calls reset() before touching anything, so a recycled scratch and a fresh one
// are indistinguishable to the search.
var scratchPool = sync.Pool{New: func() any { return newScratch() }}

func getScratch() *scratch { return scratchPool.Get().(*scratch) }

// putScratch returns a scratch for reuse. The priority queue keeps its backing array,
// and with it references to the node ids it last held; that is bounded by the graph and
// is the price of not reallocating it, but the maps - by far the larger retention - are
// emptied by reset() on the next use.
func putScratch(s *scratch) { scratchPool.Put(s) }

// reach is how a route gets to an asset: how likely it is, as the sum d of -ln(p) over its
// hops, and, between routes exactly as likely, its rank.
type reach struct {
	d    float64
	rank int64
}

func (r reach) before(o reach) bool { return r.d < o.d || r.d == o.d && r.rank < o.rank }

func (r reach) over(e outEdge) reach { return reach{r.d + e.weight, r.rank + e.rank} }

// hopRank is what a hop into an asset adds to a route's rank: of two routes as likely, the
// one with fewer hops goes first. It is never 0, and that is what keeps a route from going
// round for ever over hops that cost nothing (p = 1). A hop into an asset a runtime alert
// fired on adds a little less, so that of two routes as likely and as long the one that is
// being walked goes first: the replicas of a workload differ in nothing else, and behind a
// quiet one the alert would never be seen.
func hopRank(to ontology.Node) int64 {
	const hop = 1 << 20
	if to.Bool(ontology.PropRuntimeAlert) {
		return hop - 1
	}
	return hop
}

// routeKeys are the names assets go by inside a route's id (ontology.RouteKey), for those
// that do not go by their own id.
type routeKeys map[string]string

func routeKeysOf(nodes map[string]ontology.Node) routeKeys {
	keys := routeKeys{}
	for id, n := range nodes {
		if k := ontology.RouteKey(n); k != id {
			keys[id] = k
		}
	}
	return keys
}

func (k routeKeys) of(id string) string {
	if key, ok := k[id]; ok {
		return key
	}
	return id
}

// compare orders two assets by key, and by id where they share one. By key first: a rollout
// gives every pod a new id, and must not move a choice to another workload.
func (k routeKeys) compare(a, b string) int {
	if a == b {
		return 0
	}
	return cmp.Or(cmp.Compare(k.of(a), k.of(b)), cmp.Compare(a, b))
}

// hopFirst says whether, of two hops into one asset, the one that comes from `from` over a
// relationship of type typ goes before the other.
func (k routeKeys) hopFirst(from string, typ ontology.EdgeType, other Step) bool {
	return cmp.Or(k.compare(from, other.From), cmp.Compare(typ, other.EdgeType)) < 0
}

// dijkstra finds the likeliest route from src to every asset it reaches. Of several exactly
// as likely it takes the one of the lowest rank, and then, at each asset, the one that comes
// from the asset that goes first (routeKeys.compare), over the smaller type of relationship.
// Each asset's reach and the hop into it are then the one minimum over the assets before it,
// whatever order they are met in, so the result does not depend on the order of the edges.
func dijkstra(src string, g searchable, sc *scratch) (dist map[string]reach, prev map[string]Step) {
	if sc == nil {
		sc = newScratch()
	}
	sc.reset()
	dist, prev = sc.dist, sc.prev
	dist[src] = reach{}
	pq := &sc.pq
	pq.push(heapItem{node: src})

	for pq.Len() > 0 {
		cur := pq.pop()
		if cur.at != dist[cur.node] {
			continue // stale entry
		}
		for _, e := range g.adj[cur.node] {
			next := cur.at.over(e)
			old, seen := dist[e.to]
			better := !seen || next.before(old)
			if !better && (next != old || !g.keys.hopFirst(cur.node, e.typ, prev[e.to])) {
				continue
			}
			prev[e.to] = Step{EdgeType: e.typ, From: cur.node, To: e.to, Probability: e.prob, ResolutionMethod: e.resMethod, ResolutionConfidence: e.resConf, WeightBasis: e.basis, WeightConfidence: e.basisConf, EvidenceCount: e.evid, WeightCause: e.cause, Via: e.via}
			if better {
				dist[e.to] = next
				pq.push(heapItem{node: e.to, at: next})
			}
		}
	}
	return dist, prev
}

// stepsTo appends to steps the hops from seed to a node its search reached, in order.
func stepsTo(steps []Step, seed, node string, prev map[string]Step) []Step {
	first := len(steps)
	for at := node; at != seed; {
		st := prev[at]
		steps = append(steps, st)
		at = st.From
	}
	slices.Reverse(steps[first:]) // found from the node back to the seed
	return steps
}

func reconstruct(seed, jewel string, prev map[string]Step, g searchable) AttackPath {
	steps := stepsTo(nil, seed, jewel, prev)
	seq := make([]string, 0, len(steps)+1)
	seq = append(seq, seed)
	for _, st := range steps {
		seq = append(seq, st.To)
	}
	return assembleAttackPath(g.reported.along(seq, g.nodes), steps)
}

// reported holds the findings that the asset with them has otherwise than their node says, by
// the edge from the one to the other. A CVE is one node whatever packages have it, and each of
// them has a fix, and may have a severity, of its own. On a route those of the package it goes
// through count: another package's fix is not one.
type reported map[[2]string]ontology.Node

func reportedOver(edges []ontology.Edge, nodes map[string]ontology.Node) reported {
	r := reported{}
	for _, e := range edges {
		if e.Type != ontology.EdgeAffects {
			continue
		}
		if n, otherwise := asReported(e, nodes[e.To]); otherwise {
			r[[2]string{e.From, e.To}] = n
		}
	}
	return r
}

// along gives the assets of a route.
func (r reported) along(seq []string, nodes map[string]ontology.Node) []ontology.Node {
	out := make([]ontology.Node, len(seq))
	for i, id := range seq {
		out[i] = nodes[id]
		if i > 0 {
			if n, otherwise := r[[2]string{seq[i-1], id}]; otherwise {
				out[i] = n
			}
		}
	}
	return out
}

// asReported is a finding with what the edge into it says of it, and whether its node says
// otherwise.
func asReported(e ontology.Edge, finding ontology.Node) (n ontology.Node, otherwise bool) {
	n = finding
	for _, k := range []string{ontology.PropSeverity, ontology.PropFixedVersion} {
		here, said := e.Properties[k].(string)
		if there, _ := finding.Properties[k].(string); !said || here == there {
			continue
		}
		if !otherwise {
			n.Properties, otherwise = map[string]any{}, true
			maps.Copy(n.Properties, finding.Properties)
		}
		n.Properties[k] = here
	}
	return n, otherwise
}

// shortID shortens a node id for the human-readable part of a path id. Two things it
// must not do, and the previous `id[len(id)-12:]` did both.
//
// It sliced BYTES. Twelve is divisible by 2, 3 and 4, so a tail of uniformly-wide
// characters landed on a rune boundary by arithmetic luck - but a MIXED tail did not,
// and produced invalid UTF-8. That string is not cosmetic: it is embedded in the `id:`
// and `tags:` of the Sigma and Falco rules the product generates, so an asset name with
// an accent or an ideogram in the wrong position shipped a detection file a SIEM
// rejects.
//
// And it cut mid-word: "payments-admin" became "yments-admin", which then appeared in
// every generated artifact for that path.
//
// So: the last runes, and NOTHING more clever than that.
//
// An earlier version of this also skipped to the next separator so the fragment read as
// a whole word - "payments-admin" became "admin" instead of "yments-admin". That was a
// regression, and a worse one than the ugliness it fixed: it threw away exactly the
// characters that tell two assets apart. "payments-admin", "billing-admin" and
// "customers-admin" all collapsed to "admin", and because FindCriticalPaths builds its
// id as ap-<first>-<last> with no hash, two routes to two different crown jewels got the
// SAME id - so suppressing one suppressed the other, and a verdict on one graded the
// other. Trailing words like -admin, -db and -prod are the norm in this domain, not the
// exception. An identifier is allowed to be ugly; it is not allowed to be ambiguous.
// stem is the human-readable half of a path id.
//
// It used to keep the LAST 12 runes of the whole node id, which cut through both parts of
// a "<Label>:<name>" identifier: "IAM_Role:payments-admin" came out as "yments-admin" and
// "LoadBalancer:edge-alb" as "cer:edge-alb". Those strings are not internal - they are
// embedded in the id: of the generated Sigma rule and the tags: of the Falco rule, so the
// file a user deploys into their SIEM carried a fragment that reads as corrupted.
//
// This is a LABEL, not an identity. pathID appends a hash of the whole route, which is
// what makes an id unique, so the stem is free to be lossy as long as it stays legible.
func stem(id string) string {
	// Node ids are "<Label>:<name>"; the name is the part a person recognises.
	if i := strings.LastIndex(id, ":"); i >= 0 && i+1 < len(id) {
		id = id[i+1:]
	}
	const maxRunes = 16
	r := []rune(id)
	if len(r) <= maxRunes {
		return id
	}
	cut := string(r[:maxRunes])
	// Prefer ending on a separator over slicing through the middle of a word - but not
	// at the cost of a stem too short to recognise.
	if i := strings.LastIndexAny(cut, "-._/"); i >= 6 {
		return cut[:i]
	}
	return cut
}

// pathID names a route: two readable endpoints, plus a hash of the whole path.
//
// The hash is not decoration. The critical-path builder used to compose an id from the
// two endpoints ALONE, so two assets whose names shorten alike - "IAM_Role:payments-admin"
// and "ServiceAccount:payments-admin" - produced the same id for different routes.
// Suppressions, tickets, validation verdicts, audit records and the generated detection
// rules all key on it, so a collision silently merges two findings: suppress one and the
// other disappears with it.
//
// Both builders call this, so the two cannot drift apart again - which is how they
// diverged in the first place, one carrying a hash and one not.
//
// The assets are named by their route keys (ontology.RouteKey), so the id lasts as long as the
// workloads the route goes through: it used to change with every pod a rollout replaced, and
// what had been decided about the route was lost with it.
func pathID(nodes []ontology.Node) string {
	if len(nodes) == 0 {
		return "ap-empty"
	}
	keys := make([]string, len(nodes))
	for i, n := range nodes {
		keys[i] = ontology.RouteKey(n)
	}
	return fmt.Sprintf("ap-%s-%s-%s", readableEnd(nodes[0]), readableEnd(nodes[len(nodes)-1]), shortHash(pathKey(keys)))
}

// readableEnd is an endpoint's half of a path id: the stem of its id or, where the asset goes
// by its workload, of the workload's name - "api" for prod/Deployment/api. The id goes into the
// generated detection rules as it is, so what a name may hold and a tag may not is left out.
func readableEnd(n ontology.Node) string {
	key := ontology.RouteKey(n)
	if key == n.ID {
		return stem(key)
	}
	return stem(strings.Map(func(r rune) rune {
		if r < 0x80 && (r == '-' || r == '.' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return r
		}
		return '-'
	}, key[strings.LastIndex(key, "/")+1:]))
}

// ── priority queue ──────────────────────────────────────────────────

// heapItem is an asset reached, in the order of its reach: rank and all. By distance alone an
// asset behind hops that cost nothing (p = 1) would be gone on from again for each better rank.
type heapItem struct {
	node string
	at   reach
}

// minHeap is a hand-rolled binary heap rather than a container/heap.Interface, and the
// reason is measured rather than stylistic. container/heap's Push and Pop take and
// return `any`; a heapItem is 32 bytes, too wide to travel inside an interface's pointer
// word, so EVERY push and pop copied one onto the heap purely to satisfy the interface.
// In the alloc_objects profile of the 64-seed benchmark that boxing was 4.22M of 4.88M
// allocations - 86% of everything this package allocated was the cost of the abstraction,
// not of the search. (The push half is billed to dijkstra, since boxing happens at the
// call site, which is why that function looked like the culprit.)
//
// The sift loops below mirror container/heap's `up` and `down` EXACTLY: same strict order,
// same choice of child when two compare equal. Which of two routes as likely is taken does
// not rest on that choice: dijkstra has its own rule for it.
// Identity is by construction, and heap_test.go pins it against container/heap on
// randomised input.
type minHeap []heapItem

func (h minHeap) Len() int { return len(h) }

// push appends and sifts up. Mirrors container/heap.up.
func (h *minHeap) push(it heapItem) {
	*h = append(*h, it)
	a := *h
	j := len(a) - 1
	for {
		i := (j - 1) / 2 // parent
		if i == j || !a[j].at.before(a[i].at) {
			break
		}
		a[i], a[j] = a[j], a[i]
		j = i
	}
}

// pop removes and returns the minimum; the caller must ensure Len() > 0. Mirrors
// container/heap.Pop: swap root with last, sift the root down over the remaining
// elements, then hand back what is now the tail.
func (h *minHeap) pop() heapItem {
	a := *h
	n := len(a) - 1
	a[0], a[n] = a[n], a[0]

	i := 0
	for {
		j1 := 2*i + 1
		if j1 >= n || j1 < 0 { // j1 < 0 guards int overflow, as container/heap does
			break
		}
		j := j1
		if j2 := j1 + 1; j2 < n && a[j2].at.before(a[j1].at) {
			j = j2
		}
		if !a[j].at.before(a[i].at) {
			break
		}
		a[i], a[j] = a[j], a[i]
		i = j
	}

	top := a[n]
	*h = a[:n]
	return top
}

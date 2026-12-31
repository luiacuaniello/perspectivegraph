package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/graphql-go/graphql"
	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/detection"
	"github.com/luiacuaniello/perspectivegraph/internal/remediation"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// Attack paths: how a route is shown, the fixes and detections generated for it, the triage records on it, and the queries that find routes, rank them and test a fix against them.

func (a *API) remediationTypes(t *schemaTypes) {
	remediationEffectType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "RemediationEffect",
		Description: "What a fix does in the model: the result of simulating the graph without the edges it cuts (what-if). It says nothing of the generated file, which can still miss something.",
		Fields: graphql.Fields{
			"removedEdges":      &graphql.Field{Type: graphql.Int, Description: "Graph edges the fix actually severs."},
			"pathsBefore":       &graphql.Field{Type: graphql.Int, Description: "Critical paths listed before the cut, as posture's criticalPaths counts them."},
			"pathsAfter":        &graphql.Field{Type: graphql.Int, Description: "Critical paths listed after it, those that take the place of one that is gone among them."},
			"pathsEliminated":   &graphql.Field{Type: graphql.Int, Description: "pathsBefore less pathsAfter."},
			"riskReductionPct":  &graphql.Field{Type: graphql.Float, Description: "Drop in P(any crown jewel compromised), in percentage points. Saturates: while one jewel is open to anyone it reads 0 for every other fix - see expectedReduction."},
			"expectedReduction": &graphql.Field{Type: graphql.Float, Description: "Drop in the expected number of crown jewels compromised - the per-jewel reductions added up. Measured on the same trials before and after, so it is never negative and is exactly 0 for a cut that protects nothing."},
			"verified":          &graphql.Field{Type: graphql.Boolean, Description: "True when fewer paths are listed once the edges this fix cuts are gone from the graph. False when another path takes the place of the one it closes: expectedReduction then says how much risk goes all the same."},
		},
	})

	cutEdgeType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "CutEdge",
		Description: "The edge of an attack path a fix severs.",
		Fields: graphql.Fields{
			"from": &graphql.Field{Type: graphql.String, Resolve: field[remediation.CutEdge](func(c remediation.CutEdge) any { return c.From })},
			"to":   &graphql.Field{Type: graphql.String, Resolve: field[remediation.CutEdge](func(c remediation.CutEdge) any { return c.To })},
			"type": &graphql.Field{Type: graphql.String, Description: "The edge type, e.g. EXPOSES.", Resolve: field[remediation.CutEdge](func(c remediation.CutEdge) any { return c.Type })},
		},
	})

	const (
		kindNote     = "What the file is: k8s-networkpolicy (a NetworkPolicy), terraform, or shell (a script of aws or kubectl commands, for a person to run)."
		completeNote = "True when the file does what the title says as it stands. It can still take away access that something needs, so read it before you apply it. False for a draft: toFill says what is missing."
		toFillNote   = "What to fill in before you apply the file, one short phrase each. Empty when it is complete."
	)
	suggestionType := graphql.NewObject(graphql.ObjectConfig{
		Name: "Remediation",
		Fields: graphql.Fields{
			"cut": &graphql.Field{
				Type:        cutEdgeType,
				Description: "The edge of the path this fix severs - where a reader should cut the kill chain.",
				Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any {
					if s.Cut.From == "" && s.Cut.To == "" {
						return nil
					}
					return s.Cut
				}),
			},
			"title":     &graphql.Field{Type: graphql.String, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Title })},
			"kind":      &graphql.Field{Type: graphql.String, Description: kindNote, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Kind })},
			"filename":  &graphql.Field{Type: graphql.String, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Filename })},
			"content":   &graphql.Field{Type: graphql.String, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Content })},
			"rationale": &graphql.Field{Type: graphql.String, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Rationale })},
			"complete":  &graphql.Field{Type: graphql.Boolean, Description: completeNote, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.Complete() })},
			"toFill":    &graphql.Field{Type: graphql.NewList(graphql.String), Description: toFillNote, Resolve: field[remediation.Suggestion](func(s remediation.Suggestion) any { return s.ToFill })},
			"verification": &graphql.Field{
				Type:        remediationEffectType,
				Description: "What the graph shows without the edges this fix cuts (what-if). It does not read the file: see complete.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					return a.verifyCut(p.Context, p.Source.(remediation.Suggestion).Cuts...)
				},
			},
		},
	})

	detectionType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Detection",
		Description: "Generated detection-as-code (Falco / Sigma) that catches exploitation of this path.",
		Fields: graphql.Fields{
			"kind":      &graphql.Field{Type: graphql.String, Resolve: field[detection.Detection](func(d detection.Detection) any { return d.Kind })},
			"title":     &graphql.Field{Type: graphql.String, Resolve: field[detection.Detection](func(d detection.Detection) any { return d.Title })},
			"filename":  &graphql.Field{Type: graphql.String, Resolve: field[detection.Detection](func(d detection.Detection) any { return d.Filename })},
			"content":   &graphql.Field{Type: graphql.String, Resolve: field[detection.Detection](func(d detection.Detection) any { return d.Content })},
			"rationale": &graphql.Field{Type: graphql.String, Resolve: field[detection.Detection](func(d detection.Detection) any { return d.Rationale })},
		},
	})

	fixType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Fix",
		Description: "One remediation in the optimizer's plan, with the share of critical-path risk it touches.",
		Fields: graphql.Fields{
			"title":       &graphql.Field{Type: graphql.String, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Title })},
			"kind":        &graphql.Field{Type: graphql.String, Description: kindNote, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Kind })},
			"filename":    &graphql.Field{Type: graphql.String, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Filename })},
			"content":     &graphql.Field{Type: graphql.String, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Content })},
			"rationale":   &graphql.Field{Type: graphql.String, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Rationale })},
			"complete":    &graphql.Field{Type: graphql.Boolean, Description: completeNote, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.Complete() })},
			"toFill":      &graphql.Field{Type: graphql.NewList(graphql.String), Description: toFillNote, Resolve: field[plannedFix](func(f plannedFix) any { return f.Suggestion.ToFill })},
			"pathsCut":    &graphql.Field{Type: graphql.NewList(graphql.String), Resolve: field[plannedFix](func(f plannedFix) any { return f.PathsCut })},
			"pathCount":   &graphql.Field{Type: graphql.Int, Description: "How many of the open paths go through what this fix cuts, those of a fix above it left out. Another path between the same two assets can stay open: see openAfter.", Resolve: field[plannedFix](func(f plannedFix) any { return f.PathCount })},
			"riskCovered": &graphql.Field{Type: graphql.Float, Description: "The summed score of those paths.", Resolve: field[plannedFix](func(f plannedFix) any { return f.RiskCovered })},
			"coveragePct": &graphql.Field{Type: graphql.Float, Description: "That sum as a share of the summed score of all open paths, 0-1.", Resolve: field[plannedFix](func(f plannedFix) any { return f.CoveragePct })},
			"openAfter":   &graphql.Field{Type: graphql.Int, Description: "How many open paths are left once this fix and every fix above it in the plan are made, by a search of the graph without what they cut. It counts all open paths, as posture's activePaths does, also in the plan of one application. Counted for the first ten fixes; null for the others, and when there was no time to count.", Resolve: field[plannedFix](func(f plannedFix) any { return f.openAfter() })},
			"verification": &graphql.Field{
				Type:        remediationEffectType,
				Description: "What the graph shows without the edges this fix alone cuts (what-if). It does not read the file: see complete.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					return a.verifyCut(p.Context, p.Source.(plannedFix).Suggestion.Cuts...)
				},
			},
		},
	})

	t.remediationEffectType = remediationEffectType
	t.cutEdgeType = cutEdgeType
	t.suggestionType = suggestionType
	t.detectionType = detectionType
	t.fixType = fixType
}

// ranked is v for a route that is in the ranking, and null for another: kShortestPaths has both.
func ranked(p analyzer.AttackPath, v any) any {
	if p.PriorityLabel == "" {
		return nil
	}
	return v
}

func (a *API) pathTypes(t *schemaTypes) {
	nodeType, stepType, suggestionType, detectionType := t.nodeType, t.stepType, t.suggestionType, t.detectionType

	suppressionType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Suppression",
		Description: "An analyst's triage decision to take this path off the active board (accept-risk | false-positive | mitigating-control | duplicate), with an accountable owner and optional expiry.",
		Fields: graphql.Fields{
			"reason":    &graphql.Field{Type: graphql.String, Resolve: field[suppress.Record](func(r suppress.Record) any { return string(r.Reason) })},
			"owner":     &graphql.Field{Type: graphql.String, Resolve: field[suppress.Record](func(r suppress.Record) any { return r.Owner })},
			"note":      &graphql.Field{Type: graphql.String, Resolve: field[suppress.Record](func(r suppress.Record) any { return r.Note })},
			"createdAt": &graphql.Field{Type: graphql.String, Resolve: field[suppress.Record](func(r suppress.Record) any { return r.CreatedAt.UTC().Format(time.RFC3339) })},
			"expiresAt": &graphql.Field{Type: graphql.String, Resolve: field[suppress.Record](func(r suppress.Record) any {
				if r.ExpiresAt == nil {
					return nil
				}
				return r.ExpiresAt.UTC().Format(time.RFC3339)
			})},
		},
	})

	ticketType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Ticket",
		Description: "An owned, tracked unit of remediation work for this path - the closed-loop accountability a generated fix lacks.",
		Fields: graphql.Fields{
			"id":          &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return t.ID })},
			"owner":       &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return t.Owner })},
			"title":       &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return t.Title })},
			"status":      &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return string(t.Status) })},
			"externalUrl": &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return t.ExternalURL })},
			"createdAt":   &graphql.Field{Type: graphql.String, Resolve: field[ticket.Ticket](func(t ticket.Ticket) any { return t.CreatedAt.UTC().Format(time.RFC3339) })},
			"sentAt": &graphql.Field{
				Type:        graphql.String,
				Description: "When the tracker in TICKET_WEBHOOK_URL took the ticket (RFC 3339). Null when it did not, or when that is not known: there was no tracker, or an earlier release opened the ticket.",
				Resolve: field[ticket.Ticket](func(t ticket.Ticket) any {
					if t.SentAt == nil {
						return nil
					}
					return t.SentAt.UTC().Format(time.RFC3339)
				}),
			},
			"sendError": &graphql.Field{
				Type:        graphql.String,
				Description: "Why the tracker does not have the ticket, as of the last try. Null when it has it, or when that is not known. A POST /tickets for the same path sends the ticket again.",
				Resolve: field[ticket.Ticket](func(t ticket.Ticket) any {
					if t.SendError == "" {
						return nil
					}
					return t.SendError
				}),
			},
			"closedAt": &graphql.Field{Type: graphql.String, Description: "When the ticket was closed. Null while it is open.", Resolve: field[ticket.Ticket](func(t ticket.Ticket) any {
				if t.ClosedAt == nil {
					return nil
				}
				return t.ClosedAt.UTC().Format(time.RFC3339)
			})},
		},
	})

	validationType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Validation",
		Description: "A red-team/BAS verdict on whether this path is real: confirmed | refuted | partial - the evidence that turns a modeled path into a tested one.",
		Fields: graphql.Fields{
			"outcome":  &graphql.Field{Type: graphql.String, Resolve: field[validation.Record](func(r validation.Record) any { return string(r.Outcome) })},
			"source":   &graphql.Field{Type: graphql.String, Description: "The BAS tool or tester that produced the verdict.", Resolve: field[validation.Record](func(r validation.Record) any { return r.Source })},
			"evidence": &graphql.Field{Type: graphql.String, Resolve: field[validation.Record](func(r validation.Record) any { return r.Evidence })},
			"testedAt": &graphql.Field{Type: graphql.String, Resolve: field[validation.Record](func(r validation.Record) any { return r.TestedAt.UTC().Format(time.RFC3339) })},
		},
	})

	profileScoreType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "ProfileScore",
		Description: "A path's success probability against one attacker profile (commodity/criminal/apt): the conditional product ∏ p(e|c), with that profile's threat-model prior.",
		Fields: graphql.Fields{
			"profile": &graphql.Field{Type: graphql.String, Resolve: field[analyzer.ProfileScore](func(s analyzer.ProfileScore) any { return s.Profile })},
			"prior":   &graphql.Field{Type: graphql.Float, Description: "Threat-model weight P(c) for this profile (sums to 1 across profiles).", Resolve: field[analyzer.ProfileScore](func(s analyzer.ProfileScore) any { return s.Prior })},
			"score":   &graphql.Field{Type: graphql.Float, Description: "∏ p(e|c): how likely *this* attacker class walks the whole path.", Resolve: field[analyzer.ProfileScore](func(s analyzer.ProfileScore) any { return s.Score })},
		},
	})

	orNull := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	fixPullRequestType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "FixPullRequest",
		Description: "What POST /remediation/pr can do for a path.",
		Fields: graphql.Fields{
			"repository": &graphql.Field{Type: graphql.String, Description: "Where the pull request goes: the repository that an asset of the path was reported with (?slug= at /ingest). Null when none was.", Resolve: field[fixPullRequest](func(f fixPullRequest) any { return orNull(f.repository) })},
			"blocked":    &graphql.Field{Type: graphql.String, Description: "Why no pull request can be opened, in one sentence. Null when one can.", Resolve: field[fixPullRequest](func(f fixPullRequest) any { return orNull(f.blocked) })},
		},
	})

	pathType := graphql.NewObject(graphql.ObjectConfig{
		Name: "AttackPath",
		Fields: graphql.Fields{
			"id":               &graphql.Field{Type: graphql.String, Description: "Made of the assets the path goes through, and the same as long as they are. A pod counts as the workload that runs it, and an instance of an Auto Scaling group as the group, so a rollout does not change it.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ID })},
			"score":            &graphql.Field{Type: graphql.Float, Description: "The probability that somebody who tries walks the whole route: its hops' probabilities multiplied as if they were independent, those of one weight_cause counted once. The figure that is shown, that goes into priority, and that a test of the route is graded against. mixtureScore is the same for an attacker whose skill counts on every hop.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.Score })},
			"runtimeConfirmed": &graphql.Field{Type: graphql.Boolean, Description: "True while a runtime alert on one of the route's assets counts as live (see Node.runtimeAlert). The assets say when it fired.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.RuntimeConfirmed })},
			"directAccess":     &graphql.Field{Type: graphql.Boolean, Description: "True for a crown jewel the attacker holds without crossing an edge - a bucket anyone may read, a role any principal may assume. Its path is the jewel alone: no steps, score 1. Reachable is not held: an internet-facing database that still wants a password has no such path.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.DirectAccess })},
			"entry":            &graphql.Field{Type: graphql.String, Description: "How an attack gets in at the first asset. internet: the internet reaches it. public: anyone may use it, as a bucket anyone may read. credential: its credentials may have leaked, which SEED_IAM_USERS=true assumes of every IAM user; nobody has seen it.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return string(p.Entry()) })},
			"confidence":       &graphql.Field{Type: graphql.Float, Description: "How much to trust this path's score given how its edge weights were derived (mean hop weight-confidence, [0,1]).", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.Confidence })},
			"confidenceLabel":  &graphql.Field{Type: graphql.String, Description: "Qualitative band for the score's trustworthiness: high|medium|low - an honest answer to \"why this %?\" instead of false precision.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ConfidenceLabel })},
			"scoreUpperBound":  &graphql.Field{Type: graphql.Float, Description: "The path score if its hops share a common cause rather than being independent: the weakest hop's probability (the comonotonic upper bound). The headline score multiplies hops as if independent - a lower bound under positive correlation - so the true exploitability lies in [score, scoreUpperBound]. A wide gap means the independence assumption matters.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ScoreUpperBound })},
			"correlatedHops":   &graphql.Field{Type: graphql.Boolean, Description: "True when two or more hops rest on the same weight basis - a concrete reason the hops may not be independent, so the score/scoreUpperBound band is grounded rather than theoretical. Does not change the score.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.CorrelatedHops })},
			"posteriorMean":    &graphql.Field{Type: graphql.Float, Description: "The mean of the ONE coherent posterior of the path's success probability: a single Monte Carlo composing epistemic uncertainty (each hop a Beta posterior) with the attacker-capability mixture (Σ_c P(c)·∏ p(e|c)). It is the point estimate [scoreCiLow, scoreCiHigh] brackets, and it even corrects the Jensen gap the plug-in mixtureScore ignores. It sits inside its interval. mixtureScore lies between score and scoreUpperBound whatever ATTACKER_PROFILE_PRIORS says; this figure is sampled, so it can lie outside the two.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.PosteriorMean })},
			"scoreCiLow":       &graphql.Field{Type: graphql.Float, Description: "Lower bound of the 90% credible interval of the unified posterior (posteriorMean): it composes *epistemic* uncertainty (each hop a Beta posterior whose width reflects its evidence) with the *attacker-capability* mixture, so one interval brackets the correlation-aware score rather than the bare independent product.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ScoreCILow })},
			"scoreCiHigh":      &graphql.Field{Type: graphql.Float, Description: "Upper bound of the 90% credible interval of the unified posterior (see scoreCiLow/posteriorMean). Wide ⇒ the score rests on soft inputs; narrow ⇒ evidence-backed. posteriorMean always lies inside.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ScoreCIHigh })},
			"mixtureScore":     &graphql.Field{Type: graphql.Float, Description: "The deterministic plug-in of the attacker-capability mixture, Σ P(c)·∏ p(e|c) at the point probabilities (the fast closed form; posteriorMean is its sampled, epistemic-aware counterpart). See profileScores for the per-profile breakdown.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.MixtureScore })},
			"profileScores":    &graphql.Field{Type: graphql.NewList(profileScoreType), Description: "Per-attacker-profile success probability ∏ p(e|c) with that profile's prior - the \"72% vs an APT, 18% vs commodity\" breakdown. A path trivial for an APT but hard for a commodity actor reads very differently here than from the single naive score. This is an interpretive lens, not the triage axis: the ordering to work through is `priority`.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.ProfileScores })},
			"priority":         &graphql.Field{Type: graphql.Float, Description: "Composite triage priority [0,100] blending exploitability (score) and trust (confidence) with corroboration (runtime-confirmed, KEV on path), target sensitivity (classified > tagged > inferred jewel), and entry blast radius. Paths are returned priority-first, so attackPaths(limit:N) is the actionable Top-N. Null for a route of kShortestPaths that is in no ranking.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return ranked(p, p.Priority) })},
			"priorityLabel":    &graphql.Field{Type: graphql.String, Description: "Priority band: P1 (≥70) | P2 (≥40) | P3 - the \"fix these first\" bucket. A fact about the route (see priorityReason) lifts it to P1; a red-team/BAS verdict re-bands it where paths are listed: confirmed to P1, refuted to P3 unless a runtime alert or open access contradicts the test. Null where priority is.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return ranked(p, p.PriorityLabel) })},
			"priorityFactors":  &graphql.Field{Type: graphql.NewList(graphql.String), Description: "Human-readable reasons behind the priority (e.g. \"runtime-confirmed (active)\", \"KEV on path\", \"classified PII target\", \"entry shared by N paths\", \"confirmed by caldera\") - explainable triage, not a black-box rank.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.PriorityFactors })},
			"priorityReason": &graphql.Field{Type: graphql.String, Description: "Why the path is in its band, in one sentence, when a fact put it there rather than the blended number: a runtime alert on the route, an asset open to anyone, a known-exploited weakness on a likely route, a likely route, scored on more than default weights, into a high-value asset, or a red-team/BAS verdict. Null when the band is the blend's alone.", Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any {
				if p.PriorityReason == "" {
					return nil
				}
				return p.PriorityReason
			})},
			"nodes": &graphql.Field{Type: graphql.NewList(nodeType), Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return p.Nodes })},
			"steps": &graphql.Field{Type: graphql.NewList(stepType), Resolve: field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return stepViews(p) })},
			"suppressed": &graphql.Field{
				Type:        graphql.Boolean,
				Description: "True when an in-force triage decision hides this path from the active board.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					ap := p.Source.(analyzer.AttackPath)
					_, ok, err := a.view(p.Context).suppression(ap.ID)
					if err != nil {
						return nil, err
					}
					return ok, nil
				},
			},
			"suppression": &graphql.Field{
				Type:        suppressionType,
				Description: "The triage decision in force for this path, if any.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					ap := p.Source.(analyzer.AttackPath)
					rec, ok, err := a.view(p.Context).suppression(ap.ID)
					if err != nil {
						return nil, err
					}
					if ok {
						return rec, nil
					}
					return nil, nil
				},
			},
			"firstSeen": &graphql.Field{
				Type:        graphql.String,
				Description: "When this path was first observed (RFC3339). Null until history has recorded a pass.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					rec, ok, err := a.view(p.Context).pathHistory(p.Source.(analyzer.AttackPath).ID)
					if err != nil || !ok {
						return nil, err
					}
					return rec.FirstSeen.UTC().Format(time.RFC3339), nil
				},
			},
			"openForSeconds": &graphql.Field{
				Type:        graphql.Int,
				Description: "How long this path has been continuously open, in seconds (since first_seen of the current occurrence).",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					rec, ok, err := a.view(p.Context).pathHistory(p.Source.(analyzer.AttackPath).ID)
					if err != nil || !ok {
						return nil, err
					}
					return int(max(0, time.Since(rec.FirstSeen)).Seconds()), nil // the clock can be set back
				},
			},
			"reopens": &graphql.Field{
				Type:        graphql.Int,
				Description: "How many times this path resolved and then came back - a flapping/regression signal.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					rec, _, err := a.view(p.Context).pathHistory(p.Source.(analyzer.AttackPath).ID)
					if err != nil {
						return nil, err
					}
					return rec.Reopens, nil
				},
			},
			"ticket": &graphql.Field{
				Type:        ticketType,
				Description: "The open remediation ticket for this path, if one has been raised.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					tk, ok, err := a.view(p.Context).openTicket(p.Source.(analyzer.AttackPath).ID)
					if err != nil {
						return nil, err
					}
					if ok {
						return tk, nil
					}
					return nil, nil
				},
			},
			"lapsedSuppression": &graphql.Field{
				Type:        suppressionType,
				Description: "The last triage decision on this path, when its time has run out and the path is back on the board. Null when there was none, and while one is in force.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					past, err := a.view(p.Context).past()
					if r, ok := past.lapsed[p.Source.(analyzer.AttackPath).ID]; ok && err == nil {
						return r, nil
					}
					return nil, err
				},
			},
			"closedTicket": &graphql.Field{
				Type:        ticketType,
				Description: "The last remediation ticket for this path, when it was closed and the path is listed all the same. Null when there was none, and while one is open.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					past, err := a.view(p.Context).past()
					if t, ok := past.closed[p.Source.(analyzer.AttackPath).ID]; ok && err == nil {
						return t, nil
					}
					return nil, err
				},
			},
			"validation": &graphql.Field{
				Type:        validationType,
				Description: "The latest red-team/BAS verdict on whether this path is real, if it has been tested. A verdict on its asset alone (scope target: reached, or not, by whatever route) is none on the path.",
				Resolve: func(p graphql.ResolveParams) (any, error) {
					v, ok, err := a.view(p.Context).verdict(p.Source.(analyzer.AttackPath).ID)
					if err != nil {
						return nil, err
					}
					if ok {
						return v, nil
					}
					return nil, nil
				},
			},
			"remediations": &graphql.Field{
				Type:        graphql.NewList(suggestionType),
				Description: "Generated files (a NetworkPolicy, Terraform or a script) that cut an edge of this path.",
				Resolve:     field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return remediation.Generate(p) }),
			},
			"fixPullRequest": &graphql.Field{
				Type:        fixPullRequestType,
				Description: "Whether these files can be opened as a pull request (POST /remediation/pr), and in which repository.",
				Resolve:     field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return a.fixPullRequestOf(p) }),
			},
			"detections": &graphql.Field{
				Type:        graphql.NewList(detectionType),
				Description: "Generated Falco/Sigma rules that detect exploitation of this path.",
				Resolve:     field[analyzer.AttackPath](func(p analyzer.AttackPath) any { return detection.Generate(p) }),
			},
		},
	})

	edgeCutInput := graphql.NewInputObject(graphql.InputObjectConfig{
		Name:        "EdgeCutInput",
		Description: "An edge to remove in a what-if. `from`/`to` accept a node id, or a name that one asset has: a name that several have is refused, with their ids. `type` is optional (empty matches any edge between the pair). It is removed for every replica of the two.",
		Fields: graphql.InputObjectConfigFieldMap{
			"from": &graphql.InputObjectFieldConfig{Type: graphql.NewNonNull(graphql.String)},
			"to":   &graphql.InputObjectFieldConfig{Type: graphql.NewNonNull(graphql.String)},
			"type": &graphql.InputObjectFieldConfig{Type: graphql.String},
		},
	})

	t.suppressionType = suppressionType
	t.ticketType = ticketType
	t.validationType = validationType
	t.profileScoreType = profileScoreType
	t.pathType = pathType
	t.edgeCutInput = edgeCutInput
}

func (a *API) pathQueries(t *schemaTypes) graphql.Fields {
	fixType, pathType, violationType, riskSimulationType, whatIfResultType, edgeCutInput := t.fixType, t.pathType, t.violationType, t.riskSimulationType, t.whatIfResultType, t.edgeCutInput
	return graphql.Fields{
		"attackPaths": &graphql.Field{
			Type:        graphql.NewList(pathType),
			Description: "Critical attack paths from the latest analysis pass, ranked by composite triage priority (P1 first), so limit:N is the actionable Top-N. Lists the likeliest path from each entry to each crown jewel and, after one that is suppressed or refuted, the next likeliest between the two. Optionally scoped to one application and capped.",
			Args: graphql.FieldConfigArgument{
				"app":    &graphql.ArgumentConfig{Type: graphql.String, Description: "Only paths touching this application (repo_slug or app tag)."},
				"limit":  &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 0, Description: "Return at most this many paths; 0 (the default) returns them all."},
				"offset": &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 0, Description: "Skip this many paths from the top of the ranking before limit applies, so offset += limit pages through it. Past the end is an empty list."},

				"id":         &graphql.ArgumentConfig{Type: graphql.String, Description: "Only the path with this id, wherever it ranks. An empty list when no path listed now has it."},
				"suppressed": &graphql.ArgumentConfig{Type: graphql.Boolean, Description: "false: only the paths without a triage decision in force, so limit counts open paths. true: only those with one. Left out: both."},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				paths := a.view(p.Context).shownPaths()
				app, _ := p.Args["app"].(string)
				if app != "" {
					filtered := paths[:0:0]
					for _, ap := range paths {
						if pathMatchesApp(ap, app) {
							filtered = append(filtered, ap)
						}
					}
					paths = filtered
				}
				if id, ok := p.Args["id"].(string); ok {
					at := slices.IndexFunc(paths, func(ap analyzer.AttackPath) bool { return ap.ID == id })
					paths = paths[max(at, 0) : at+1] // none when it is not there
				}
				if want, ok := p.Args["suppressed"].(bool); ok {
					suppressed, err := a.view(p.Context).suppressions()
					if err != nil {
						return nil, err
					}
					paths = slices.DeleteFunc(slices.Clone(paths), func(ap analyzer.AttackPath) bool {
						_, is := suppressed[ap.ID]
						return is != want
					})
				}
				// After the scope, before the cap: a page is a window on the ranking the
				// caller asked for, not on the whole environment's.
				if offset, _ := p.Args["offset"].(int); offset > 0 {
					paths = paths[min(offset, len(paths)):]
				}
				if limit, _ := p.Args["limit"].(int); limit > 0 && limit < len(paths) {
					paths = paths[:limit]
				}
				a.auditView(p.Context, "view.attack_paths", map[string]any{
					"count": len(paths), "app": app, "paths": pathIDsCapped(paths, 200),
				})
				return paths, nil
			},
		},
		"kShortestPaths": &graphql.Field{
			Type:        graphql.NewList(pathType),
			Description: "The top-k highest-probability routes to a crown jewel (Yen's algorithm), so cutting the single best path doesn't hide the alternates. A route that attackPaths lists too comes as it stands there. Another one is in no ranking, so its priority and priorityLabel are null.",
			Args: graphql.FieldConfigArgument{
				"target": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String), Description: "Crown-jewel node id, or a name that one asset has. A name that several assets have is refused, with their ids; so is one that no asset has."},
				"from":   &graphql.ArgumentConfig{Type: graphql.String, Description: "Optional seed node id or name, as for target; default = every internet-exposed seed."},
				"k":      &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 5},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				snap, err := a.view(p.Context).snapshot()
				if err != nil {
					return nil, err
				}
				targetRef := p.Args["target"].(string)
				target, err := resolveNodeRef(snap, targetRef)
				if err != nil {
					return nil, fmt.Errorf("target: %w", err)
				}
				from, _ := p.Args["from"].(string)
				k, _ := p.Args["k"].(int)
				// Clamp k. Yen's algorithm is O(k · n · (m + n log n)), so k is a
				// direct multiplier on server work supplied by the caller - the same
				// hazard `iterations` and `cuts` are already bounded against. It was
				// the one cost argument left unbounded.
				if k > maxShortestPaths {
					k = maxShortestPaths
				}
				fromID, err := resolveNodeRef(snap, from)
				if err != nil {
					return nil, fmt.Errorf("from: %w", err)
				}
				v, err := a.heavy(p.Context, fmt.Sprintf("kshortest|%s|%s|%d", fromID, target, k), func(ctx context.Context) (any, error) {
					return analyzer.KShortestToTarget(ctx, snap, fromID, target, k)
				})
				if err != nil {
					return nil, err
				}
				// The same route is the same answer in both lists. The answer of heavy is shared.
				paths := slices.Clone(v.([]analyzer.AttackPath))
				listed := map[string]analyzer.AttackPath{}
				for _, ap := range a.view(p.Context).shownPaths() {
					listed[ap.ID] = ap
				}
				for i := range paths {
					if ap, ok := listed[paths[i].ID]; ok {
						paths[i] = ap
					}
				}
				a.auditView(p.Context, "view.attack_paths", map[string]any{
					"query": "kShortestPaths", "target": targetRef, "count": len(paths), "paths": pathIDsCapped(paths, 200),
				})
				return paths, nil
			},
		},
		"remediationPlan": &graphql.Field{
			Type:        graphql.NewList(fixType),
			Description: "Optimized remediation plan: the fewest fixes that touch every open path a fix is generated for, the one that touches the most risk first (greedy choke-point set-cover). A suppressed path has no fix here. Optionally scoped to one application.",
			Args: graphql.FieldConfigArgument{
				"app":   &graphql.ArgumentConfig{Type: graphql.String, Description: "Only consider paths touching this application."},
				"title": &graphql.ArgumentConfig{Type: graphql.String, Description: "Return only the fix with this title - the way to ask for one fix's verification without paying for every fix's."},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				app, _ := p.Args["app"].(string)
				plan, err := a.view(p.Context).plan(app)
				if err != nil {
					return nil, err
				}
				// The plan is ranked over all paths first and filtered after, so the one
				// fix returned carries the same rank, coverage and cut as in the full plan.
				if title, _ := p.Args["title"].(string); title != "" {
					one := plan[:0:0]
					for _, f := range plan {
						if f.Suggestion.Title == title {
							one = append(one, f)
						}
					}
					plan = one
				}
				return plan, nil
			},
		},
		"whatIf": &graphql.Field{
			Type:        whatIfResultType,
			Description: "Simulate cutting a set of edges (remediation): surviving attack paths and the quantified risk reduction.",
			Args: graphql.FieldConfigArgument{
				"cuts":       &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(edgeCutInput)))},
				"iterations": &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 0},
				"seed":       &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 1},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				snap, err := a.view(p.Context).snapshot()
				if err != nil {
					return nil, err
				}
				cuts, err := parseCuts(p.Args["cuts"], func(ref string) (string, error) { return resolveNodeRef(snap, ref) })
				if err != nil {
					return nil, err
				}
				iters, _ := p.Args["iterations"].(int)
				if iters > maxRiskIterations {
					iters = maxRiskIterations
				}
				seed, _ := p.Args["seed"].(int)
				decided, err := a.view(p.Context).decided()
				if err != nil {
					return nil, err
				}
				return a.heavy(p.Context, fmt.Sprintf("whatif|%v|%d|%d", cuts, iters, seed), func(ctx context.Context) (any, error) {
					seed := uint64(seed) // #nosec G115 -- PRNG seed; any 64-bit value is acceptable
					before, err := analyzer.SimulateRisk(ctx, snap, iters, seed)
					if err != nil {
						return nil, err
					}
					return analyzer.WhatIfFromWith(ctx, snap, before, cuts, iters, seed, analyzer.RiskOptions{Decided: decided})
				})
			},
		},
		"invariantViolations": &graphql.Field{
			Type:        graphql.NewList(violationType),
			Description: "Architectural policy invariants currently violated: each asset that breaks one, once per invariant.",
			Args: graphql.FieldConfigArgument{
				"limit": &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 0, Description: "Return at most this many for each invariant; 0 (the default) returns them all."},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				limit, _ := p.Args["limit"].(int)
				return firstOfEach(a.view(p.Context).violations(), limit), nil
			},
		},
		"riskSimulation": &graphql.Field{
			Type:        riskSimulationType,
			Description: "Monte Carlo quantification of crown-jewel compromise probability over the current graph - over the caller's part of it, for a caller limited to some applications.",
			Args: graphql.FieldConfigArgument{
				"iterations": &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 0, Description: "Trials (default 2000, capped at 50000)."},
				"seed":       &graphql.ArgumentConfig{Type: graphql.Int, DefaultValue: 1, Description: "RNG seed for reproducibility."},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				iters, _ := p.Args["iterations"].(int)
				seed, _ := p.Args["seed"].(int)
				// Default args → serve the cached per-pass simulation (the
				// dashboard's hot path); custom args → compute on demand.
				if iters <= 0 && seed == 1 {
					return a.view(p.Context).latestRisk()
				}
				if iters > maxRiskIterations {
					iters = maxRiskIterations
				}
				// Read outside the analysis: the snapshot is cached for the whole request
				// by whoever loads it first, and a load under the analysis's deadline
				// could cache that deadline's error for every field after it.
				snap, err := a.view(p.Context).snapshot()
				if err != nil {
					return nil, err
				}
				return a.heavy(p.Context, fmt.Sprintf("risk|%d|%d", iters, seed), func(ctx context.Context) (any, error) {
					// The request's context, not Background: when the request is
					// abandoned or its deadline passes, the simulation stops instead of
					// running a core to completion for an answer nobody will read.
					return analyzer.SimulateRisk(ctx, snap, iters, uint64(seed)) // #nosec G115 -- PRNG seed; any 64-bit value is acceptable
				})
			},
		},
	}
}

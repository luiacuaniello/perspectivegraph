// Minimal GraphQL client for the PerspectiveGraph BFF. In dev, requests to /graphql
// are proxied to the Go backend by Vite (see vite.config.ts).

const ENDPOINT = "/graphql";

export interface Node {
  id: string;
  label: string;
  name: string;
  // What it is in its cluster, where the label is wider: ClusterRole or Role for an IAM_Role.
  // A role without one is a cloud account's, or comes from an engine that does not say.
  k8sKind?: string | null;
  internetExposed: boolean;
  // What the internet reaches, port by port ("tcp/22, tcp/443"), and the part of it that
  // is a remote shell, a control plane or a database. Absent when no source says.
  exposedPorts?: string | null;
  // What that was decided on: "security groups, address, route, network ACL", or fewer.
  exposureBasis?: string | null;
  exposedManagementPorts?: string | null;
  crownJewel: boolean;
  crownJewelBasis?: string | null;
  classification?: string | null;
  // Cloud account the asset lives in. Present once the estate ingests more than one:
  // native identifiers (i-…, sg-…) are unique only within an account, so this is what
  // tells two same-named assets apart on a multi-account estate.
  account?: string | null;
  // Where it is, for a reader of two names alike: "namespace payments, cluster prod". Absent
  // when no source says.
  place?: string | null;
  // True when a secret value was redacted out of this node's properties at ingest
  // (data hygiene - the attack map keeps the finding, not the credential).
  secretsScrubbed?: boolean | null;
  runtimeAlert: boolean;
  // When it fired. An older engine does not say.
  runtimeAlertAt?: string | null;
  severity?: string | null;
  cvss?: number | null;
  kev?: boolean | null;
  epss?: number | null;
  // Identity-resolution provenance: set when this node's identity/join was
  // *inferred* by the resolver. resolutionConfidence < 1 ⇒ a heuristic
  // correlation an analyst should verify.
  resolutionMethod?: string | null;
  resolutionConfidence?: number | null;
  resolutionAlias?: string | null;
  // Supply-chain trust (images). signed: null = never assessed, false = verified
  // unsigned (a tampering vector), true = signature verified.
  signed?: boolean | null;
  slsaLevel?: number | null;
  sbomComponents?: number | null;
}

// AttackTechnique is the MITRE ATT&CK technique a hop maps to (heuristic).
export interface AttackTechnique {
  id: string; // e.g. T1190 or T1078.004
  name: string;
  tactic: string;
  tacticId: string;
  url: string;
}

export interface Edge {
  type: string;
  from: string;
  to: string;
  probability: number;
  attack?: AttackTechnique | null;
}

export interface Step {
  edgeType: string;
  from: string;
  to: string;
  probability: number;
  // Set when this hop's join was inferred by the resolver (e.g. container→image).
  // resolutionConfidence < 1 ⇒ a heuristic correlation to verify.
  resolutionMethod?: string | null;
  resolutionConfidence?: number | null;
  // Where this hop's probability came from: kev|epss|runtime (evidence) vs
  // cvss|severity|heuristic (estimate), and how much to trust it.
  weightBasis?: string | null;
  weightConfidence?: number | null;
  // MITRE ATT&CK technique this hop corresponds to (null for structural hops).
  attack?: AttackTechnique | null;
  // What gives this hop, as its source found it, and what the source could not settle about it.
  reason?: string | null;
  unverified?: string | null;
}

// CutEdge is the edge of a path a fix severs - where the kill chain is cut.
export interface CutEdge {
  from: string;
  to: string;
  type: string;
}

export interface Remediation {
  title: string;
  kind: string;
  filename: string;
  rationale: string;
  content: string;
  cut?: CutEdge | null;
  // Whether the file does what the title says as it stands and, for a draft, what to fill in
  // first. An engine older than the two does not say.
  complete?: boolean | null;
  toFill?: string[] | null;
}

export interface Detection {
  kind: string; // "falco" | "sigma"
  title: string;
  filename: string;
  content: string;
  rationale: string;
}

// Reason is the closed set of triage dispositions (mirrors internal/suppress).
export type SuppressionReason =
  | "accept-risk"
  | "false-positive"
  | "mitigating-control"
  | "duplicate";

export interface Suppression {
  reason: SuppressionReason;
  owner: string;
  note?: string | null;
  createdAt: string;
  expiresAt?: string | null;
}

// RemediationEffect is the verified, simulated impact of applying a fix.
export interface RemediationEffect {
  removedEdges: number;
  pathsBefore: number;
  pathsAfter: number;
  pathsEliminated: number;
  riskReductionPct: number;
  // Drop in the expected number of crown jewels compromised. Unlike riskReductionPct it
  // does not saturate while another jewel is open to anyone.
  expectedReduction?: number | null;
  verified: boolean;
}

export interface Ticket {
  id: string;
  owner: string;
  title?: string;
  status: "open" | "closed";
  externalUrl?: string | null;
  // Why the tracker in TICKET_WEBHOOK_URL does not have it, when that is known.
  sendError?: string | null;
  createdAt?: string;
  closedAt?: string | null;
}

export type ValidationOutcome = "confirmed" | "refuted" | "partial" | "missed";

export interface Validation {
  outcome: ValidationOutcome;
  source: string;
  evidence?: string | null;
  testedAt?: string;
}

export interface ValidationMetrics {
  confirmed: number;
  refuted: number;
  partial: number;
  missed: number;
  tested: number;
  precision?: number | null; // null until any confirmed/refuted
  recall?: number | null; // null until any confirmed/missed
  // Outcomes on routes the engine did not list when they were recorded: no figure counts them,
  // unless there are no others (unlistedCounted). Absent from an engine older than the fields.
  unlisted?: number;
  unlistedCounted?: boolean;
}

// One bucket of the reliability diagram: of tested paths predicted in [low,high),
// meanPredicted is their average forecast and observedRate the fraction confirmed.
export interface ReliabilityBin {
  low: number;
  high: number;
  count: number;
  meanPredicted: number;
  observedRate: number;
}

// Calibration over a subset of verdicts (correlated/independent hops, long/short
// paths) - localizes WHERE a residual error lives, to attribute it to a cause (#6).
export interface CalibrationSegment {
  name: string;
  samples: number;
  brier: number;
  ece: number;
  meanPredicted: number;
  observedRate: number;
  verdict: string;
}

// Detection-axis summary (#7): of reachable (confirmed) paths, how often caught.
export interface DetectionStats {
  tested: number;
  detected: number;
  detectionRate: number;
  highScoreTested: number;
  highScoreDetectionRate: number;
}

// Probability calibration over tested verdicts - the demo→production artifact:
// does a path scored 0.8 actually confirm ~80% of the time? Brier/ECE + diagram,
// plus the diagnostics that decide whether to recalibrate or build a better model.
// Discrimination: does a score ORDER confirmed paths above refuted ones? AUC is the
// probability a confirmed path outranks a refuted one (ties count half); 0.5 is a coin.
// auc/aucLow/aucHigh are null until there is at least one of each class - never 0, which
// would read as a perfectly inverted order.
export interface Discrimination {
  positives: number;
  negatives: number;
  auc?: number | null;
  aucLow?: number | null;
  aucHigh?: number | null;
  verdict: string; // discriminates | indistinguishable-from-chance | inverted | insufficient-data
  hasData: boolean;
}

export interface Calibration {
  samples: number;
  brier: number; // mean (predicted-observed)², lower is better
  logLoss: number;
  ece: number; // expected calibration error, lower is better
  meanPredicted: number;
  observedRate: number;
  recommendedScale?: number | null; // advisory rescale; null until enough samples
  verdict: string; // well-calibrated | calibrated-on-average | overconfident | underconfident | insufficient-data
  hasData: boolean;
  bins: ReliabilityBin[];
  // Diagnostics: the Brier a monotone rescale can reach (the floor), where residual
  // error concentrates (segments), how often reachable paths are caught (detection),
  // and the one-line gate recommendation.
  brierRecalibrated?: number | null;
  segments?: CalibrationSegment[] | null;
  detection?: DetectionStats | null;
  diagnosis?: string | null;
  // Whether the verdict store survives a restart (VALIDATIONS_PATH set). False ⇒ the
  // calibration dataset is in-memory and lost on restart.
  persistent?: boolean | null;
  // The edge-scoped track: per-CVE hop probabilities, sealed before the outcome existed
  // and graded a window later against whether that CVE became known-exploited. It builds
  // itself from public feeds, so it can carry evidence on an install that has no red
  // team. Null until the first window closes. It deliberately has no recommendedScale:
  // the graded event (CISA catalogues the CVE) is narrower than the modelled one (an
  // attacker traverses this hop), so its level must not be read as advice.
  edge?: Calibration | null;
  // Whether this track's own score orders confirmed verdicts above refuted ones.
  discrimination?: Discrimination | null;
  // Whether the triage ORDER (Priority) does - the ranking an operator works through.
  // Null until a verdict carries a Priority captured when it was recorded.
  priorityDiscrimination?: Discrimination | null;
}

// A lab's latest run, built into the backend: how this version's rules were checked against
// a referee - AWS on a real account, or a benchmark someone else built - a fact about the
// engine, not about the estate it reads.
export interface LabCheck {
  case: string;
  question: string;
  referee: string;
  // AWS's answer, in a lab AWS settles; answer holds the referee's answer in every lab.
  aws?: string | null;
  answer?: string | null;
  engine: string;
  verdict: "agree" | "disagree" | "unsettled";
  note?: string | null;
}

export interface LabRun {
  lab: string;
  title: string;
  // Who settles the checks: "AWS", or the benchmark a lab puts the engine to.
  authority?: string | null;
  command: string;
  region: string;
  engine: string;
  ranAt: string;
  cost: string;
  agreed: number;
  disagreed: number;
  unsettled: number;
  checks: LabCheck[];
}

// One sample of the calibration trend: the headline numbers at a point in time, so a
// calibration program can watch the evidence accumulate.
export interface CalibrationTrendPoint {
  at: string;
  brier: number;
  ece: number;
  samples: number;
}

// A path's success probability against one attacker profile (commodity/criminal/apt):
// the conditional product ∏ p(e|c), with that profile's threat-model prior.
export interface ProfileScore {
  profile: string;
  prior: number;
  score: number;
}

export interface AttackPath {
  id: string;
  score: number;
  runtimeConfirmed: boolean;
  // A crown jewel open to anyone (public-read bucket, role any principal may assume):
  // its path is the jewel alone, no steps, score 1.
  directAccess?: boolean | null;
  // How an attack gets in at the first asset: "internet", "public" - anyone may use it - or
  // "credential": its credentials may have leaked, a premise and no finding. An older engine
  // does not say.
  entry?: string | null;
  // How much to trust `score` given how its edge weights were derived, and the
  // qualitative band (high|medium|low) - honesty about probability provenance.
  confidence?: number | null;
  confidenceLabel?: string | null;
  // Independence honesty: `score` is the product of the hops (assumes they're
  // independent). `scoreUpperBound` is the weakest hop - the score if the hops
  // share a common cause - so the true exploitability lies in [score, upper].
  // `correlatedHops` flags when two hops rest on the same basis (band is real).
  scoreUpperBound?: number | null;
  correlatedHops?: boolean | null;
  // Bayesian credible interval on `score` (90%): each hop's probability is a Beta
  // posterior whose width reflects how much evidence backs it, propagated through
  // the mixture of attackers below. Distinct from scoreUpperBound's correlation band.
  // The mean of that mixture sits inside; the point score need not.
  scoreCiLow?: number | null;
  scoreCiHigh?: number | null;
  // Attacker-profile mixture: `score` marginalized over a latent attacker-capability
  // variable, Σ P(c)·∏ p(e|c). Conditioning on a profile makes independence honest
  // within it; marginalizing reintroduces the correlation the bare product drops.
  // profileScores is the per-profile breakdown ("72% vs an APT, 18% vs commodity").
  mixtureScore?: number | null;
  profileScores?: ProfileScore[] | null;
  // Composite triage priority [0,100] (P1/P2/P3) with explainable factors -
  // paths arrive priority-first, so the list leads with what to fix today.
  priority?: number | null;
  priorityLabel?: string | null;
  priorityFactors?: string[] | null;
  // Why the path is in its band, when a fact put it there (a runtime alert, open access,
  // a KEV on a likely route, a red-team verdict) rather than the blended number.
  priorityReason?: string | null;
  nodes: Node[];
  steps: Step[];
  remediations: Remediation[];
  detections: Detection[];
  // Closed-loop: the open remediation ticket for this path, if any.
  ticket?: Ticket | null;
  // Validation: the latest red-team/BAS verdict on whether this path is real.
  validation?: Validation | null;
  // Triage: set when an analyst has taken this path off the active board.
  suppressed?: boolean;
  suppression?: Suppression | null;
  // What was decided on the path and holds no longer: a decision whose time has run out, the
  // last ticket when it is closed. Absent from an older engine.
  lapsedSuppression?: Suppression | null;
  closedTicket?: Ticket | null;
  // Where "Open fix PR" would open one, and why it cannot when it cannot. An older engine
  // answers after the click.
  fixPullRequest?: { repository?: string | null; blocked?: string | null } | null;
  // Temporal (from the history store): how long this path has been open and
  // whether it's a regression (resolved then came back). Null until history has
  // recorded a pass.
  firstSeen?: string | null;
  openForSeconds?: number | null;
  reopens?: number | null;
}

export interface Posture {
  criticalPaths: number;
  activePaths: number;
  suppressedPaths: number;
  runtimeConfirmed: number;
  kevOnPaths: number;
  policyViolations: number;
  nodes: number;
  edges: number;
  // How many assets a route can start from, and how many are sensitive. An older engine does
  // not say.
  entryPoints?: number;
  crownJewels?: number;
}

export interface CrownJewelRisk {
  id: string;
  name: string;
  label: string;
  compromiseProbability: number;
  ciLow: number;
  ciHigh: number;
}

// P(any crown jewel reached) against one attacker profile - the environment-level
// counterpart of a path's profileScores.
export interface ProfileCompromise {
  profile: string;
  prior: number;
  probability: number;
}

export interface RiskSimulation {
  iterations: number;
  anyCompromiseProbability: number;
  anyCiLow: number;
  anyCiHigh: number;
  // Credible band: any-compromise probability when each edge is resampled from its
  // Beta posterior - reflects model/input uncertainty, not sampling.
  // Null for a reader limited to some applications: its simulation stops at the estimates above.
  sensitivityLow?: number | null;
  sensitivityHigh?: number | null;
  expectedCompromised: number;
  // Correlation-aware headline: Σ P(c)·R_c over attacker profiles, so it's consistent
  // with the per-path mixture score (anyCompromiseProbability is the independent baseline).
  mixtureCompromiseProbability?: number | null;
  profileCompromise?: ProfileCompromise[] | null;
  crownJewels: CrownJewelRisk[];
}

export interface Violation {
  invariantId: string;
  description: string;
  severity: string;
  nodes: Node[];
  // How many violations its invariant has: the dashboard asks for the first VIOLATION_LIMIT of
  // each. An older engine does not say, and lists them all.
  total?: number;
}

// violationTotals is how many violations each broken invariant has, listed or not.
export function violationTotals(violations: Violation[]): Map<string, number> {
  const totals = new Map<string, number>();
  for (const v of violations) totals.set(v.invariantId, v.total ?? (totals.get(v.invariantId) ?? 0) + 1);
  return totals;
}

export interface SearchHit {
  id: string;
  label: string;
  name: string;
  score: number;
}

export interface Fix {
  title: string;
  kind: string;
  filename: string;
  content: string;
  rationale: string;
  pathCount: number;
  riskCovered: number;
  coveragePct: number;
  // How many routes are open once this fix and every one above it are made. Null when it was not
  // counted; see fetchOpenAfter.
  openAfter?: number | null;
  // Independently simulated proof the fix works (what-if).
  verification?: RemediationEffect | null;
}

export interface PosturePoint {
  at: string;
  criticalPaths: number;
  riskPct: number;
}

export interface History {
  trend: PosturePoint[];
  openPaths: number;
  resolvedPaths: number;
  mttrSeconds?: number | null;
  oldestOpenSince?: string | null;
  persistent: boolean;
}

// What the engine has actually been fed. It qualifies an empty board: "no attack path"
// is only reassuring if the sources that would have shown one are still reporting.
export interface IngestSource {
  source: string;
  firstSeen: string;
  lastSeen?: string | null; // null for a connector that has not read anything yet
  events: number;
  nodes: number;
  edges: number;
  stale?: boolean | null;
  silentFor?: string | null;
  failing?: boolean | null; // a connector whose last run failed, or read only a part
  lastError?: string | null;
}

// A part that the engine could not read is null, and missing names them all (see fetchDashboard).
export interface Dashboard {
  missing?: string;
  posture: Posture | null;
  riskSimulation: RiskSimulation | null;
  searchEnabled: boolean;
  aiEnabled: boolean;
  // The model that answers in the assistant. An older engine does not say.
  aiModel?: string | null;
  applications: string[] | null;
  attackPaths: AttackPath[];
  // The open ones stop at the limit asked for: there can be more below.
  pathsCut?: boolean;
  remediationPlan: Fix[] | null;
  invariantViolations: Violation[] | null;
  validation: ValidationMetrics | null;
  calibration: Calibration | null;
  ingestCoverage?: IngestSource[] | null;
  calibrationTrend: CalibrationTrendPoint[] | null;
}

// GraphData is the full environment map, fetched separately via fetchGraph so the
// dashboard poll stays small.
export interface GraphData {
  nodes: Node[];
  edges: Edge[];
  // How many assets the scope holds; the nodes are part of them (a route's neighbourhood,
  // or a page). Absent from an engine older than the field.
  total?: number;
}

export interface EdgeCut {
  from: string;
  to: string;
  type?: string;
}

export interface WhatIfResult {
  removedEdges: number;
  riskReduction: number;
  expectedReduction?: number | null;
  beforeRisk: { anyCompromiseProbability: number };
  afterRisk: { anyCompromiseProbability: number };
  after: { id: string; suppressed?: boolean | null }[]; // a cut takes no decision back
}

const NODE_FIELDS = `id label name account internetExposed exposedPorts exposedManagementPorts crownJewel crownJewelBasis classification secretsScrubbed runtimeAlert severity cvss kev epss resolutionMethod resolutionConfidence resolutionAlias signed slsaLevel sbomComponents`;

// Everything a route carries, for the list and the detail. The commit page asks for the same,
// so a route opened from it is the route the paths view shows.
const FIX_FIELDS = "complete toFill"; // see ADDED
const KIND_FIELD = "k8sKind";
const REACH_FIELDS = "exposureBasis";
const PLACE_FIELD = "place";
const UNLISTED_FIELDS = "unlisted unlistedCounted";
const SEND_ERROR = "sendError";
const PAST_FIELDS = "lapsedSuppression { reason owner note createdAt expiresAt } closedTicket { id owner status closedAt }";
const WHY_FIELDS = "reason unverified";
const PR_FIELDS = "fixPullRequest { repository blocked }";
const ALERT_FIELD = "runtimeAlertAt";
const ENDS_FIELDS = "entryPoints crownJewels";
const SOURCE_FIELDS = "failing lastError";
const PATH_FIELDS = `
      id
      score
      runtimeConfirmed
      directAccess entry
      confidence
      confidenceLabel
      scoreUpperBound
      correlatedHops
      scoreCiLow
      scoreCiHigh
      mixtureScore
      profileScores { profile prior score }
      priority
      priorityLabel
      priorityFactors
      priorityReason
      suppressed
      suppression { reason owner note createdAt expiresAt }
      firstSeen openForSeconds reopens
      ticket { id owner status externalUrl ${SEND_ERROR} } ${PAST_FIELDS}
      validation { outcome source evidence testedAt }
      nodes { ${NODE_FIELDS} ${KIND_FIELD} ${REACH_FIELDS} ${PLACE_FIELD} ${ALERT_FIELD} }
      steps { edgeType from to probability resolutionMethod resolutionConfidence weightBasis weightConfidence ${WHY_FIELDS} attack { id name tactic tacticId url } }
      remediations { title kind filename rationale content cut { from to type } ${FIX_FIELDS} } ${PR_FIELDS}
      detections { kind title filename rationale content }
`;

// PATH_LIMIT is how many open attack paths the dashboard pulls per refresh, and how many more
// each time the reader asks the list for more. The analyzer returns them priority-first. A
// larger estate has routes below them, so the list says where it stops, and a route that a
// link names is asked for on its own (fetchPath). What reflects the FULL environment (counts,
// risk, the remediation plan) is computed server-side and arrives whole.
export const PATH_LIMIT = 100;

// The same for the violations of each policy invariant. Every image that is not signed can be
// one: a thousand are 3 MB.
const VIOLATION_LIMIT = 50;
const VIOLATIONS = `invariantViolations(limit: ${VIOLATION_LIMIT}) { total`; // see ADDED

// The graph is environment-wide; passing an app scopes attack paths and the
// graph view to one application (repo slug or cloud `app` tag). Posture and
// violations stay global on purpose - they are the whole-environment summary.
const dashboardQuery = (app: string | undefined, limit: number, apart: boolean) => {
  const scope = app ? `(app: ${JSON.stringify(app)})` : "";
  // Attack paths are the one unbounded collection here, and each carries a deep
  // object graph (nodes, steps with ATT&CK enrichment, remediations, detections).
  // Fetching every one is what made a real environment collapse the dashboard: a
  // thousand paths is ~3.6 MB and times the proxy out, so the UI renders nothing at
  // all. The analyzer already returns them priority-first, so the page takes the first
  // ones; the total still comes from posture. The suppressed ones are asked for apart: they
  // are the ones at the top, and each took the place of an open route.
  const paths = (which: string) => `attackPaths(${app ? `app: ${JSON.stringify(app)}, ` : ""}${which}limit: ${limit}) { ...Route }`;
  return `
  query Dashboard {
    posture { criticalPaths activePaths suppressedPaths runtimeConfirmed kevOnPaths policyViolations nodes edges ${ENDS_FIELDS} }
    riskSimulation {
      iterations anyCompromiseProbability anyCiLow anyCiHigh
      sensitivityLow sensitivityHigh expectedCompromised
      mixtureCompromiseProbability
      profileCompromise { profile prior probability }
      crownJewels { id name label compromiseProbability ciLow ciHigh }
    }
    searchEnabled
    aiEnabled aiModel
    applications
    ${apart ? `${paths("suppressed: false, ")}\n    suppressedRoutes: ${paths("suppressed: true, ")}` : paths("")}
    remediationPlan${scope} {
      title kind filename rationale content pathCount riskCovered coveragePct
    }
    ${VIOLATIONS}
      invariantId
      description
      severity
      nodes { ${NODE_FIELDS} }
    }
    validation { precision recall confirmed refuted partial missed tested ${UNLISTED_FIELDS} }
    calibration {
      samples brier logLoss ece meanPredicted observedRate
      recommendedScale verdict hasData
      bins { low high count meanPredicted observedRate }
      brierRecalibrated diagnosis persistent
      segments { name samples brier ece meanPredicted observedRate verdict }
      detection { tested detected detectionRate highScoreTested highScoreDetectionRate }
      discrimination { positives negatives auc aucLow aucHigh verdict hasData }
      priorityDiscrimination { positives negatives auc aucLow aucHigh verdict hasData }
      edge { samples brier ece meanPredicted observedRate verdict hasData
             discrimination { positives negatives auc aucLow aucHigh verdict hasData }
             bins { low high count meanPredicted observedRate } }
    }
    ingestCoverage { source lastSeen events nodes edges stale silentFor ${SOURCE_FIELDS} }
    calibrationTrend { at brier ece samples }
  }
  fragment Route on AttackPath { ${PATH_FIELDS} }
`;
};

// The whole environment graph is the other unbounded collection, and the heaviest:
// a mid-size estate is thousands of nodes and edges (~4 MB, seconds to serialize),
// which is what kept the dashboard timing out even after attack paths were bounded.
// It is now fetched on demand instead of on every poll - which matches how the graph
// is actually used: a lens on a route you already picked, not a landing surface. The
// dashboard no longer carries it at all.
// A fix's `verification` is a what-if PROOF: it removes the fix's edges and re-runs
// the whole simulation to show the paths really disappear. That is one full-graph
// simulation per fix, so asking for it across the plan on every 5s poll is what
// pinned the dashboard at nginx's 60s timeout on a mid-size estate - the plan alone
// answers in 0.5s, the plan with verification does not finish in two minutes.
//
// So it is asked for ONE fix, by title. This used to request the whole plan with
// verification and keep the matching entry - still every fix's simulation, measured
// at over five minutes on a 75-fix plan, for one proof - and the API now refuses a
// request past twenty such analyses anyway.
export const verifyFix = (title: string, app?: string) => {
  const args = [`title: ${JSON.stringify(title)}`, ...(app ? [`app: ${JSON.stringify(app)}`] : [])].join(", ");
  return gql<{ remediationPlan: Fix[] }>(`
  {
    remediationPlan(${args}) {
      title
      verification { removedEdges pathsBefore pathsAfter pathsEliminated riskReductionPct expectedReduction verified }
    }
  }
`).then((d) => d.remediationPlan[0]?.verification ?? null);
};

// The graph around some nodes - a route's, for the dashboard: those nodes and the nodes one
// hop from them, in the application scope if one is given. The server sends only that, so
// the answer stays small however large the estate is. An engine older than `around` and
// `total` sends the whole graph instead, which the route view cuts down itself.
const GRAPH_ELEMENTS = `nodes { ${NODE_FIELDS} } edges { type from to probability attack { id tactic } }`;
const GRAPH_AROUND = `query Graph($app: String, $around: [String!]) { graph(app: $app, around: $around) { ${GRAPH_ELEMENTS} total } }`;
const GRAPH_WHOLE = `query Graph($app: String) { graph(app: $app) { ${GRAPH_ELEMENTS} } }`;
export const fetchGraph = (app: string | undefined, around: string[]) =>
  orOlderEngine(
    ["around", "total"],
    () => gql<{ graph: GraphData }>(GRAPH_AROUND, { app: app ?? null, around }),
    () => gql<{ graph: GraphData }>(GRAPH_WHOLE, { app: app ?? null }),
  ).then((d) => d.graph);

// Auth credential. A runtime token set via the login gate (stored in
// sessionStorage, so it dies with the tab) takes precedence over the build-time
// VITE_API_TOKEN - so the dashboard is deployed once and users sign in at
// runtime instead of baking a token into the bundle.
const TOKEN_KEY = "pg-token";
const BUILD_TOKEN = import.meta.env.VITE_API_TOKEN as string | undefined;

export function authToken(): string | undefined {
  try {
    const t = sessionStorage.getItem(TOKEN_KEY);
    if (t) return t;
  } catch {
    /* sessionStorage unavailable - fall back to the build-time token */
  }
  return BUILD_TOKEN;
}

export function setAuthToken(token: string): void {
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
  } catch {
    /* ignore */
  }
}

export function clearAuthToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

// hasRuntimeToken reports whether the user signed in at runtime (vs an open API
// or a build-time token), so the UI can show a "sign out" control only then.
export function hasRuntimeToken(): boolean {
  try {
    return !!sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return false;
  }
}

// AuthConfig is the public /auth/config payload that drives the login gate.
export interface AuthConfig {
  authRequired: boolean;
  mode: "none" | "token" | "oidc" | "both";
  // Present only when the deployment lets a credential-less caller in on purpose
  // (API_ANONYMOUS_ROLE): a published read-only instance, not an open one.
  anonymousRole?: string;
  oidc?: {
    issuer?: string;
    audience?: string;
    clientId?: string;
    authorizeUrl?: string;
    tokenUrl?: string;
    scopes?: string;
    logoutUrl?: string;
  } | null;
}

export async function fetchAuthConfig(): Promise<AuthConfig> {
  const res = await fetch("/auth/config", { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`auth config: ${res.status}`);
  return res.json();
}

// Me is GET /auth/me: what this tab's credential resolved to, and whether the server would
// accept a write from it.
export interface Me {
  // "token:<fingerprint>", "jwt:<sub>" or "anonymous" - the audit log's name for the caller.
  subject: string;
  // viewer | operator | admin; absent when the API has no authentication at all.
  role?: string;
  tenant: string;
  apps?: string[];
  // No credential was presented: an open instance, or a visitor to a published one.
  anonymous: boolean;
  canWrite: boolean;
}

// ApiError is an answer that says no. code is the engine's name for the reason, where it
// gives one (from 1.45.0): what the page decides from. The message is for the reader.
export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  // What arrived all the same, when a query failed in part. Only fetchDashboard makes use of it.
  readonly rest?: { data: unknown; errors: { message: string; path?: (string | number)[] }[] };
  constructor(message: string, status: number, code?: string, rest?: ApiError["rest"]) {
    super(message);
    this.status = status;
    this.code = code;
    this.rest = rest;
  }
}

// trouble says what stopped a request. "Unreachable" is kept for a backend that did not
// answer: one that turned this address away, or cannot check a sign-in while the identity
// provider is down, says so itself.
export function trouble(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  const answered = e instanceof ApiError && (!!e.code || e.status < 502);
  return answered ? message : `backend unreachable: ${message}`;
}

let turnedAway: ((why: ApiError) => void) | null = null;

// onTurnedAway tells the login gate that the API refused this tab's credential, whichever
// request met the refusal. The credential is already gone by then.
export function onTurnedAway(tell: (why: ApiError) => void): () => void {
  turnedAway = tell;
  return () => {
    if (turnedAway === tell) turnedAway = null;
  };
}

// ask sends every request of the page: this tab's credential goes with it, and an answer
// that turns the credential away ends the session. An expired token used to stay: the page
// said "backend unreachable" and went on asking with it every few seconds, which the engine
// counted as guessing until it locked the address out, for everybody behind it.
async function ask(path: string, init: RequestInit = {}, name = "HTTP"): Promise<Response> {
  const token = authToken();
  const headers = { ...(init.headers as Record<string, string>) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, { ...init, headers });
  if (res.ok) return res;

  // The sign-in's refusals and GraphQL's have one shape, the REST endpoints' another.
  const body = (await res.json().catch(() => null)) as {
    error?: string;
    code?: string;
    errors?: { message?: string; extensions?: { code?: string } }[];
  } | null;
  const first = body?.errors?.[0];
  const no = new ApiError(first?.message ?? body?.error ?? `${name} ${res.status}`, res.status, first?.extensions?.code ?? body?.code);
  // A 401 in another shape is not the API's: it comes from something in front of it, whose
  // session this token is not. A 403 with a code is about who is asking; without one, about
  // what they asked for.
  const credential = (res.status === 401 && !!first) || no.code === "insufficient_role" || no.code === "no_tenant";
  // Only a credential this tab was given can be withdrawn here: a build-time token would
  // come straight back. And only the one still in use: the answer to a request sent before
  // a new sign-in is not about the new one.
  if (credential && hasRuntimeToken() && authToken() === token) {
    clearAuthToken();
    turnedAway?.(no);
  }
  throw no;
}

// fetchMe returns null when this backend has no answer - one older than /auth/me, or a
// refused credential - so the caller keeps its best guess instead of treating it as a
// verdict. It throws when the answer may still come: a backend that is starting, one that
// cannot check a sign-in while the identity provider is down, or an address that has asked
// too much or is locked out for a while.
export async function fetchMe(): Promise<Me | null> {
  try {
    const res = await ask("/auth/me", { headers: { Accept: "application/json" } });
    // An unproxied path falls through to the SPA and answers index.html with a 200.
    return (await res.json().catch(() => null)) as Me | null;
  } catch (e) {
    if (e instanceof ApiError && e.status < 500 && e.status !== 429) return null;
    throw e;
  }
}

// signOut drops the local credential and, for SSO, performs an RP-initiated
// logout at the IdP's end-session endpoint so the IdP session ends too - without
// it the next "Sign in with SSO" would silently re-authenticate from the still-live
// IdP cookie. Falls back to a plain reload (back to the login gate) when there's no
// logout endpoint (token auth, or an IdP that doesn't advertise one).
export async function signOut(): Promise<void> {
  const cfg = await fetchAuthConfig().catch(() => null);
  clearAuthToken();
  const oidc = cfg?.oidc;
  if (oidc?.logoutUrl && oidc.clientId) {
    const u = new URL(oidc.logoutUrl, window.location.origin);
    u.searchParams.set("client_id", oidc.clientId);
    u.searchParams.set("post_logout_redirect_uri", window.location.origin + window.location.pathname);
    window.location.href = u.toString();
    return;
  }
  window.location.reload();
}

// An asset is named by an image, a package or a bucket, so by somebody else at times. With a
// character that turns the direction of the text round, "app-", RLO and "deifirev" reads
// "app-verified": such a character is shown by its number. Ids and the names of applications are
// sent back, so they stay, and the page spells the second out where it prints them.
const TURNS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
export const spelled = (text: string) => text.replace(TURNS, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);
const showTurns = (key: string, value: unknown) => ((key === "name" || key === "title") && typeof value === "string" ? spelled(value) : value);

// enough is the part of an answer that will do when the engine could not read the rest. A store in
// trouble costs the fields that come from it, which are null then, and not the whole answer; the
// line at the top of the page, from the dashboard's own query, says which they are.
async function gql<T>(query: string, variables?: Record<string, unknown>, enough?: keyof T): Promise<T> {
  const res = await ask(
    ENDPOINT,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(variables ? { query, variables } : { query }),
    },
    "GraphQL HTTP",
  );
  const text = await res.text();
  const body = JSON.parse(text, text.search(TURNS) < 0 ? undefined : showTurns);
  if (body.errors?.length && !(enough && body.data?.[enough])) {
    throw new ApiError(body.errors[0].message, res.status, undefined, body.data ? body : undefined);
  }
  return body.data as T;
}

// orOlderEngine asks, and when the engine refuses one of names - a field or an argument it is
// too old to know - asks the older way instead. GraphQL refuses the whole query over one
// unknown name, and a dashboard is rolled out beside its engine, so for a while it can reach
// one that is not upgraded yet.
function orOlderEngine<T>(names: string[], ask: () => Promise<T>, older: () => Promise<T>): Promise<T> {
  return ask().catch((e: unknown) => {
    if (e instanceof Error && names.some((name) => e.message.includes(`"${name}"`))) return older();
    throw e;
  });
}

// humanDuration renders a seconds count as a compact, human "5m" / "3h" / "4.2d".
export function humanDuration(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = seconds / 60;
  if (m < 60) return `${Math.round(m)}m`;
  const h = m / 60;
  if (h < 48) return `${Math.round(h)}h`;
  const d = h / 24;
  return `${d < 10 ? d.toFixed(1) : Math.round(d)}d`;
}

// The SIEM (NDJSON) and compliance (OSCAL) exports, saved as a file. Fetched rather than
// linked: a link carries no credential, so on an instance with sign-in the download failed.
const EXPORT_FILES = { ndjson: "perspectivegraph-enrichment.ndjson", oscal: "perspectivegraph-oscal.json" };

export async function downloadExport(kind: keyof typeof EXPORT_FILES): Promise<void> {
  const res = await ask(`/export/${kind}`);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await res.blob());
  link.download = EXPORT_FILES[kind];
  link.click();
  // Not at once: some browsers read the address after the click returns.
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
}

// What-if: simulate cutting one or more edges and get the residual quantified
// risk + surviving paths. Uses GraphQL variables so node names with quotes are safe.
export const runWhatIf = (cuts: EdgeCut[]) =>
  gql<{ whatIf: WhatIfResult }>(
    `query WhatIf($cuts: [EdgeCutInput!]!) {
       whatIf(cuts: $cuts) {
         removedEdges riskReduction expectedReduction
         beforeRisk { anyCompromiseProbability }
         afterRisk { anyCompromiseProbability }
         after { id suppressed }
       }
     }`,
    { cuts },
  ).then((d) => d.whatIf);

// What this release added to the queries that show routes, and what stood there before. An engine
// refuses the whole query for one name it does not know, so an older one is asked again without.
const ADDED: { names: string[]; now: string; before: string }[] = [
  { names: [KIND_FIELD], now: ` ${KIND_FIELD}`, before: "" },
  { names: [ALERT_FIELD], now: ` ${ALERT_FIELD}`, before: "" },
  { names: FIX_FIELDS.split(" "), now: ` ${FIX_FIELDS}`, before: "" },
  { names: ["entry"], now: "directAccess entry", before: "directAccess" },
  { names: ["limit", "total"], now: VIOLATIONS, before: "invariantViolations {" },
  { names: ["aiModel"], now: "aiEnabled aiModel", before: "aiEnabled" },
  { names: UNLISTED_FIELDS.split(" "), now: ` ${UNLISTED_FIELDS}`, before: "" },
  { names: [SEND_ERROR], now: ` ${SEND_ERROR}`, before: "" },
  { names: ["lapsedSuppression", "closedTicket"], now: ` ${PAST_FIELDS}`, before: "" },
  { names: ["fixPullRequest"], now: ` ${PR_FIELDS}`, before: "" },
  { names: ["unverified"], now: ` ${WHY_FIELDS}`, before: "" },
  { names: [REACH_FIELDS], now: ` ${REACH_FIELDS}`, before: "" },
  { names: [PLACE_FIELD], now: ` ${PLACE_FIELD}`, before: "" },
  { names: ["suppressed"], now: "suppressed: false, ", before: "" },
  { names: ["suppressed"], now: "suppressed: true, ", before: "" },
  { names: ENDS_FIELDS.split(" "), now: ` ${ENDS_FIELDS}`, before: "" },
  { names: SOURCE_FIELDS.split(" "), now: ` ${SOURCE_FIELDS}`, before: "" },
];

// askPaths sends the dashboard's query or one with PATH_FIELDS in it.
const askPaths = <T>(query: string, variables?: Record<string, unknown>, enough?: keyof T) =>
  orOlderEngine(
    ADDED.flatMap((a) => a.names),
    () => gql<T>(query, variables, enough),
    () => gql<T>(ADDED.reduce((q, a) => q.split(a.now).join(a.before), query), variables, enough),
  );

// What a part of the dashboard's answer is called when it is missing.
const PARTS: Record<string, string> = {
  posture: "the counts",
  riskSimulation: "the simulated attacks",
  remediationPlan: "the plan",
  invariantViolations: "the policy invariants",
  applications: "the applications",
  ingestCoverage: "the sources",
  validation: "how accurate the scores are",
  calibration: "how accurate the scores are",
  suppressed: "which routes are suppressed",
  suppression: "which routes are suppressed",
  lapsedSuppression: "which routes are suppressed",
  ticket: "the tickets of the routes",
  closedTicket: "the tickets of the routes",
  firstSeen: "how long the routes have been open",
  openForSeconds: "how long the routes have been open",
  reopens: "how long the routes have been open",
  "attackPaths validation": "the test results of the routes",
  "suppressedRoutes validation": "the test results of the routes",
};

type Answer = Dashboard & { suppressedRoutes?: AttackPath[] | null };

// arrived is what came of an answer with errors in it, or nothing where no route came.
const arrived = (e: unknown): Answer | undefined => {
  const rest = e instanceof ApiError ? e.rest : undefined;
  const data = rest?.data as Answer | undefined;
  if (!rest || !data?.attackPaths) return undefined;
  const names = rest.errors.map(({ path = [] }) => {
    const last = String(path[path.length - 1]);
    return PARTS[path.length > 1 ? `${path[0]} ${last}` : last] ?? PARTS[last] ?? last;
  });
  return { ...data, missing: `Missing here: ${[...new Set(names)].join(", ")}. The engine says: ${rest.errors[0].message}` };
};

// fetchDashboard gives what arrived. One store in trouble, the verdicts' or the tickets', blanked
// the whole page, though the routes were in the same answer. Now its parts are null and are named.
// Without the routes there is nothing to show, and it is an error.
//
// The open routes and the suppressed ones, limit of each, come as one list. The sort is by what
// the engine ranks by, and stable, so the open ones keep its order. An engine too old to tell
// them apart sends the same mixed routes twice, and each is taken once. One that cannot read the
// decisions refuses to tell them apart: it is asked again for the routes as they rank.
export const fetchDashboard = (app?: string, limit = PATH_LIMIT): Promise<Dashboard> => {
  const ask = (apart: boolean) =>
    askPaths<Answer>(dashboardQuery(app, limit, apart)).catch((e: unknown) => {
      const some = arrived(e);
      if (some) return some;
      throw e;
    });
  return ask(true)
    .catch((e: unknown) => {
      if (e instanceof ApiError && e.rest) return ask(false);
      throw e;
    })
    .then(({ suppressedRoutes, ...d }): Dashboard => {
      const ids = new Set(d.attackPaths.map((p) => p.id));
      return {
        ...d,
        attackPaths: [...d.attackPaths, ...(suppressedRoutes ?? []).filter((p) => !ids.has(p.id))].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0)),
        pathsCut: d.attackPaths.length >= limit || undefined,
      };
    });
};

// fetchPath is one route by its id, wherever it ranks; null when the engine lists none with it.
// An engine older than the argument is asked where the route is in the whole list, and then for
// the one at that place.
export const fetchPath = (id: string): Promise<AttackPath | null> =>
  orOlderEngine(
    ["id"],
    () => askPaths<{ attackPaths: AttackPath[] }>(`query Route($id: String!) { attackPaths(id: $id) { ${PATH_FIELDS} } }`, { id }, "attackPaths"),
    async () => {
      const all = await gql<{ attackPaths: { id: string }[] }>(`query Places { attackPaths { id } }`);
      const at = all.attackPaths.findIndex((p) => p.id === id);
      if (at < 0) return { attackPaths: [] };
      const there = await askPaths<{ attackPaths: AttackPath[] }>(`query Route { attackPaths(limit: 1, offset: ${at}) { ${PATH_FIELDS} } }`, undefined, "attackPaths");
      if (there.attackPaths[0]?.id !== id) throw new Error("the list moved while it was read");
      return there;
    },
  ).then((d) => d.attackPaths[0] ?? null);

// fetchOpenAfter is the plan with what its changes leave open. Asked after the dashboard's own
// query, which does not wait for it: the engine counts by a search of the graph, seconds of work
// on a large one. The plan comes back as it was when the counts are of another one, because a
// pass came in between. An older engine answers with an error.
export const fetchOpenAfter = (plan: Fix[]) =>
  gql<{ remediationPlan: Pick<Fix, "title" | "openAfter">[] }>(`query OpenAfter { remediationPlan { title openAfter } }`).then(
    ({ remediationPlan: counted }) =>
      plan.length === counted.length && plan.every((f, i) => f.title === counted[i].title)
        ? plan.map((f, i) => ({ ...f, openAfter: counted[i].openAfter }))
        : plan,
  );

export const fetchLabRuns = () =>
  gql<{ labRuns: LabRun[] | null }>(
    `{ labRuns { lab title authority command region engine ranAt cost agreed disagreed unsettled
         checks { case question referee aws answer engine verdict note } } }`,
  ).then((d) => d.labRuns ?? []);

export interface Status {
  version: string;
  passes: number;
  // Moves when the served pass changes, and is the same on every replica serving it.
  // Empty before the first pass; absent from an engine older than the field.
  fingerprint?: string | null;
  paths: number;
  analyzedAt: string;
  // The next analysis is overdue. An older engine does not say.
  stale?: boolean | null;
  // Staleness pruning (zero / null when GRAPH_TTL pruning is off).
  prunedNodes: number;
  prunedEdges: number;
  lastPrunedAt?: string | null;
}

// A cheap fingerprint of the analysis state. The dashboard polls this and only
// refetches the (heavy) full dashboard when it changes - instead of re-pulling
// the whole graph every few seconds.
//
// An engine older than the fingerprint is asked without it, and the poll compares
// version:passes for that answer.
const STATUS_FIELDS = "version passes paths analyzedAt prunedNodes prunedEdges lastPrunedAt";
const askStatus = (added: string) => gql<{ status: Status }>(`query Status { status { ${added}${STATUS_FIELDS} } }`, undefined, "status");
export const fetchStatus = () =>
  orOlderEngine(
    ["fingerprint"],
    () => orOlderEngine(["stale"], () => askStatus("fingerprint stale "), () => askStatus("fingerprint ")),
    () => askStatus(""),
  ).then((d) => d.status);

// statusFingerprint is what the poll compares. The engine's fingerprint is the graph
// version the served pass read, the same on every replica; "version:passes" counts one
// replica's writes and passes, so behind a load balancer it moved on almost every poll.
// It stays the fallback for the first pass and an engine without the field.
export const statusFingerprint = (s: Status) => s.fingerprint || `${s.version}:${s.passes}`;

// A route as the "other routes" list draws it: where it starts, how long it is, how likely,
// and whether someone took it off the board.
export interface RouteSketch {
  id: string;
  score: number;
  // Only a route that the list has too is in a band.
  priorityLabel?: string | null;
  suppressed?: boolean | null;
  directAccess?: boolean | null;
  entry?: AttackPath["entry"];
  nodes: Pick<Node, "id" | "name" | "label" | "k8sKind" | "account" | "place">[];
  steps: { edgeType: string }[];
}

// The engine's most probable routes to one sensitive asset (Yen's algorithm), best first.
// Ranked by probability, not by priority, and suppressed routes included: it answers "how
// else can an attacker get there", which a list of open findings does not. A heavy query
// on the server, so the dashboard asks only when someone asks for it.
export const fetchOtherRoutes = (target: string, k = 6) =>
  askPaths<{ kShortestPaths: RouteSketch[] | null }>(
    `query OtherRoutes($target: String!, $k: Int) {
       kShortestPaths(target: $target, k: $k) {
         id score priorityLabel suppressed directAccess entry
         nodes { id name label account ${KIND_FIELD} ${PLACE_FIELD} } steps { edgeType }
       }
     }`,
    { target, k },
    "kShortestPaths",
  ).then((d) => d.kShortestPaths ?? []);

// How one route stands with one commit, under the rule the engine's own commit status
// applies (CommitVerdict.attribution).
export interface CommitRoute {
  pathId: string;
  // Whether it counts against the commit: the routes that turn its status red.
  counts: boolean;
  // introduced | worsened | later | recorded | preexisting
  change: string;
  // The score before the commit made the route likelier; 0 when it did not.
  previousScore: number;
}

// What the merge gate says about one commit: the page a red check links to.
export interface CommitVerdict {
  slug: string;
  sha: string;
  // False: no analysis pass has read anything from this commit yet, and the gate answers
  // unknown.
  analysed: boolean;
  analysedAt: string | null;
  // "diff" counts the routes the commit opened or made likelier; "commit", every route
  // through it (PR_ATTRIBUTION).
  attribution: string;
  // Every route through an asset stamped with the commit, and how each stands with it.
  paths: AttackPath[];
  routes: CommitRoute[];
}

// Variables, not interpolation: the repository and the commit arrive in a link anyone can
// send.
export const fetchVerdict = (slug: string, sha: string) =>
  askPaths<{ prVerdict: CommitVerdict | null }>(
    `query Verdict($slug: String!, $sha: String!) {
       prVerdict(slug: $slug, sha: $sha) {
         slug sha analysed analysedAt attribution
         routes { pathId counts change previousScore }
         paths { ${PATH_FIELDS} }
       }
     }`,
    { slug, sha },
    "prVerdict",
  ).then((d) => d.prVerdict);

export interface Engine {
  // The release tag of a published build (v1.40.0); otherwise a module version, a
  // commit, or "dev".
  version: string;
}

// Which release the engine runs, for the foot of the page. Asked on its own: an engine
// older than the field answers with an error, and that must not take the dashboard's
// own queries down with it.
export const fetchEngine = () => gql<{ engine: Engine }>(`query Engine { engine { version } }`).then((d) => d.engine);

// The temporal view (trend + MTTR + aging). Polled on its own light cadence so
// the exposure trend stays live even when the graph (and the heavy dashboard)
// hasn't changed - the trend evolving over a steady graph is itself the point.
export const fetchHistory = (points = 240) =>
  gql<{ history: History }>(
    `query History { history(points: ${points}) { openPaths resolvedPaths mttrSeconds oldestOpenSince persistent trend { at criticalPaths riskPct } } }`,
  ).then((d) => d.history);

// Full-text search over the optional OpenSearch index. With the index disabled
// the backend returns an empty list.
export const searchAssets = (query: string, size = 25) =>
  gql<{ search: SearchHit[] | null }>(
    `query Search { search(query: ${JSON.stringify(query)}, size: ${size}) { id label name score } }`,
  ).then((d) => d.search ?? []);

// ── Triage / suppression (REST) ─────────────────────────────────────
// The suppression board is a small REST surface (not GraphQL): GET to list,
// POST to record a decision, DELETE to un-suppress. Same bearer auth as gql.

export interface SuppressionRecord extends Suppression {
  pathId: string;
  tenant: string;
}

export interface SuppressionInput {
  pathId: string;
  reason: SuppressionReason;
  owner: string;
  note?: string;
  // Optional expiry: ttlDays is the convenience the UI uses; after it lapses the
  // path returns to the active board automatically.
  ttlDays?: number;
}

async function rest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await ask(path, { ...init, headers: { "Content-Type": "application/json", ...(init?.headers as Record<string, string>) } });
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const fetchSuppressions = () =>
  rest<{ suppressions: SuppressionRecord[] | null; persistent: boolean }>("/suppressions").then((b) => ({
    suppressions: b.suppressions ?? [],
    persistent: b.persistent,
  }));

export const createSuppression = (input: SuppressionInput) =>
  rest<SuppressionRecord>("/suppressions", { method: "POST", body: JSON.stringify(input) });

export const deleteSuppression = (pathId: string) =>
  rest<void>(`/suppressions/${encodeURIComponent(pathId)}`, { method: "DELETE" });

// ── Remediation ticketing (REST) ────────────────────────────────────

export interface TicketInput {
  pathId: string;
  owner: string;
  title?: string;
  route?: string;
}

export const createTicket = (input: TicketInput) =>
  rest<Ticket>("/tickets", { method: "POST", body: JSON.stringify(input) });

// openRemediationPR opens a pull request with this path's generated fix (branch +
// commit + PR), or gives the one that is open already: then existing is true. Requires
// GITHUB_TOKEN on the backend; admin role when auth is on.
export const openRemediationPR = (pathId: string) =>
  rest<{ url: string; files: number; existing?: boolean }>("/remediation/pr", {
    method: "POST",
    body: JSON.stringify({ pathId }),
  });

// AI-native layer. Requires ANTHROPIC_API_KEY (or HF_TOKEN) on the backend, else 503.
//
// Every answer carries the model that wrote it. The two supported backends are not
// interchangeable - the free path can be a small self-hosted model writing a risk
// briefing - and prose reads with the same authority either way, so the reader is shown
// which one they are reading rather than left to assume.
// truncated: a length limit cut the answer, so its end is missing. An older engine does not say.
export type AIAnswer = { answer: string; truncated?: boolean; provider: string; model: string };

// The names of assets are in the text, so it is spelled out like them.
const askAI = async (path: string, init?: RequestInit): Promise<AIAnswer> => {
  const a = await rest<AIAnswer>(path, init);
  return { ...a, answer: spelled(a.answer) };
};

export const aiSummary = () => askAI("/ai/summary");

export const aiQuery = (question: string) => askAI("/ai/query", { method: "POST", body: JSON.stringify({ question }) });

export const aiExplain = (pathId: string) => askAI("/ai/explain", { method: "POST", body: JSON.stringify({ pathId }) });

export const closeTicket = (id: string) =>
  rest<Ticket>(`/tickets/${encodeURIComponent(id)}/close`, { method: "POST" });

// ListedTicket is a ticket of the board. An open one has the state of its route: resolved, or
// unlisted when it is no attack path now and no history says why. An older engine gives none, and
// neither does one that cannot read its history.
export interface ListedTicket extends Ticket {
  pathId: string;
  route?: string;
  routeState?: "open" | "resolved" | "unlisted";
  routeResolvedAt?: string;
}

export const fetchTickets = () =>
  rest<{ tickets: Record<string, string>[] | null; persistent: boolean; dispatches: boolean }>("/tickets").then((b) => ({
    tickets: (b.tickets ?? []).map(
      (t): ListedTicket => ({
        id: t.id,
        pathId: t.path_id,
        title: t.title && spelled(t.title),
        route: t.route && spelled(t.route),
        owner: t.owner,
        status: t.status as Ticket["status"],
        externalUrl: t.external_url,
        sendError: t.send_error,
        createdAt: t.created_at,
        routeState: t.route_state as ListedTicket["routeState"],
        routeResolvedAt: t.route_resolved_at,
      }),
    ),
    persistent: b.persistent,
    dispatches: b.dispatches,
  }));

// ── Red-team / BAS validation (REST) ────────────────────────────────

export interface ValidationInput {
  pathId?: string; // omitted for outcome=missed
  outcome: ValidationOutcome;
  source: string;
  evidence?: string;
  route?: string;
}

export const createValidation = (input: ValidationInput) =>
  rest<Validation & { id: string }>("/validations", { method: "POST", body: JSON.stringify(input) });

// An outcome as REST gives it, in the store's own snake_case and not the camelCase of GraphQL.
export interface VerdictRecord {
  id: string;
  outcome: string;
  source?: string;
  evidence?: string;
  route?: string;
  path_id?: string;
  tested_at?: string;
  scope?: string;
  // A later verdict on the same route took its place: the list keeps it, and no figure counts it.
  replaced?: boolean;
  // "sender" for a route the engine did not list: the prediction, if any, came with the outcome.
  predicted_by?: string;
  // The route's nodes by name, entry first, as they were when the outcome was recorded.
  route_names?: string[];
}

export const fetchValidations = () =>
  rest<{ validations: VerdictRecord[] | null; metrics: ValidationMetrics; calibration: Calibration; persistent: boolean }>(
    "/validations",
  ).then((b) => ({
    validations: (b.validations ?? []).map((r): VerdictRecord => ({ ...r, route: r.route && spelled(r.route), route_names: r.route_names?.map(spelled) })),
    metrics: b.metrics,
    calibration: b.calibration,
    persistent: b.persistent,
  }));

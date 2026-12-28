// Minimal GraphQL client for the PerspectiveGraph BFF. In dev, requests to /graphql
// are proxied to the Go backend by Vite (see vite.config.ts).

const ENDPOINT = "/graphql";

export interface Node {
  id: string;
  label: string;
  name: string;
  internetExposed: boolean;
  // What the internet reaches, port by port ("tcp/22, tcp/443"), and the part of it that
  // is a remote shell, a control plane or a database. Absent when no source says.
  exposedPorts?: string | null;
  exposedManagementPorts?: string | null;
  crownJewel: boolean;
  crownJewelBasis?: string | null;
  classification?: string | null;
  // Cloud account the asset lives in. Present once the estate ingests more than one:
  // native identifiers (i-…, sg-…) are unique only within an account, so this is what
  // tells two same-named assets apart on a multi-account estate.
  account?: string | null;
  // True when a secret value was redacted out of this node's properties at ingest
  // (data hygiene - the attack map keeps the finding, not the credential).
  secretsScrubbed?: boolean | null;
  runtimeAlert: boolean;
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
  createdAt?: string;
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
  // the product. Epistemic uncertainty (how well we know the inputs), distinct from
  // scoreUpperBound's correlation band. The point score always sits inside.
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
  sensitivityLow: number;
  sensitivityHigh: number;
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

export interface Dashboard {
  posture: Posture;
  riskSimulation: RiskSimulation;
  searchEnabled: boolean;
  aiEnabled: boolean;
  applications: string[];
  attackPaths: AttackPath[];
  remediationPlan: Fix[];
  invariantViolations: Violation[];
  validation: ValidationMetrics;
  calibration: Calibration;
  ingestCoverage?: IngestSource[] | null;
  calibrationTrend: CalibrationTrendPoint[];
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
  after: { id: string }[];
}

const NODE_FIELDS = `id label name account internetExposed exposedPorts exposedManagementPorts crownJewel crownJewelBasis classification secretsScrubbed runtimeAlert severity cvss kev epss resolutionMethod resolutionConfidence resolutionAlias signed slsaLevel sbomComponents`;

// Everything a route carries, for the list and the detail. The commit page asks for the same,
// so a route opened from it is the route the paths view shows.
const PATH_FIELDS = `
      id
      score
      runtimeConfirmed
      directAccess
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
      ticket { id owner status externalUrl }
      validation { outcome source evidence testedAt }
      nodes { ${NODE_FIELDS} }
      steps { edgeType from to probability resolutionMethod resolutionConfidence weightBasis weightConfidence attack { id name tactic tacticId url } }
      remediations { title kind filename rationale content cut { from to type } }
      detections { kind title filename rationale content }
`;

// PATH_LIMIT bounds how many attack paths the dashboard pulls per refresh. The
// analyzer returns them priority-first, so this is the Top-N a human can actually
// work through - not a truncation of the answer. Everything that must reflect the
// FULL environment (counts, risk, the remediation plan) is computed server-side and
// arrives whole, so the bound never distorts a headline number.
export const PATH_LIMIT = 100;

// The graph is environment-wide; passing an app scopes attack paths and the
// graph view to one application (repo slug or cloud `app` tag). Posture and
// violations stay global on purpose - they are the whole-environment summary.
const dashboardQuery = (app?: string) => {
  const scope = app ? `(app: ${JSON.stringify(app)})` : "";
  // Attack paths are the one unbounded collection here, and each carries a deep
  // object graph (nodes, steps with ATT&CK enrichment, remediations, detections).
  // Fetching every one is what made a real environment collapse the dashboard: a
  // thousand paths is ~3.6 MB and times the proxy out, so the UI renders nothing at
  // all. The analyzer already returns them priority-first, so a bounded Top-N is the
  // same answer for a third of a percent of the payload. `pathLimit` is the ceiling
  // the UI works with; the total still comes from posture.criticalPaths.
  const pathScope = app
    ? `(app: ${JSON.stringify(app)}, limit: ${PATH_LIMIT})`
    : `(limit: ${PATH_LIMIT})`;
  return `
  query Dashboard {
    posture { criticalPaths activePaths suppressedPaths runtimeConfirmed kevOnPaths policyViolations nodes edges }
    riskSimulation {
      iterations anyCompromiseProbability anyCiLow anyCiHigh
      sensitivityLow sensitivityHigh expectedCompromised
      mixtureCompromiseProbability
      profileCompromise { profile prior probability }
      crownJewels { id name label compromiseProbability ciLow ciHigh }
    }
    searchEnabled
    aiEnabled
    applications
    attackPaths${pathScope} { ${PATH_FIELDS} }
    remediationPlan${scope} {
      title kind filename rationale content pathCount riskCovered coveragePct
    }
    invariantViolations {
      invariantId
      description
      severity
      nodes { ${NODE_FIELDS} }
    }
    validation { precision recall confirmed refuted partial missed tested }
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
             bins { low high count meanPredicted observedRate } }
    }
    ingestCoverage { source lastSeen events nodes edges stale silentFor failing lastError }
    calibrationTrend { at brier ece samples }
  }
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
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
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
    errors?: { message?: string; extensions?: { code?: string } }[];
  } | null;
  const first = body?.errors?.[0];
  const no = new ApiError(first?.message ?? body?.error ?? `${name} ${res.status}`, res.status, first?.extensions?.code);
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

async function gql<T>(query: string, variables?: Record<string, unknown>): Promise<T> {
  const res = await ask(
    ENDPOINT,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(variables ? { query, variables } : { query }),
    },
    "GraphQL HTTP",
  );
  const body = await res.json();
  if (body.errors?.length) throw new ApiError(body.errors[0].message, res.status);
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
         after { id }
       }
     }`,
    { cuts },
  ).then((d) => d.whatIf);

export const fetchDashboard = (app?: string) => gql<Dashboard>(dashboardQuery(app));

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
export const fetchStatus = () =>
  orOlderEngine(
    ["fingerprint"],
    () => gql<{ status: Status }>(`query Status { status { fingerprint ${STATUS_FIELDS} } }`),
    () => gql<{ status: Status }>(`query Status { status { ${STATUS_FIELDS} } }`),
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
  suppressed?: boolean | null;
  nodes: { id: string; name: string; label: string }[];
  steps: { edgeType: string }[];
}

// The engine's most probable routes to one sensitive asset (Yen's algorithm), best first.
// Ranked by probability, not by priority, and suppressed routes included: it answers "how
// else can an attacker get there", which a list of open findings does not. A heavy query
// on the server, so the dashboard asks only when someone asks for it.
export const fetchOtherRoutes = (target: string, k = 6) =>
  gql<{ kShortestPaths: RouteSketch[] | null }>(
    `query OtherRoutes($target: String!, $k: Int) {
       kShortestPaths(target: $target, k: $k) { id score suppressed nodes { id name label } steps { edgeType } }
     }`,
    { target, k },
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
  gql<{ prVerdict: CommitVerdict | null }>(
    `query Verdict($slug: String!, $sha: String!) {
       prVerdict(slug: $slug, sha: $sha) {
         slug sha analysed analysedAt attribution
         routes { pathId counts change previousScore }
         paths { ${PATH_FIELDS} }
       }
     }`,
    { slug, sha },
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
// commit + PR). Requires GITHUB_TOKEN on the backend; admin role when auth is on.
export const openRemediationPR = (pathId: string) =>
  rest<{ url: string; files: number }>("/remediation/pr", {
    method: "POST",
    body: JSON.stringify({ pathId }),
  });

// AI-native layer. Requires ANTHROPIC_API_KEY (or HF_TOKEN) on the backend, else 503.
//
// Every answer carries the model that wrote it. The two supported backends are not
// interchangeable - the free path can be a small self-hosted model writing a risk
// briefing - and prose reads with the same authority either way, so the reader is shown
// which one they are reading rather than left to assume.
export type AIAnswer = { answer: string; provider: string; model: string };

export const aiSummary = () => rest<AIAnswer>("/ai/summary");

export const aiQuery = (question: string) =>
  rest<AIAnswer>("/ai/query", { method: "POST", body: JSON.stringify({ question }) });

export const aiExplain = (pathId: string) =>
  rest<AIAnswer>("/ai/explain", { method: "POST", body: JSON.stringify({ pathId }) });

export const closeTicket = (id: string) =>
  rest<Ticket>(`/tickets/${encodeURIComponent(id)}/close`, { method: "POST" });

export const fetchTickets = () =>
  rest<{ tickets: (Ticket & { pathId: string })[] | null; persistent: boolean; dispatches: boolean }>(
    "/tickets",
  ).then((b) => ({ tickets: b.tickets ?? [], persistent: b.persistent, dispatches: b.dispatches }));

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

export const fetchValidations = () =>
  rest<{ validations: (Validation & { id: string; pathId?: string })[] | null; metrics: ValidationMetrics; calibration: Calibration; persistent: boolean }>(
    "/validations",
  ).then((b) => ({ validations: b.validations ?? [], metrics: b.metrics, calibration: b.calibration, persistent: b.persistent }));

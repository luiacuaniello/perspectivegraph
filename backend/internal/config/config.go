// Package config loads PerspectiveGraph configuration from environment variables
// (12-factor style). A .env file, if present, is loaded first.
package config

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Config struct {
	// Graph core: PostgreSQL, the graph kept in plain tables or in Apache AGE, which is
	// deprecated and leaves in 2.0.0. GraphStore is GRAPH_STORE: "auto" (where the install's
	// graphs are: AGE while it holds them and the plain tables none, plain tables otherwise),
	// "tables" or "age" (docs/adr/0001-graph-storage.md). AGEGraph names the graph, and every
	// tenant's is named after it, in either store.
	PostgresDSN string
	GraphStore  string
	AGEGraph    string

	// Event bus (NATS JetStream): a NATS server of its own at NATSURL, or, with
	// NATSEmbeddedDir set, one inside this process keeping its store in that directory - for
	// a deployment of one process. NATSURL's default applies only when the bus is not
	// embedded, so the two both set is the operator's doing, and startup refuses it.
	NATSURL         string
	NATSEmbeddedDir string
	NATSStream      string
	NATSSubject     string
	// NATS transport security (file paths, off by default). NATSTLSCAFile trusts a
	// private CA for server-auth TLS (use with a tls:// NATS_URL); NATSTLSCertFile +
	// NATSTLSKeyFile add a client cert for mutual TLS. Service-mesh users can leave
	// these empty and let the mesh handle it.
	NATSTLSCAFile   string
	NATSTLSCertFile string
	NATSTLSKeyFile  string
	// NATSUser and NATSPassword authenticate to a NATS that requires it (the chart's
	// bundled server does). Empty user sends no credentials. The password is a secret:
	// NATS_PASSWORD_FILE works too.
	NATSUser     string
	NATSPassword string
	// NATSMaxAge is how long an event may wait unprocessed in the stream, and how long
	// a dead-lettered one is kept (NATS_MAX_AGE, default 168h). Processed events are
	// removed as soon as they are acked, so this bounds a backlog, not the history.
	NATSMaxAge time.Duration

	// Env names the deployment profile. "demo" (the default) keeps the frictionless
	// path `make demo` relies on: no credentials configured means an open API, with
	// a loud warning. "production" turns that warning into a refusal to start - see
	// the fail-closed check in main. It only ever makes startup *stricter*, so an
	// unset or unknown value can never weaken anything.
	Env string

	// HTTP servers
	APIAddr    string
	IngestAddr string
	// MetricsAddr, when set, serves Prometheus /metrics on its OWN listener instead of
	// on the API's mux. Several series carry a `tenant` label, so on a reachable API
	// port they let anyone enumerate tenants and read each one's critical-path count.
	// Empty (default) keeps the historical behaviour, since /metrics on the API port is
	// declared stable surface; bind it to an internal interface in production.
	MetricsAddr string

	// Tracing: OpenTelemetry spans over OTLP/HTTP (protobuf), off until an endpoint is
	// set. The keys are the OpenTelemetry SDK's own (see internal/tracing), so a platform
	// that sets them for every workload configures this one too. OTelHeaders is read as a
	// secret: a hosted backend takes its API key there.
	OTelEndpoint           string
	OTelTracesEndpoint     string
	OTelHeaders            string
	OTelProtocol           string
	OTelServiceName        string
	OTelSampler            string
	OTelSamplerArg         string
	OTelResourceAttributes string

	// TLS for the API + ingest servers. When both are set the servers speak HTTPS
	// (TLS >= 1.2) directly; empty (the default) serves plain HTTP, expecting TLS
	// to be terminated by a reverse proxy / ingress in front.
	TLSCertFile string
	TLSKeyFile  string

	// Analyzer
	AnalyzerInterval time.Duration
	AnalyzerMaxHops  int
	AnalyzerDBPaths  bool
	// AnalyzerWorkers bounds the goroutines that fan out the per-seed shortest-path
	// searches each pass. 0 (default) means auto = GOMAXPROCS. Raise/lower it to
	// trade analyzer CPU against pass latency on large graphs with many entry points.
	AnalyzerWorkers int
	// AnalyzerIncremental is ignored, and a true one is warned about at start. It made a
	// pass read only what was observed since the last one, and miss what arrived late.
	AnalyzerIncremental bool
	// AttackerProfilePriors overrides the threat-model priors for the attacker-profile
	// mixture score, e.g. "commodity:0.5,criminal:0.35,apt:0.15". Empty keeps the
	// built-in defaults. Names match the built-in profiles; priors are renormalized.
	AttackerProfilePriors string

	// EPSSTraversalGamma is the exponent of the EPSS -> conditional-traversal map
	// p(traverse|positioned) = EPSS^gamma, applied where EPSS sets an edge probability.
	// EPSS is a marginal 30-day exploitation rate, not the conditional a positioned
	// attacker's traversal needs; gamma < 1 lifts it (correcting the known
	// under-statement), gamma = 1 (default) keeps EPSS as-is. Opt-in: no fitted map is
	// applied silently. See threatintel.EdgeProbability.
	EPSSTraversalGamma float64

	// SeedIAMUsers opts into the credential-origin threat model: when true, IAM users
	// become traversal seeds (on the premise their long-lived credentials could leak),
	// so "if a credential leaks, what does it reach" surfaces alongside the internet-
	// origin paths. Off by default, keeping the headline the internet-origin attack path.
	SeedIAMUsers bool

	// GitHub PR commenter (action layer)
	// AI-native layer. Anthropic (Claude) is the preferred backend; HuggingFace
	// (HFToken, OpenAI-compatible) is the free/self-hosted alternative used when no
	// Anthropic key is set. With neither, the /ai/* endpoints are disabled. The
	// graph is the org's attack map, so a compacted view leaves the trust boundary
	// on each call (audited): enabling AI is a deliberate opt-in.
	AnthropicAPIKey  string
	AnthropicModel   string
	AnthropicBaseURL string
	AIMaxTokens      int
	// HuggingFace / OpenAI-compatible fallback (used only when AnthropicAPIKey is
	// empty). HFToken is an HF access token (or any OpenAI-compatible key); HFModel
	// must be a chat model the token can reach; HFBaseURL defaults to the HF router.
	HFToken   string
	HFModel   string
	HFBaseURL string

	// DashboardURL, when set, is the dashboard's address: a PR check's target_url opens
	// that commit's verdict page there (#verdict/<owner>/<repo>/<sha>). Optional.
	DashboardURL string
	GitHubToken  string
	GitHubAPIURL string
	GitHubDryRun bool

	// RepoAllowlist bounds which repositories the engine may write to (PR comments,
	// commit statuses, remediation PRs). Entries are "owner/repo" or "owner/*".
	// The destination otherwise comes from an ingested node property, so this is
	// required for any real write: empty means every write is refused.
	RepoAllowlist []string

	// PRAttribution is which critical paths the engine's own pull-request feedback - the
	// commit status and the PR/MR comments - counts against a commit: "diff" (the
	// default) the routes the change opened or made likelier, the merge gate's rule (see
	// impact.Ledger); "commit" every route through an asset stamped with it, the rule
	// before 1.22.
	PRAttribution string

	// GitLab MR commenter (action layer)
	GitLabToken  string
	GitLabAPIURL string
	GitLabDryRun bool

	// OpenSearch full-text index (optional)
	OpenSearchURL string

	// Threat-intel enrichment (CISA KEV + FIRST EPSS), optional
	ThreatIntelEnabled bool
	KEVFeedURL         string
	EPSSAPIURL         string

	// KEV holdout (optional; needs THREATINTEL). Seals a per-CVE forecast and grades it
	// one window later against whether that CVE entered KEV in the meantime - a
	// calibration dataset that builds itself, with no red team. Requires
	// KEV_HOLDOUT_PATH to survive restarts, since a window outlives most uptimes.
	// See internal/kevholdout for why the grading must be out-of-sample.
	// CoverageStaleAfter is when an ingest source stops counting as current. It bounds
	// the claim an empty board makes: "no path in what I was given, and this is how
	// recently I was given it".
	CoverageStaleAfter time.Duration

	KEVHoldoutEnabled bool
	KEVHoldoutPath    string
	KEVHoldoutWindow  time.Duration

	// Auth (optional; open with a warning when unset)
	IngestHMACSecret  string // HMAC secret for the default tenant
	IngestHMACSecrets string // per-tenant secrets: "tenant:secret,tenant2:secret2"
	// IngestHMACAcceptV1 accepts v1 signatures, which cover the body only
	// (INGEST_HMAC_ACCEPT_V1, default false). Turn it on only for a sender that cannot
	// sign v2 yet: a v1 request can be replayed, and moved to another commit.
	IngestHMACAcceptV1 bool
	APITokens          string // bearer tokens → role[:tenant]: "tok:viewer,tok2:admin:globex"

	// OIDC/JWT (optional API auth alongside static tokens)
	OIDCJWKSURL  string
	OIDCIssuer   string
	OIDCAudience string
	// OIDC login (SPA-facing, not secret): the dashboard's login gate uses these to
	// start an SSO Authorization-Code redirect. Validation still relies on the
	// JWKS/issuer/audience above; these only drive the "Sign in with SSO" button.
	OIDCClientID string
	OIDCAuthURL  string
	OIDCTokenURL string
	OIDCScopes   string
	// OIDCLogoutURL is the IdP end-session endpoint. When set, "Sign out" performs
	// an RP-initiated logout (redirects there) so the IdP session ends too, instead
	// of just dropping the local token and silently re-logging in on the next click.
	OIDCLogoutURL string

	// OIDC claim names and the group -> role mapping. Enterprise IdPs keep
	// authorisation in group membership, not in a bespoke "role" claim, so without
	// these an SSO user arrives with no role and sees nothing until someone builds a
	// custom claim mapping inside the IdP. OIDCDefaultRole stays empty (= no access)
	// unless an operator widens it on purpose.
	OIDCRoleClaim   string
	OIDCGroupsClaim string
	OIDCTenantClaim string
	OIDCAppsClaim   string
	OIDCGroupRoles  string // "group=role,group=role"
	OIDCDefaultRole string

	// APIAnonymousRole publishes the API read-only: a request with NO credential is
	// given this role instead of being rejected. Empty (the default) keeps the API
	// closed to anonymous callers. Only "viewer" is accepted - writes stay admin-only,
	// so a public instance answers 403 rather than accepting a suppression - and a
	// presented-but-invalid token still fails rather than falling through to it.
	//
	// This is what a public demo needs, and the reason it lives here rather than in a
	// proxy rule beside one: the instance people can reach must run the code they can
	// install, and a rule enforced outside the binary is a rule no test can hold.
	APIAnonymousRole string

	// Audit (optional; tamper-evident hash-chained log file)
	AuditLogPath string

	// AuditRetention bounds how long audit records are kept. Zero (the default) keeps
	// them forever, which is the behaviour every release so far has had - a retention
	// policy is a decision about someone's records, so it is opted into, not imposed by
	// an upgrade. It applies to the POSTGRES-backed chain, where the engine can prune a
	// prefix and leave a checkpoint that keeps what remains verifiable; the file-backed
	// chain is rotated by whatever rotates your other log files (see OPERATIONS.md).
	AuditRetention time.Duration

	// AuditReadsWindow folds identical reads into the audit log: the first read of the
	// attack map, the graph or the API by a principal is recorded at once, and the same
	// read repeated within the window becomes one record counting the repeats, written at
	// the window's end. A polling dashboard otherwise wrote a record every few seconds per
	// user. Zero records every read as it happens.
	AuditReadsWindow time.Duration

	// Triage/suppression store (optional; file-backed). When set, analyst
	// decisions to suppress a specific attack path (accept-risk / false-positive
	// / mitigating-control / duplicate, with owner + optional expiry) persist
	// here as JSON. Empty → in-memory only (lost on restart).
	SuppressionsPath string
	// GovernanceBackend picks where triage decisions live: "file" (default, one
	// writer) or "postgres" (shared, so the backend can run more than one replica).
	GovernanceBackend string

	// History store (optional; file-backed). When set, per-path lifecycle
	// (first/last seen, open/resolved, reopens → MTTR) and the posture trend
	// persist here as JSON, so "open for N days" and management trends survive
	// restarts. Empty → in-memory only (lost on restart).
	HistoryPath string

	// Remediation ticketing (optional). TicketsPath file-backs the local work
	// board; TicketWebhookURL dispatches each new ticket to an external tracker
	// (Jira/GitHub/SOAR). Both empty → in-memory, dry-run (logged, tracked locally).
	TicketsPath      string
	TicketWebhookURL string

	// Red-team / BAS validation store (optional; file-backed). Verdicts on whether
	// paths are real (confirmed/refuted/partial/missed) + the precision/recall they
	// imply. Empty → in-memory only.
	ValidationsPath string

	// Drift alerting (optional; chat/SOAR webhook)
	AlertWebhookURL    string
	AlertWebhookFormat string // slack | generic

	// Rate limiting (per client IP). 0 disables.
	IngestRateRPS float64
	APIRateRPS    float64
	// AIRatePerMin caps /ai/* per client (AI_RATE_PER_MIN, default 10 a minute), on top
	// of APIRateRPS: every call there is a paid request to the model provider.
	AIRatePerMin float64

	// Graph core: when true, refuse to start if the graph store is unreachable
	// instead of silently falling back to the in-memory store.
	GraphStrict bool

	// GraphTTL enables staleness pruning: nodes/edges not re-observed within this
	// window are removed, so assets that left the source feeds stop generating
	// phantom attack paths. 0 (default) disables pruning.
	GraphTTL time.Duration

	// AlertWindow is how long a Falco alert counts as live, from the time it fired
	// (FALCO_ALERT_WINDOW, default 24h). Past it the asset keeps the rule, the priority and
	// the time, and its routes go back to their own priority.
	AlertWindow time.Duration

	// GraphSweep applies complete snapshots: when a source that described a scope in full
	// (one scanned image, one AWS account and region, a cluster posted with
	// ?snapshot=) no longer lists something it did, that assertion is withdrawn, and an
	// element nobody asserts any more leaves the graph. On by default; false keeps every
	// element until GRAPH_TTL, as before 1.23.
	GraphSweep bool

	// ScrubIngest redacts secret-looking values (AWS/GitHub/Slack tokens, private
	// keys, `secret=…` assignments) out of scanner output before it is stored, so
	// the attack map never persists a live credential. On by default - disable only
	// with a deliberate reason. Retention of the (scrubbed) findings is handled by
	// GraphTTL; the graph is derived and re-seedable, so nothing sensitive needs to
	// live there long-term.
	ScrubIngest bool

	// ── Agentless connectors (PULL ingestion) ───────────────────────
	// ConnectorsEnabled lists the agentless connectors to run, e.g. "aws". Empty
	// (default) runs none - ingestion stays push-only. Connectors pull from
	// external systems on a schedule (leader-only) and feed the same bus.
	ConnectorsEnabled []string
	// ConnectorInterval is how often every enabled connector pulls. Default 15m.
	ConnectorInterval time.Duration
	// ConnectorTimeout bounds a single connector's pull so one hung external call
	// can't block the others or the schedule. Default 2m.
	ConnectorTimeout time.Duration
	// ConnectorTenant routes every connector's events to this tenant's graph.
	// Default "default".
	ConnectorTenant string

	// AWS connector. AWSConnectorMode is "fixtures" (default - pull from local
	// describe-* JSON, no credentials needed) or "sdk" (live AWS). AWSFixturesDir
	// is the JSON directory for fixtures mode; AWSRegion / AWSRoleARN configure
	// sdk mode (region, plus an optional cross-account read-only role to assume).
	// AWS_ROLE_ARN is a name the SDK reads too, and in a pod with IRSA it is EKS that
	// sets it: AWS_CONNECTOR_ROLE_ARN says the same and is the engine's alone.
	AWSConnectorMode string
	AWSFixturesDir   string
	AWSRegion        string
	AWSRoleARN       string

	// Azure connector. AzureConnectorMode is "fixtures" (default - pull from local
	// normalized `az network`/`az vm -o json` state, no credentials needed) or "sdk"
	// (live Azure, wired extension point). AzureFixturesDir is the JSON directory for
	// fixtures mode.
	AzureConnectorMode string
	AzureFixturesDir   string

	// Kubernetes connector. K8SConnectorMode is "incluster" (default - the cluster the
	// backend runs in, read with its service account) or "fixtures" (a kubectl dump on
	// disk). K8SClusterName names the cluster, and is required: names repeat across
	// clusters, and on EKS the name is how its objects meet the AWS account's.
	// K8SAWSAccount is the AWS account its nodes run in, on EKS, so a pod's escape to its
	// node meets the instance the AWS connector read.
	K8SConnectorMode string
	K8SClusterName   string
	K8SAWSAccount    string
	K8SFixturesDir   string

	// CORS: browser origins allowed to call the API cross-origin. Defaults to the
	// local Vite dev server + the docker-compose dashboard. Set to "*" to allow any
	// origin (not recommended), or to your dashboard's real origin in production.
	CORSAllowedOrigins []string

	// TrustedProxyCIDRs lists the reverse proxies / ingresses in front of this service,
	// as CIDRs or bare addresses. It decides whether X-Forwarded-For may be believed.
	//
	// Empty (the default) means no proxy: per-IP controls key on the connecting peer and
	// the header is ignored. That is the safe default - a client can write any header it
	// likes, so trusting one unconditionally let a brute force rotate the header to evade
	// the account lockout, and let it name a victim's address to lock that victim out.
	//
	// Set it when a proxy really is in front, or every request will look like it came
	// from the proxy and one attacker's guesses will lock out everybody at once.
	TrustedProxyCIDRs []string

	// GraphQLIntrospection controls whether __schema/__type may be queried:
	// "on", "off", or empty to follow the auth posture (on while the API is open and
	// GraphiQL is served, off once a credential is required). The schema is a complete
	// map of every query and argument the service accepts, so an authenticated
	// deployment does not hand it to every viewer-role token by default.
	GraphQLIntrospection string

	// StoreEncryptionKey encrypts the file-backed governance stores and the audit
	// log at rest (AES-256-GCM). A 64-hex-char value is the raw key; anything else
	// is a passphrase. Empty (default) → plaintext on disk. With a key, a record it did
	// not seal is refused.
	StoreEncryptionKey string

	// StoreSealExisting seals, at startup and before the stores open, what they hold
	// from before StoreEncryptionKey was set (STORE_SEAL_EXISTING, default false): the
	// seal-stores subcommand for an engine that is hard to stop and run a command
	// against, a Kubernetes pod. For one start - left on, every start seals whatever
	// plaintext it finds.
	StoreSealExisting bool

	// ExportSigningKey is an Ed25519 private key (64-hex seed) used to sign the
	// OSCAL/SIEM exports so a consumer can verify integrity + origin. Empty → unsigned.
	ExportSigningKey string

	// AuthLockoutThreshold: different wrong API credentials from one IP within a 5-minute
	// window before that IP is locked out (HTTP 429) for 15 minutes and an alert is
	// logged + audited. 0 disables. ExfilAlertThreshold: attack-path views/exports
	// by one principal within 5 minutes before an exfiltration alert fires. 0 disables.
	AuthLockoutThreshold int
	ExfilAlertThreshold  int

	// Observability
	// SecretErrors collects problems found while reading <KEY>_FILE secrets. Load
	// cannot return an error, so the refusal to start lives in checkSecretConfig -
	// same shape as the production and auth gates.
	SecretErrors []string

	// IgnoredSettings collects the settings whose value could not be used - GRAPH_TTL=7d -
	// and what is used instead. main logs them, one line each, and the start goes on.
	IgnoredSettings []IgnoredSetting

	LogLevel string
	// LogFormat is "text" (human, the demo default) or "json" (log pipelines).
	LogFormat string
}

// Load reads configuration from the environment, applying sane defaults so the
// stack runs against the bundled docker-compose with zero configuration.
func Load() Config {
	// The backend usually runs from backend/ (make run-backend), while the
	// shared .env lives at the repo root next to docker-compose: try both, so
	// one file configures everything. Real env vars always win.
	loadDotEnv(".env")
	loadDotEnv(filepath.Join("..", ".env"))

	sec := &secretReader{}
	set := &settingReader{}
	getbool, getint, getfloat := set.getbool, set.getint, set.getfloat
	getdur, getdurOrOff := set.getdur, set.getdurOrOff
	cfg := Config{
		PostgresDSN: sec.get("POSTGRES_DSN", buildPostgresDSN(sec)),
		GraphStore:  strings.ToLower(strings.TrimSpace(getenv("GRAPH_STORE", "auto"))),
		AGEGraph:    getenv("AGE_GRAPH_NAME", "perspective"),

		NATSURL:         getenv("NATS_URL", ""),
		NATSEmbeddedDir: getenv("NATS_EMBEDDED_DIR", ""),
		NATSStream:      getenv("NATS_STREAM", "PERSPECTIVE"),
		NATSSubject:     getenv("NATS_SUBJECT", "perspective.events.*"),
		NATSTLSCAFile:   getenv("NATS_TLS_CA", ""),
		NATSTLSCertFile: getenv("NATS_TLS_CERT", ""),
		NATSTLSKeyFile:  getenv("NATS_TLS_KEY", ""),
		NATSUser:        getenv("NATS_USER", ""),
		NATSPassword:    sec.get("NATS_PASSWORD", ""),
		NATSMaxAge:      getdur("NATS_MAX_AGE", 7*24*time.Hour),

		Env:         getenv("PG_ENV", "demo"),
		APIAddr:     getenv("API_ADDR", ":8080"),
		IngestAddr:  getenv("INGEST_ADDR", ":8081"),
		MetricsAddr: getenv("METRICS_ADDR", ""),

		OTelEndpoint:           getenv("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		OTelTracesEndpoint:     getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", ""),
		OTelHeaders:            sec.get("OTEL_EXPORTER_OTLP_HEADERS", ""),
		OTelProtocol:           getenv("OTEL_EXPORTER_OTLP_PROTOCOL", ""),
		OTelServiceName:        getenv("OTEL_SERVICE_NAME", ""),
		OTelSampler:            getenv("OTEL_TRACES_SAMPLER", "parentbased_always_on"),
		OTelSamplerArg:         getenv("OTEL_TRACES_SAMPLER_ARG", ""),
		OTelResourceAttributes: getenv("OTEL_RESOURCE_ATTRIBUTES", ""),

		TLSCertFile: getenv("TLS_CERT_FILE", ""),
		TLSKeyFile:  getenv("TLS_KEY_FILE", ""),

		AnalyzerInterval:      getdur("ANALYZER_INTERVAL", 30*time.Second),
		AnalyzerMaxHops:       getint("ANALYZER_MAX_HOPS", 12),
		AnalyzerDBPaths:       getbool("ANALYZER_DB_PATHS", false),
		AnalyzerWorkers:       getint("ANALYZER_WORKERS", 0),
		AnalyzerIncremental:   getbool("ANALYZER_INCREMENTAL", false),
		AttackerProfilePriors: getenv("ATTACKER_PROFILE_PRIORS", ""),
		EPSSTraversalGamma:    getfloat("EPSS_TRAVERSAL_GAMMA", 1.0),
		SeedIAMUsers:          getbool("SEED_IAM_USERS", false),

		AnthropicAPIKey:  sec.get("ANTHROPIC_API_KEY", ""),
		AnthropicModel:   getenv("ANTHROPIC_MODEL", ""),
		AnthropicBaseURL: getenv("ANTHROPIC_BASE_URL", ""),
		AIMaxTokens:      getint("AI_MAX_TOKENS", 0),
		HFToken:          sec.get("HF_TOKEN", sec.get("HUGGINGFACE_API_KEY", "")),
		HFModel:          getenv("HF_MODEL", ""),
		HFBaseURL:        getenv("HF_BASE_URL", ""),

		DashboardURL: getenv("DASHBOARD_URL", ""),
		GitHubToken:  sec.get("GITHUB_TOKEN", ""),
		GitHubAPIURL: getenv("GITHUB_API_URL", "https://api.github.com"),
		GitHubDryRun: getbool("GITHUB_DRY_RUN", false),

		RepoAllowlist: getlist("REPO_ALLOWLIST", ""),
		PRAttribution: getenv("PR_ATTRIBUTION", "diff"),

		GitLabToken:  sec.get("GITLAB_TOKEN", ""),
		GitLabAPIURL: getenv("GITLAB_API_URL", "https://gitlab.com/api/v4"),
		GitLabDryRun: getbool("GITLAB_DRY_RUN", false),

		OpenSearchURL: getenv("OPENSEARCH_URL", ""),

		ThreatIntelEnabled: getbool("THREATINTEL", false),
		KEVFeedURL:         getenv("KEV_FEED_URL", ""),
		EPSSAPIURL:         getenv("EPSS_API_URL", ""),

		CoverageStaleAfter: getdur("COVERAGE_STALE_AFTER", 24*time.Hour),

		KEVHoldoutEnabled: getbool("KEV_HOLDOUT", false),
		KEVHoldoutPath:    getenv("KEV_HOLDOUT_PATH", ""),
		// 30 days: the horizon EPSS forecasts over, so the sealed prediction and the
		// graded question cover the same span. Kept literal rather than imported from
		// kevholdout - config imports no feature package.
		KEVHoldoutWindow: getdur("KEV_HOLDOUT_WINDOW", 30*24*time.Hour),

		IngestHMACSecret:   sec.get("INGEST_HMAC_SECRET", ""),
		IngestHMACSecrets:  sec.get("INGEST_HMAC_SECRETS", ""),
		IngestHMACAcceptV1: getbool("INGEST_HMAC_ACCEPT_V1", false),
		APITokens:          sec.get("API_TOKENS", ""),

		OIDCJWKSURL:   getenv("OIDC_JWKS_URL", ""),
		OIDCIssuer:    getenv("OIDC_ISSUER", ""),
		OIDCAudience:  getenv("OIDC_AUDIENCE", ""),
		OIDCClientID:  getenv("OIDC_CLIENT_ID", ""),
		OIDCAuthURL:   getenv("OIDC_AUTHORIZE_URL", ""),
		OIDCTokenURL:  getenv("OIDC_TOKEN_URL", ""),
		OIDCScopes:    getenv("OIDC_SCOPES", "openid profile email"),
		OIDCLogoutURL: getenv("OIDC_LOGOUT_URL", ""),

		OIDCRoleClaim:   getenv("OIDC_ROLE_CLAIM", ""),
		OIDCGroupsClaim: getenv("OIDC_GROUPS_CLAIM", ""),
		OIDCTenantClaim: getenv("OIDC_TENANT_CLAIM", ""),
		OIDCAppsClaim:   getenv("OIDC_APPS_CLAIM", ""),
		OIDCGroupRoles:  getenv("OIDC_GROUP_ROLES", ""),
		OIDCDefaultRole: getenv("OIDC_DEFAULT_ROLE", ""),

		APIAnonymousRole: getenv("API_ANONYMOUS_ROLE", ""),

		AuditLogPath:      getenv("AUDIT_LOG_PATH", ""),
		AuditRetention:    getdur("AUDIT_RETENTION", 0),
		AuditReadsWindow:  getdurOrOff("AUDIT_READS_WINDOW", time.Minute),
		SuppressionsPath:  getenv("SUPPRESSIONS_PATH", ""),
		GovernanceBackend: set.oneOf("GOVERNANCE_BACKEND", getenv("GOVERNANCE_BACKEND", "file"), "file", "postgres"),
		HistoryPath:       getenv("HISTORY_PATH", ""),
		TicketsPath:       getenv("TICKETS_PATH", ""),
		TicketWebhookURL:  sec.get("TICKET_WEBHOOK_URL", ""),
		ValidationsPath:   getenv("VALIDATIONS_PATH", ""),

		AlertWebhookURL:    sec.get("ALERT_WEBHOOK_URL", ""),
		AlertWebhookFormat: set.oneOf("ALERT_WEBHOOK_FORMAT", getenv("ALERT_WEBHOOK_FORMAT", "slack"), "slack", "generic"),

		IngestRateRPS: getfloat("INGEST_RATE_RPS", 30),
		APIRateRPS:    getfloat("API_RATE_RPS", 60),
		AIRatePerMin:  getfloat("AI_RATE_PER_MIN", 10),
		GraphStrict:   getbool("GRAPH_STRICT", false),
		GraphTTL:      getdur("GRAPH_TTL", 0),
		AlertWindow:   getdur("FALCO_ALERT_WINDOW", 24*time.Hour),
		GraphSweep:    getbool("GRAPH_SWEEP", true),
		ScrubIngest:   getbool("SCRUB_INGEST", true),

		ConnectorsEnabled: getlist("CONNECTORS_ENABLED", ""),
		ConnectorInterval: getdur("CONNECTOR_INTERVAL", 15*time.Minute),
		ConnectorTimeout:  getdur("CONNECTOR_TIMEOUT", 2*time.Minute),
		ConnectorTenant:   getenv("CONNECTOR_TENANT", ""),
		AWSConnectorMode:  getenv("AWS_CONNECTOR_MODE", "fixtures"),
		AWSFixturesDir:    getenv("AWS_FIXTURES_DIR", ""),
		AWSRegion:         getenv("AWS_REGION", ""),
		AWSRoleARN:        getenv("AWS_CONNECTOR_ROLE_ARN", getenv("AWS_ROLE_ARN", "")),

		AzureConnectorMode: getenv("AZURE_CONNECTOR_MODE", "fixtures"),
		AzureFixturesDir:   getenv("AZURE_FIXTURES_DIR", ""),

		K8SConnectorMode: getenv("K8S_CONNECTOR_MODE", "incluster"),
		K8SClusterName:   getenv("K8S_CLUSTER_NAME", ""),
		K8SAWSAccount:    getenv("K8S_AWS_ACCOUNT", ""),
		K8SFixturesDir:   getenv("K8S_FIXTURES_DIR", ""),

		CORSAllowedOrigins: getlist("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000"),
		TrustedProxyCIDRs:  getlist("TRUSTED_PROXY_CIDRS", ""),
		GraphQLIntrospection: set.oneOf("GRAPHQL_INTROSPECTION",
			strings.ToLower(strings.TrimSpace(getenv("GRAPHQL_INTROSPECTION", ""))), "", "on", "off"),

		StoreEncryptionKey: sec.get("STORE_ENCRYPTION_KEY", ""),
		StoreSealExisting:  getbool("STORE_SEAL_EXISTING", false),
		ExportSigningKey:   sec.get("EXPORT_SIGNING_KEY", ""),

		AuthLockoutThreshold: getint("AUTH_LOCKOUT_THRESHOLD", 50),
		ExfilAlertThreshold:  getint("EXFIL_ALERT_THRESHOLD", 0),

		LogLevel: set.oneOf("LOG_LEVEL", getenv("LOG_LEVEL", "info"), "info", "debug", "warn", "error"),
		LogFormat: set.oneOf("LOG_FORMAT",
			strings.ToLower(strings.TrimSpace(getenv("LOG_FORMAT", "text"))), "text", "json"),
	}
	if cfg.NATSURL == "" && cfg.NATSEmbeddedDir == "" {
		cfg.NATSURL = "nats://localhost:4222"
	}
	cfg.SecretErrors = sec.errs
	cfg.IgnoredSettings = set.ignored
	return cfg
}

func buildPostgresDSN(sec *secretReader) string {
	host := getenv("POSTGRES_HOST", "localhost")
	port := getenv("POSTGRES_PORT", "5432")
	user := getenv("POSTGRES_USER", "perspective")
	pass := sec.get("POSTGRES_PASSWORD", "perspective")
	db := getenv("POSTGRES_DB", "perspectivegraph")
	// sslmode is configurable (POSTGRES_SSLMODE): the bundled in-cluster Postgres
	// has no TLS so the demo defaults to "disable", but a managed/external DB holds
	// the attack map over a real network and should set "require" (encrypt) or
	// "verify-full" (encrypt + verify the server cert). For full control of the DSN
	// (e.g. sslrootcert), set POSTGRES_DSN directly and this builder is bypassed.
	sslmode := getenv("POSTGRES_SSLMODE", "disable")
	return "host=" + quoteDSN(host) + " port=" + quoteDSN(port) + " user=" + quoteDSN(user) +
		" password=" + quoteDSN(pass) + " dbname=" + quoteDSN(db) + " sslmode=" + quoteDSN(sslmode)
}

// quoteDSN writes a value for the key=value string above, where a blank ends a bare value
// and a backslash takes the next character as it is. In quotes, with those two escaped, a
// password reaches the database as it was set. Only a line end behind it is dropped, as from a
// secret's file: a Kubernetes Secret made with `echo` or from a file has one.
func quoteDSN(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(trimSecret([]byte(v))) + "'"
}

func getenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// secretReader reads values that should not have to live in the process environment.
//
// The environment is one of the least private places on a Unix box: anything that can
// read /proc/<pid>/environ sees it, `docker inspect` prints it in full to anyone in the
// docker group, it lands in crash dumps, and every child process inherits it. Kubernetes
// deployments already avoid the worst of that by sourcing values from a Secret, but the
// value still arrives as an environment variable, and Docker had no equivalent at all.
//
// So every secret also accepts <KEY>_FILE: the path to a file holding the value. That is
// the convention the postgres and mysql images established, and it is what makes Docker
// secrets, Swarm secrets, a Vault Agent sidecar and a Kubernetes Secret mounted as a
// volume all work without the value ever passing through the environment.
type secretReader struct{ errs []string }

// get prefers <KEY>_FILE, then <KEY>, then the default.
//
// A <KEY>_FILE that is set but unreadable is recorded as an ERROR rather than quietly
// falling through to <KEY> or the default. That fallback is the dangerous one: an
// operator who mounted a secret and mistyped the path would start successfully, with an
// empty credential, believing the mount had worked. For an ingest HMAC key or an API
// token that is the difference between a closed deployment and an open one.
func (s *secretReader) get(key, def string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 G703 -- the path comes from <KEY>_FILE, set by whoever runs the process; anyone who can set its environment already owns it
		switch {
		case err != nil:
			s.errs = append(s.errs, key+"_FILE is set to "+path+" but it cannot be read: "+err.Error())
		case len(trimSecret(b)) == 0:
			s.errs = append(s.errs, key+"_FILE is set to "+path+" but the file is empty")
		default:
			return trimSecret(b)
		}
		return "" // never fall through to a weaker source once a file was named
	}
	return getenv(key, def)
}

// trimSecret strips the trailing newline a secret file almost always carries (`echo` and
// most secret managers add one) without touching anything else. Deliberately not
// TrimSpace: a passphrase is allowed to begin or end with a space, and silently altering
// a credential is worse than carrying a stray byte.
func trimSecret(b []byte) string {
	return strings.TrimRight(string(b), "\r\n")
}

// getlist parses a comma-separated env var into a trimmed, non-empty slice. A
// var that is present but empty yields an empty slice (an explicit "none"),
// distinct from being unset (which uses def).
func getlist(key, def string) []string {
	v, ok := os.LookupEnv(key)
	if !ok {
		v = def
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// IgnoredSetting is a setting whose value could not be used, so that its default is.
type IgnoredSetting struct {
	Key, Value string
	Using      string // what is used instead
	Want       string // what the setting takes
}

// settingReader reads the settings that are a number, a duration, a switch or one of a few
// words. A value it cannot use is replaced by the default and noted: GRAPH_TTL=7d looks
// right, and without a word about it pruning would be off for good. No setting that holds a
// secret may be read here, because the note carries the value to the log.
type settingReader struct{ ignored []IgnoredSetting }

func (s *settingReader) ignore(key, value, using, want string) {
	// None of these settings takes a long value, or an address. Such a one was meant for another
	// setting, a token or a webhook's URL say, and is not written out.
	if n := utf8.RuneCountInString(value); n > 12 || strings.Contains(value, "@") || strings.Contains(value, "://") {
		value = fmt.Sprintf("(%d characters, not shown)", n)
	}
	s.ignored = append(s.ignored, IgnoredSetting{Key: key, Value: value, Using: using, Want: want})
}

func (s *settingReader) getbool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
		s.ignore(key, v, strconv.FormatBool(def), "true or false")
	}
	return def
}

// getint parses an int env var, falling back to def on absence/parse error.
func (s *settingReader) getint(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
		s.ignore(key, v, strconv.Itoa(def), "a whole number")
	}
	return def
}

// getfloat parses a float env var, falling back to def on absence/parse error.
// A negative value is kept (callers treat <=0 as "disabled").
func (s *settingReader) getfloat(key string, def float64) float64 {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
		s.ignore(key, v, strconv.FormatFloat(def, 'g', -1, 64), "a number, without a unit")
	}
	return def
}

// getdur parses a positive duration; zero, negative or malformed values fall
// back to the default (a non-positive interval would panic time.NewTicker). Zero is
// what is asked for where the default is zero: off.
func (s *settingReader) getdur(key string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if d, err := time.ParseDuration(v); err == nil && (d > 0 || d == def) {
			return d
		}
		s.ignore(key, v, durationUsed(def), wantDuration(v, "more than zero, with its unit: 30s, 15m or 168h"))
	}
	return def
}

// getdurOrOff is getdur for a setting that zero turns off: "0" is zero, and a negative or
// malformed value falls back to the default.
func (s *settingReader) getdurOrOff(key string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			return d
		}
		s.ignore(key, v, durationUsed(def), wantDuration(v, "0, or a number with its unit: 30s, 15m or 168h"))
	}
	return def
}

func durationUsed(def time.Duration) string {
	if def == 0 {
		return "0 (off)"
	}
	return def.String()
}

// inDays matches a duration in days or weeks, which most tools take and Go does not.
var inDays = regexp.MustCompile(`(?i)^\s*(\d{1,5})\s*(d|days?|w|weeks?)\s*$`)

// wantDuration says how to write v, a duration that could not be used: in hours, when it is
// in days or weeks. Those are not read as hours, because an install that has carried
// GRAPH_TTL=7d without effect would start to delete at an upgrade.
func wantDuration(v, otherwise string) string {
	m := inDays.FindStringSubmatch(v)
	if m == nil {
		return otherwise
	}
	hours, _ := strconv.Atoi(m[1])
	hours *= 24
	if strings.EqualFold(m[2][:1], "w") {
		hours *= 7
	}
	return strconv.Itoa(hours) + "h: the longest unit is h"
}

// oneOf is v when it is one of the words a setting takes, def among them, and def when it is
// not. A word counts as the docs write it: to read "Postgres" as postgres from one release
// to the next would move an install's triage to another store.
func (s *settingReader) oneOf(key, v, def string, others ...string) string {
	if v == def || slices.Contains(others, v) {
		return v
	}
	if v != "" {
		words := strings.TrimPrefix(def+", "+strings.Join(others, ", "), ", ")
		s.ignore(key, v, cmp.Or(def, "as if it were not set"), words)
	}
	return def
}

// loadDotEnv is a tiny, dependency-free .env loader. It does not override
// variables already present in the environment.
func loadDotEnv(path string) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured .env path, not attacker-controlled
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(val), `"'`)
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
}

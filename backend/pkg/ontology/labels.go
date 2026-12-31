package ontology

import (
	"cmp"
	"fmt"
	"strings"
)

// Label is the type of a graph vertex (V). The set of labels is the shared
// vocabulary that every collector must map its findings onto.
type Label string

const (
	// Infrastructure
	LabelVirtualMachine Label = "VirtualMachine"
	LabelFunction       Label = "Function" // serverless code with an identity (Lambda)
	LabelContainer      Label = "Container"
	LabelVPC            Label = "VPC"
	LabelLoadBalancer   Label = "LoadBalancer"
	LabelDatabase       Label = "Database" // managed DB (RDS, Cloud SQL…), often a crown jewel
	LabelBucket         Label = "Bucket"   // object storage (S3, GCS…), often a crown jewel
	LabelAPI            Label = "API"      // an HTTP front door to code (API Gateway)

	// Code / App
	LabelRepository Label = "Repository"
	LabelImage      Label = "Image"
	LabelPackage    Label = "Package"
	LabelLibrary    Label = "Library"

	// Identity
	LabelUser             Label = "User"
	LabelIAMRole          Label = "IAM_Role"
	LabelServiceAccount   Label = "ServiceAccount"
	LabelIdentityProvider Label = "IdentityProvider" // SSO/IdP (Okta, Entra, …) - the federated front door

	// Security
	LabelCVE              Label = "CVE"      // known vuln in a dependency (Trivy)
	LabelWeakness         Label = "Weakness" // SAST/code-level weakness, CWE-classified (Semgrep)
	LabelMisconfiguration Label = "Misconfiguration"
	LabelSecret           Label = "Secret"
)

// EdgeType is the type of a directed relationship (E) between two vertices.
type EdgeType string

const (
	// Infrastructure
	EdgeHosts      EdgeType = "HOSTS"
	EdgeConnectsTo EdgeType = "CONNECTS_TO"
	EdgeExposes    EdgeType = "EXPOSES"
	EdgeRoutesTo   EdgeType = "ROUTES_TO"

	// Code / App
	EdgeDependsOn    EdgeType = "DEPENDS_ON"
	EdgeCompiledInto EdgeType = "COMPILED_INTO"
	EdgeBuiltFrom    EdgeType = "BUILT_FROM"

	// Identity
	EdgeAssumes       EdgeType = "ASSUMES"
	EdgeHasPermission EdgeType = "HAS_PERMISSION"
	// EdgeCanEscalateTo is an IAM privilege-escalation primitive: the source
	// principal can, through its permissions, gain the target's privileges.
	EdgeCanEscalateTo EdgeType = "CAN_ESCALATE_TO"
	// EdgeAuthenticates links an IdP to an identity it can authenticate - the SSO
	// front door: compromise/phish the identity at the IdP and you inherit its
	// federated cloud roles.
	EdgeAuthenticates EdgeType = "AUTHENTICATES"
	// EdgeEscapesTo is a container/host-boundary escape: a workload with a
	// host-breaking setting (privileged, hostPath, hostPID/Network/IPC) can break
	// out of its container and take over the node - and from a node, the cluster
	// (MITRE ATT&CK T1611). Distinct from CAN_ESCALATE_TO (an IAM/RBAC primitive).
	EdgeEscapesTo EdgeType = "ESCAPES_TO"

	// Security
	EdgeAffects   EdgeType = "AFFECTS"
	EdgeExploits  EdgeType = "EXPLOITS"
	EdgeMitigates EdgeType = "MITIGATES"
)

// Walkable reports whether an attacker can go along a relationship of this type. A control and
// what it protects are drawn together, and that is no way in.
func (t EdgeType) Walkable() bool { return t != EdgeMitigates }

// validLabels / validEdgeTypes are the closed sets of the ontology vocabulary.
// The AGE store interpolates labels and edge types directly into Cypher (they
// cannot be bound as parameters), so it must validate them against these sets
// first - a defense-in-depth allowlist so a future bug that lets external data
// reach a label/edge type can never become Cypher injection.
var validLabels = map[Label]bool{
	LabelVirtualMachine: true, LabelContainer: true, LabelFunction: true, LabelVPC: true,
	LabelLoadBalancer: true, LabelDatabase: true, LabelBucket: true, LabelAPI: true,
	LabelRepository: true, LabelImage: true, LabelPackage: true, LabelLibrary: true,
	LabelUser: true, LabelIAMRole: true, LabelServiceAccount: true, LabelIdentityProvider: true,
	LabelCVE: true, LabelWeakness: true, LabelMisconfiguration: true, LabelSecret: true,
}

var validEdgeTypes = map[EdgeType]bool{
	EdgeHosts: true, EdgeConnectsTo: true, EdgeExposes: true, EdgeRoutesTo: true,
	EdgeDependsOn: true, EdgeCompiledInto: true, EdgeBuiltFrom: true,
	EdgeAssumes: true, EdgeHasPermission: true, EdgeCanEscalateTo: true, EdgeAuthenticates: true,
	EdgeEscapesTo: true,
	EdgeAffects:   true, EdgeExploits: true, EdgeMitigates: true,
}

// IsValidLabel reports whether l is part of the ontology vocabulary.
func IsValidLabel(l Label) bool { return validLabels[l] }

// IsValidEdgeType reports whether t is part of the ontology vocabulary.
func IsValidEdgeType(t EdgeType) bool { return validEdgeTypes[t] }

// ValidateVocabulary reports the first node label or edge type in ev that is outside
// the ontology.
//
// The vocabulary is a closed set, and it needs to be enforced where EVERY event passes
// rather than in one store implementation. It was checked only by the Apache AGE store,
// so the in-memory backend - the default, and what the demo runs - accepted any string
// as a label or an edge type. Downstream code reasonably assumes the closed set: the AI
// layer renders the target's label and each hop's edge type into the prompt, and a label
// carrying line breaks and a closing fence tag is a prompt-injection payload arriving
// through a field the containment in internal/api/untrusted.go does not cover.
//
// Labels are also interpolated into Cypher by the AGE store, where the closed set is
// what makes that interpolation safe.
func ValidateVocabulary(ev Event) error {
	for _, n := range ev.Nodes {
		if !IsValidLabel(n.Label) {
			return fmt.Errorf("node %q: unknown label %q", n.ID, Truncate(string(n.Label)))
		}
	}
	for _, e := range ev.Edges {
		if !IsValidEdgeType(e.Type) {
			return fmt.Errorf("edge %s->%s: unknown type %q", e.From, e.To, Truncate(string(e.Type)))
		}
	}
	return nil
}

// flags are the node properties that are read as true or false.
var flags = []string{
	PropInternetExposed, PropNetworkExposed, PropCredentialExposed, PropPublicAccess, PropCrownJewel,
	PropTaggedNotSensitive, PropPoliciesRead, PropRuntimeAlert, PropKEV, PropSigned, PropSecretsScrubbed,
}

// ValidateValues reports the first value in ev that can never be right, by its place in the
// event: an element without an id or an end, a flag that is neither true nor false, a
// probability that is none. Nobody reads the string "true" as a flag, and 50 for 50% counts
// as a certainty. A flag that is null is one not given, and so is a probability of 0.
func ValidateValues(ev Event) error {
	for i, n := range ev.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return fmt.Errorf(".nodes[%d] (%q): it has no id", i, Truncate(n.Name))
		}
		for _, flag := range flags {
			v := n.Properties[flag]
			if _, ok := v.(bool); !ok && v != nil {
				return fmt.Errorf(".nodes[%d] (%q): %s is %s, and must be true or false, without quotes",
					i, Truncate(cmp.Or(n.Name, n.ID)), flag, Truncate(fmt.Sprintf("%#v", v)))
			}
		}
	}
	for i, e := range ev.Edges {
		wrong := ""
		switch p := e.ExploitProbability; {
		case strings.TrimSpace(e.From) == "":
			wrong = "it has no from"
		case strings.TrimSpace(e.To) == "":
			wrong = "it has no to"
		case p < 0 || p > 1:
			wrong = fmt.Sprintf("exploit_probability is %v, and must be between 0 and 1 (50%% is 0.5)", p)
		default:
			continue
		}
		return fmt.Errorf(".edges[%d] (%s %q -> %q): %s", i, Truncate(string(e.Type)), Truncate(e.From), Truncate(e.To), wrong)
	}
	return nil
}

// Truncate bounds a rejected value before it reaches an error message or a log line:
// the value is attacker-supplied, and an unbounded one turns a rejection into a way to
// write a page of text into the operator's logs.
func Truncate(s string) string {
	const max = 64
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// Well-known node property keys that drive analysis. Keeping them as constants
// avoids stringly-typed bugs across collectors and the analyzer.
const (
	// PropInternetExposed (bool) marks a node as a valid traversal *seed*. Read it through
	// Node.InternetExposed, which lets a network evaluation decide (PropNetworkExposed).
	PropInternetExposed = "internet_exposed"
	// PropNetworkExposed (bool) is the network source's verdict on whether the internet
	// reaches an asset, from its security groups, address, routes and ACLs - written
	// true or false, every time it describes the asset. Where present it decides: a
	// source that only saw a public address must not outlive that verdict, nor flip it
	// back depending on which of the two arrived last. Properties accumulate across
	// ingests, so a verdict written only when true could never be retracted.
	PropNetworkExposed = "network_exposed"
	// PropCredentialExposed (bool) marks a node as a traversal seed under the
	// credential-origin threat model: an identity whose long-lived credentials could
	// leak (phishing, keys in code). Distinct from internet_exposed so the two origins
	// stay separable; only seeded when the operator opts in (SEED_IAM_USERS).
	PropCredentialExposed = "credential_exposed" // #nosec G101 -- ontology property label, not a credential (name matches gosec's "cred" heuristic)
	// PropPublicAccess (bool) marks a node anyone may use without credentials: a bucket
	// whose ACL or policy grants public read, a role whose trust policy admits any
	// principal. Stronger than internet_exposed, which says only that the node can be
	// reached: an internet-facing database still wants a password, a public bucket does
	// not. A crown jewel carrying it is compromised as it stands - see Node.HeldByAttacker.
	PropPublicAccess = "public_access"
	// PropExposure (string) says in words how the internet reaches a node, or why it does
	// not, beside the verdict in PropNetworkExposed. Written by the feeds that decide it
	// from a resource's own settings: Lambda functions and API Gateway APIs.
	PropExposure = "exposure"
	// PropExposureBasis (string) says what the verdict in PropNetworkExposed was decided on:
	// "security groups, address, route, network ACL", or fewer where the feed did not carry the
	// others. The security groups alone say what is open, and not that anything arrives there.
	PropExposureBasis = "exposure_basis"
	// ExposureFunctionURL and ExposureFunctionPolicy are the two ways the lambda collector
	// finds a function open to anyone. The remediation package picks its fix by them, so
	// both read them from here: a wording changed on one side only would quietly turn the
	// fix for that way into the generic one that names both.
	ExposureFunctionURL    = "function URL without authentication"
	ExposureFunctionPolicy = "function policy lets any AWS principal invoke it"
	// PropCrownJewel (bool) marks a node as a valid traversal *target*.
	PropCrownJewel = "crown_jewel"
	// PropCrownJewelBasis (string) records WHY a node is a crown jewel - "tagged"
	// (an explicit owner tag), "classified:<source>:<kind>" (an authoritative
	// data-classification finding, e.g. Macie/DLP), or "inferred:<signal>" (the
	// engine guessed from a strong signal, e.g. a PII-named data store). So reliance
	// on perfect hand-tagging is reduced *and* the reason is always auditable.
	PropCrownJewelBasis = "crown_jewel_basis"

	// CrownJewelBasisTagged is the provenance of a crown jewel established by a
	// resource tag - the one crown-jewel signal an attacker with tagging rights can
	// forge, and therefore the one the analyzer must be able to rank below an
	// authoritative classification.
	CrownJewelBasisTagged = "tagged"
	// CrownJewelBasisInferred begins the basis of a mark that is only a guess from the name.
	CrownJewelBasisInferred = "inferred:"
	// PropTaggedNotSensitive (bool) is an owner's no: the tags of a data store say that it
	// holds nothing sensitive. It cancels a guess from the name and nothing else (Node.Bool).
	// Written false where the tags do not say it, so the guess counts again once they stop.
	PropTaggedNotSensitive = "tagged_not_sensitive"
	// PropClassification (string) is an asset's data classification from a real
	// classifier (Macie/DLP/tag policy): pii | phi | pci | financial | secret | … -
	// authoritative evidence that the asset holds something worth stealing.
	PropClassification = "classification"
	// PropSecretsScrubbed (bool) marks a node whose property values had a
	// secret-looking token redacted at ingest (see internal/scrub). The finding is
	// kept; the credential value is not - so reading the attack map never hands out
	// a live secret. Its presence is the audit trail that scrubbing fired.
	PropSecretsScrubbed = "secrets_scrubbed"
	// PropSeverity (string) - e.g. CRITICAL/HIGH/MEDIUM/LOW, mainly on findings.
	PropSeverity = "severity"
	// PropCVSS (float64) - base CVSS score when known.
	PropCVSS = "cvss"
	// PropFixedVersion (string) - the version of the package that no longer has the
	// vulnerability; "" when there is none yet. Each package has its own, so the edge from a
	// package to a CVE carries it, with that package's severity. On the CVE itself stand those
	// of one of the packages that have it.
	PropFixedVersion = "fixed_version"

	// Threat-intel enrichment on CVE nodes (see internal/threatintel).
	// PropKEV (bool) - the CVE is in CISA's Known Exploited Vulnerabilities
	// catalog: confirmed exploited in the wild, not merely theoretical.
	PropKEV = "kev"
	// PropEPSS (float64) - FIRST EPSS probability of exploitation in the next
	// 30 days, [0,1]. PropEPSSPercentile is its percentile rank, [0,1].
	PropEPSS           = "epss"
	PropEPSSPercentile = "epss_percentile"

	// Pull-request context, attached by collectors when a scan runs in CI on a
	// PR. The action layer uses these to comment on the right pull request.
	PropRepoSlug  = "repo_slug"  // "owner/name"
	PropPRNumber  = "pr_number"  // int
	PropCommitSHA = "commit_sha" // string

	// Runtime context, attached by the Falco collector. A node with an active
	// runtime alert means an attack path through it is being *actively*
	// exercised, not merely theoretical. A store hands out PropRuntimeAlert only while the
	// node's latest alert is recent (graph.SetAlertWindow); the rest stays.
	PropRuntimeAlert    = "runtime_alert"    // bool
	PropRuntimeAlertAt  = "runtime_alert_at" // string - when it fired, RFC 3339 in UTC
	PropRuntimeRule     = "runtime_rule"     // string - the Falco rule that fired
	PropRuntimePriority = "runtime_priority" // string - Critical/Warning/…

	// Identity-resolution hints. An asset's image reference lets the resolver
	// link a runtime/cloud container to the image a scanner reported on.
	PropImageRef = "image_ref" // "repo:tag"
	PropARN      = "arn"       // cloud resource ARN

	// PropImageRefs (string, comma-separated) is the image of every container of a pod, where
	// PropImageRef is the first one's: "repo:tag", or "repo:tag@sha256:…" where the digest that
	// runs is known. The resolver follows it in place of PropImageRef.
	PropImageRefs = "image_refs"

	// PropAccount is the cloud account an asset belongs to (an AWS account id, a
	// subscription, a project). A real estate is several accounts, and the native
	// identifiers inside them - i-…, sg-…, rtb-… - are unique only WITHIN one: two
	// accounts can hand out the same instance id, and a graph that keyed on it alone
	// would merge two machines into one and invent the paths between them.
	//
	// So it is part of the key for account-scoped assets (see ScopedID), not merely a
	// label to display. Identities are exempt because an ARN already carries the
	// account, and images are exempt on purpose: one vulnerable image really is the
	// same image everywhere, and keeping it one node is what lets a single finding
	// light up every account that runs it.
	PropAccount = "account" // string - e.g. "123456789012"

	// PropWorkload names what replaces an asset by another of its kind when it goes away: the
	// controller of a pod, the autoscaling group of an instance, qualified by all that makes
	// it unique in the estate. A route through the asset is named by it (see RouteKey).
	PropWorkload = "workload" // string - e.g. "cluster=prod/payments/Deployment/api"

	// What gives an identity its next hop, on the edge of that hop and in its source's words. A
	// generated fix takes it away, so a path carries it (analyzer.Step.Via).
	PropPrimitives    = "primitives"     // string - CAN_ESCALATE_TO in an account: the IAM techniques, "; " between them
	PropReason        = "reason"         // string - the same, of a principal that needs no technique
	PropK8sEscalation = "k8s_escalation" // string - CAN_ESCALATE_TO in a cluster: "pods/exec"
	PropK8sBindings   = "k8s_bindings"   // string - ASSUMES a role: the bindings, as JSON (k8s.Binding)
	PropAWSAuth       = "aws_auth"       // string - ASSUMES a role: the ARN that the ConfigMap aws-auth maps
	PropAccessPolicy  = "access_policy"  // string - ASSUMES a role: the ARN of the EKS access policy

	PropUnverified = "unverified" // string - CAN_ESCALATE_TO: what the source could not settle about it; empty when nothing

	// PropPoliciesRead (bool) says that every policy of an identity was read, so what the
	// graph draws from it is all that it may do of what the graph follows, and nothing drawn
	// means nothing it may do. Without it an identity is only named - as the role a function
	// runs as is, where nobody read the account's identities - and nothing drawn from it says
	// nothing.
	PropPoliciesRead = "policies_read"

	// Identity-resolution provenance: when the normalizer *infers* a join (e.g.
	// stitches a container to the image a scanner reported on), it records HOW and
	// HOW SURE, so an analyst can see - and distrust - a heuristic correlation
	// instead of a hard identity. A low confidence is a "verify this link" signal.
	PropResolutionMethod     = "resolution_method"     // string - digest | tag | name
	PropResolutionConfidence = "resolution_confidence" // float64 [0,1]
	PropResolutionAlias      = "resolution_alias"      // string - the raw ref that was matched

	// PropLastSeen (int64, unix seconds) is stamped on every node and edge each
	// time it is observed, so the staleness pruner can remove assets that fell out
	// of the source feeds (a deleted pod, a torn-down SG) instead of letting them
	// linger and produce *phantom* attack paths. Items that predate this stamp (no
	// last_seen) are never pruned - grandfathered until they are next observed.
	PropLastSeen = "last_seen"

	// Supply-chain provenance & trust, attached by the supplychain collector from
	// cosign / SLSA / SBOM data. An *assessed* image carries PropSigned (true or
	// false); its absence means "never assessed", which is distinct from "unsigned".
	// An internet-reachable unsigned image is a tampering vector - the build could
	// be swapped - so it's a first-class supply-chain risk, not just metadata.
	PropSigned            = "signed"             // bool - cosign signature verified
	PropSLSALevel         = "slsa_level"         // int [0..4] - SLSA build provenance level
	PropProvenanceBuilder = "provenance_builder" // string - attested builder identity
	PropSBOMComponents    = "sbom_components"    // int - components recorded from the SBOM

	// PropWeightBasis (string) records WHERE an edge's exploit probability came
	// from, so the score can declare its own trustworthiness instead of presenting
	// a guessed number as fact: kev | epss | runtime (evidence) vs cvss | severity
	// | heuristic (estimate). Stamped by the threat-intel reweighter for kev/epss;
	// the analyzer infers the rest. See analyzer.weightBasisOf.
	PropWeightBasis = "weight_basis"

	// PropEvidenceCount (int) is the number of independent observations behind an
	// edge's probability (e.g. corroborating KEV/runtime sightings). Each one adds to
	// the concentration the weight basis gives the Beta posterior (κ = κ(basis) +
	// count), so evidence only ever tightens it. Absent/0 ⇒ the basis alone. A
	// collector that tracks corroboration count should stamp it.
	PropEvidenceCount = "evidence_count"

	// PropWeightCause (string) identifies the SHARED cause driving an edge's
	// probability - the specific CVE / leaked credential / misconfiguration behind
	// it. Edges with the same cause are perfectly (comonotonically) correlated: in a
	// given world the cause holds or it doesn't, so they succeed or fail together. The
	// risk Monte Carlo couples them with one draw per cause (P(all) = min p, the
	// Fréchet bound), instead of the independent sampling that overstates redundancy
	// across paths that all rest on the same weakness. Absent ⇒ the edge is its own
	// independent cause - except an AFFECTS edge into a CVE, whose cause the analyzer
	// takes to be that CVE (analyzer.weightCauseOf). A feed that knows any other shared
	// cause - a leaked credential, a misconfiguration - stamps it, and a stamped cause wins.
	PropWeightCause = "weight_cause"
)

// StampedWith reports whether a node's properties carry this exact pull-request
// identity: the repository AND the commit, together.
//
// It lives here because two very different callers must agree on it - the API's
// prVerdict query, answering for a running engine, and the CI gate computing a
// verdict in the runner with no engine at all. If those two ever drifted, the same
// commit could be "analysed" one way and "never seen" the other, and a gate would
// pass a build the server would have blocked. One rule, one home.
//
// Both must match. Matching on the SHA alone would attribute a commit to every
// repository that happens to share it (forks, monorepo splits, cherry-picks).
func StampedWith(props map[string]any, slug, sha string) bool {
	if slug == "" || sha == "" {
		return false
	}
	s, _ := props[PropRepoSlug].(string)
	c, _ := props[PropCommitSHA].(string)
	return s == slug && c == sha
}

// Package remediation turns an attack path into concrete "cut an edge"
// artifacts. The insight from the analyzer is that breaking *any* single edge
// of a path neutralizes it - so instead of demanding every finding be fixed,
// PerspectiveGraph proposes the cheapest cut: isolate the exposed workload with a
// Kubernetes NetworkPolicy, scope down an over-broad IAM role, or tighten a
// data store's access, generated as ready-to-review code.
package remediation

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Suggestion is one generated remediation artifact.
type Suggestion struct {
	Title     string `json:"title"`
	Kind      string `json:"kind"`      // "k8s-networkpolicy" | "terraform"
	Filename  string `json:"filename"`  // suggested file name
	Content   string `json:"content"`   // the artifact body (YAML/HCL)
	Rationale string `json:"rationale"` // which edge it cuts and why
	// Cut is the graph edge this artifact severs, in structured form, so the API
	// can *verify* the fix by simulating its removal (what-if) instead of trusting
	// the generator's word - the closed loop, "we proved it cuts the path".
	Cut CutEdge `json:"cut"`
}

// CutEdge identifies the edge a remediation severs (node ids + edge type).
type CutEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

// Rule matches one step of a path and builds the artifact that cuts it. New
// remediations are added by appending to Registry - no switch to edit, and the
// API and the PR commenter automatically pick them up.
type Rule struct {
	Name  string
	Match func(step analyzer.Step, from, to ontology.Node) bool
	Build func(from, to ontology.Node) Suggestion
}

// isECSService reports whether a container node is an ECS service, which the network feed
// marks with its cluster.
func isECSService(n ontology.Node) bool {
	return n.Label == ontology.LabelContainer && propStr(n, "ecs_cluster") != ""
}

func edgeIn(t ontology.EdgeType, set ...ontology.EdgeType) bool {
	for _, s := range set {
		if t == s {
			return true
		}
	}
	return false
}

// Registry is the ordered rule set Generate consults.
var Registry = []Rule{
	{
		// A Kubernetes workload: a NetworkPolicy cuts it off. An ECS service is a container
		// too, but no NetworkPolicy reaches it - its door is a security group, below.
		Name: "isolate-container",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return edgeIn(st.EdgeType, ontology.EdgeExposes, ontology.EdgeRoutesTo, ontology.EdgeHosts) &&
				to.Label == ontology.LabelContainer && !isECSService(to)
		},
		Build: func(_, to ontology.Node) Suggestion { return networkPolicy(to) },
	},
	{
		Name: "restrict-public-ingress",
		Match: func(st analyzer.Step, from, to ontology.Node) bool {
			return edgeIn(st.EdgeType, ontology.EdgeExposes, ontology.EdgeRoutesTo, ontology.EdgeHosts) &&
				(to.Label == ontology.LabelVirtualMachine || isECSService(to)) && from.Label == ontology.LabelLoadBalancer
		},
		Build: func(from, to ontology.Node) Suggestion { return sgRevoke(from, to) },
	},
	{
		Name: "scope-down-admin-role",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeAssumes &&
				to.Label == ontology.LabelIAMRole && to.Bool(ontology.PropCrownJewel)
		},
		Build: func(_, to ontology.Node) Suggestion { return iamScopeDown(to) },
	},
	{
		Name: "revoke-datastore-access",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeHasPermission &&
				(to.Label == ontology.LabelBucket || to.Label == ontology.LabelDatabase)
		},
		Build: func(from, to ontology.Node) Suggestion { return dataStorePolicy(from, to) },
	},
	{
		// IAM privilege escalation: deny the escalation primitives on the source
		// principal so it can no longer reach admin-equivalent access.
		Name: "block-privilege-escalation",
		Match: func(st analyzer.Step, from, _ ontology.Node) bool {
			return st.EdgeType == ontology.EdgeCanEscalateTo &&
				(from.Label == ontology.LabelIAMRole || from.Label == ontology.LabelUser)
		},
		Build: func(from, _ ontology.Node) Suggestion { return privescDeny(from) },
	},
	{
		// A role open to every GitHub repository: pin the token's subject in its trust
		// policy, so only the repositories that deploy with it can assume it.
		Name: "pin-federated-subject",
		Match: func(st analyzer.Step, from, to ontology.Node) bool {
			issuer, _ := from.Properties["oidc_issuer"].(string)
			return st.EdgeType == ontology.EdgeAuthenticates && from.Label == ontology.LabelIdentityProvider &&
				from.InternetExposed() && issuer == githubIssuer && to.Label == ontology.LabelIAMRole
		},
		Build: func(_, to ontology.Node) Suggestion { return pinGitHubSubject(to) },
	},
	{
		// Cloud lateral movement: cut the discovered reachability between two
		// instances (SG-to-SG ingress) so the source can no longer reach the target.
		Name: "segment-lateral-reachability",
		Match: func(st analyzer.Step, _, _ ontology.Node) bool {
			return st.EdgeType == ontology.EdgeConnectsTo
		},
		Build: func(from, to ontology.Node) Suggestion { return networkSegment(from, to) },
	},
	{
		// An internet-exposed Lambda can be invoked by anyone and then use
		// its execution role. Cut the Lambda -> role assumption edge by
		// removing the public invocation path.
		Name: "close-public-lambda",
		Match: func(st analyzer.Step, from, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeAssumes &&
				from.Label == ontology.LabelFunction &&
				from.InternetExposed() &&
				to.Label == ontology.LabelIAMRole
		},
		Build: func(from, to ontology.Node) Suggestion {
			return closePublicLambda(from, to)
		},
	},
}

// Generate inspects a path and emits remediation artifacts for the edges that
// are cheapest to cut, de-duplicated by kind+target.
func Generate(p analyzer.AttackPath) []Suggestion {
	if p.DirectAccess {
		// No edge to cut: the jewel is open as it stands, and closing it is the fix.
		if s, ok := closePublicAccess(p.Target()); ok {
			return []Suggestion{s}
		}
		return nil
	}
	index := map[string]ontology.Node{}
	for _, n := range p.Nodes {
		index[n.ID] = n
	}

	var out []Suggestion
	seen := map[string]bool{}
	for _, st := range p.Steps {
		from, to := index[st.From], index[st.To]
		for _, rule := range Registry {
			if !rule.Match(st, from, to) {
				continue
			}
			s := rule.Build(from, to)
			// The artifact cuts the matched step's edge; record it so the fix is
			// verifiable by simulating that exact removal.
			s.Cut = CutEdge{From: st.From, To: st.To, Type: string(st.EdgeType)}
			key := s.Kind + "|" + s.Filename
			if !seen[key] {
				seen[key] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// ── Choke-point remediation optimizer ───────────────────────────────
//
// Many critical paths share a few edges. Cutting one such edge neutralizes
// every path through it, so the question that matters is not "what are the 50
// paths" but "what is the smallest set of fixes that eliminates the most risk".
// Plan answers it: a weighted greedy set-cover over the artifacts the Registry
// would generate, where a path's weight is its exploit score.

// Fix is one remediation ranked by the share of critical-path risk it removes.
// In a Plan the fixes partition the paths: PathsCut/RiskCovered/CoveragePct are
// the *marginal* contribution at this position, so coverage sums monotonically.
type Fix struct {
	Suggestion  Suggestion
	PathsCut    []string // attack-path ids this fix is credited with eliminating
	PathCount   int
	RiskCovered float64 // sum of those paths' scores (absolute risk removed)
	CoveragePct float64 // RiskCovered / total critical-path risk, in [0,1]
}

// Plan ranks remediations so the top entries are the fewest fixes that
// neutralize the most critical-path risk. Paths a fix shares with an
// earlier-picked fix are credited to the earlier one, so the list reads as an
// ordered "do these in order" plan with cumulative coverage.
func Plan(paths []analyzer.AttackPath) []Fix {
	// fix key -> the suggestion, and the indices of the paths it breaks, ascending.
	//
	// A slice in path order rather than a set: the risks below are summed over it, and a
	// float sum depends on its order. Ranging over a map summed in a different order on
	// every call, so a fix's coverage moved in its last digits from one pass to the next
	// - and so could the plan's ORDER, because two fixes covering the same risk tie on
	// `risk == bestRisk`, which that noise decides.
	sugg := map[string]Suggestion{}
	breaks := map[string][]int{}
	totalRisk := 0.0
	for i, p := range paths {
		totalRisk += p.Score
		for _, s := range Generate(p) {
			key := s.Kind + "|" + s.Filename
			if _, ok := sugg[key]; !ok {
				sugg[key] = s
			}
			if b := breaks[key]; len(b) == 0 || b[len(b)-1] != i { // one path, once
				breaks[key] = append(b, i)
			}
		}
	}

	covered := make([]bool, len(paths))
	var plan []Fix
	for len(breaks) > 0 {
		// Pick the fix removing the most still-uncovered risk; ties → most
		// paths, then smallest key, for deterministic output.
		keys := make([]string, 0, len(breaks))
		for k := range breaks {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		bestKey, bestRisk, bestCount := "", 0.0, 0
		for _, key := range keys {
			risk, count := 0.0, 0
			for _, i := range breaks[key] {
				if !covered[i] {
					risk += paths[i].Score
					count++
				}
			}
			if risk > bestRisk || (risk == bestRisk && count > bestCount) {
				bestKey, bestRisk, bestCount = key, risk, count
			}
		}
		if bestKey == "" || bestRisk == 0 {
			break // nothing left to cover
		}

		var ids []string
		for _, i := range breaks[bestKey] {
			if !covered[i] {
				covered[i] = true
				ids = append(ids, paths[i].ID)
			}
		}
		sort.Strings(ids)
		cov := 0.0
		if totalRisk > 0 {
			cov = bestRisk / totalRisk
		}
		plan = append(plan, Fix{
			Suggestion:  sugg[bestKey],
			PathsCut:    ids,
			PathCount:   len(ids),
			RiskCovered: bestRisk,
			CoveragePct: cov,
		})
		delete(breaks, bestKey)
	}
	return plan
}

// HintRule renders a one-line, human-readable fix hint for a finding node on
// the path (used by the PR commenter alongside the generated artifacts), given the
// node before it too: the asset that has the finding.
type HintRule struct {
	Label  ontology.Label
	Render func(n, before ontology.Node) string
}

// HintRegistry maps finding labels to hint renderers.
var HintRegistry = []HintRule{
	{ontology.LabelCVE, func(n, before ontology.Node) string {
		what := "the affected dependency"
		if before.Label == ontology.LabelLibrary {
			what = CodeSpan(before.Name)
		}
		if fv := propStr(n, ontology.PropFixedVersion); fv != "" {
			return fmt.Sprintf("Upgrade %s to %s to remediate %s.", what, CodeSpan(fv), CodeSpan(n.Name))
		}
		return fmt.Sprintf("Patch or remove %s to remediate %s.", what, CodeSpan(n.Name))
	}},
	{ontology.LabelWeakness, func(n, _ ontology.Node) string {
		msg := propStr(n, "message")
		if msg == "" {
			msg = "Fix the flagged code weakness"
		}
		return OneLine(msg) + location(n)
	}},
	{ontology.LabelSecret, func(n, _ ontology.Node) string {
		return fmt.Sprintf("Rotate the exposed credential and remove it%s; load it from a secret manager instead.", location(n))
	}},
	{ontology.LabelIAMRole, func(n, _ ontology.Node) string {
		if !n.Bool(ontology.PropPublicAccess) {
			return ""
		}
		// No artifact for this one: the right trust policy names the principals that
		// truly need the role, which only its owner knows.
		return fmt.Sprintf("%s can be assumed by anyone: restrict its trust policy (AssumeRolePolicyDocument) to the principals that need it, or add a condition such as `aws:PrincipalOrgID`.", CodeSpan(n.Name))
	}},
}

// Hints returns one fix hint per finding node on the path, in path order. A renderer
// returning "" has nothing to say about that node.
func Hints(p analyzer.AttackPath) []string {
	var out []string
	var before ontology.Node
	for _, n := range p.Nodes {
		for _, h := range HintRegistry {
			if n.Label == h.Label {
				if hint := h.Render(n, before); hint != "" {
					out = append(out, hint)
				}
			}
		}
		before = n
	}
	return out
}

func location(n ontology.Node) string {
	path := propStr(n, "path")
	if path == "" {
		return ""
	}
	if line, ok := n.Properties["line"].(float64); ok && line > 0 {
		return fmt.Sprintf(" (%s)", CodeSpan(fmt.Sprintf("%s:%d", path, int(line))))
	}
	if line, ok := n.Properties["line"].(int); ok && line > 0 {
		return fmt.Sprintf(" (%s)", CodeSpan(fmt.Sprintf("%s:%d", path, line)))
	}
	return fmt.Sprintf(" (%s)", CodeSpan(path))
}

// closePublicAccess is the fix for a crown jewel open to anyone. For a bucket it is
// apply-ready: an S3 public access block needs only the bucket's name, and it overrides
// every public ACL and policy grant at once. A role has no artifact (see its hint). The
// fix carries no Cut - there is no edge to simulate removing.
func closePublicAccess(n ontology.Node) (Suggestion, bool) {
	if n.Label != ontology.LabelBucket || !n.Bool(ontology.PropPublicAccess) {
		return Suggestion{}, false
	}
	name := sanitize(n.Name)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - %q is readable by anyone. Block every
# public ACL and bucket-policy grant on it; a grant that must stay public belongs on a
# bucket that holds nothing sensitive.
resource "aws_s3_bucket_public_access_block" "perspective_block_public_%s" {
  bucket                  = %s
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
`, n.Name, name, hclString(n.Name))
	return Suggestion{
		Title:     "Block public access to " + n.Name,
		Kind:      "terraform",
		Filename:  "block-public-" + name + ".tf",
		Content:   content,
		Rationale: "The sensitive bucket is open to anyone, so no edge stands in the way; blocking public access closes it.",
	}, true
}

func closePublicLambda(lambda, role ontology.Node) Suggestion {
	name := sanitize(lambda.Name)
	exposure := propStr(lambda, ontology.PropExposure)

	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - Lambda %q is publicly invokable.
# The verification proves the public entry point is gone; it does not change
# the permissions granted by the Lambda execution role.

`, lambda.Name)

	switch exposure {
	case ontology.ExposureFunctionURL:
		content += "# This function uses an unauthenticated Lambda Function URL.\n" + lambdaURLFix(lambda.Name)

	case ontology.ExposureFunctionPolicy:
		content += "# This function policy allows any AWS principal to invoke the function.\n" + lambdaPolicyFix

	default:
		// Not a way the lambda collector writes: a function from another feed, or one whose
		// exposure was never read. Naming both ways, and how to tell which is open, beats a
		// file with nothing to apply.
		recorded := ""
		if exposure != "" {
			recorded = fmt.Sprintf(" (it records %q)", exposure)
		}
		content += fmt.Sprintf(`# The graph does not say how anyone can invoke this function%s.
# Check both ways, and apply the fix below that matches:
#
#   aws lambda get-function-url-config --function-name %s
#   aws lambda get-policy --function-name %s

# If the function URL's authorization_type is "NONE":
`, recorded, shellArg(lambda.Name), shellArg(lambda.Name)) + lambdaURLFix(lambda.Name) + `
# If the function policy lets principal "*" invoke the function:
` + lambdaPolicyFix
	}

	return Suggestion{
		Title:     "Close public access to Lambda " + lambda.Name,
		Kind:      "terraform",
		Filename:  "close-public-lambda-" + name + ".tf",
		Content:   content,
		Rationale: "Removes the public Lambda entry point so the internet can no longer reach the function through this path. The verification proves the route is gone, not that the execution role's permissions changed.",
		Cut: CutEdge{
			From: lambda.ID,
			To:   role.ID,
			Type: string(ontology.EdgeAssumes),
		},
	}
}

// lambdaURLFix closes a function URL without authentication.
func lambdaURLFix(function string) string {
	return fmt.Sprintf(`# Update the EXISTING aws_lambda_function_url resource for this function:
#
#   authorization_type = "AWS_IAM"
#
# Do not create a second aws_lambda_function_url resource.

# When authorization_type was "NONE", remove the public Lambda permissions
# explicitly as well. These permissions may have been added automatically
# and are not removed simply by changing or destroying the Function URL.
#
# Remove permissions that grant:
#   lambda:InvokeFunctionUrl
#   lambda:InvokeFunction
# to:
#   principal = "*"
#
# For example:
#
#   aws lambda remove-permission --function-name %s --statement-id <STATEMENT_ID>
`, shellArg(function))
}

// lambdaPolicyFix narrows a function policy that lets any AWS principal invoke it.
const lambdaPolicyFix = `# Update the EXISTING aws_lambda_permission resource(s).
#
# Replace:
#
#   principal = "*"
#
# with the AWS account or service that actually needs to invoke this function.
# Where appropriate, also restrict access with source_arn and/or source_account.
#
# Do not create a new permission resource that preserves public access.
`

func networkPolicy(c ontology.Node) Suggestion {
	app := sanitize(c.Name)
	// The namespace is an ingested property, and unlike its siblings here it used to be
	// written into the manifest raw - so a value carrying a line break inserted keys of
	// its own into a NetworkPolicy this tool then proposes as a fix. sanitize already
	// yields exactly the RFC 1123 label a namespace must be; the cap is that rule's
	// 63-character limit, and an empty result falls back rather than emitting nothing.
	ns := k8sName(propStr(c, "k8s_ns"))
	if ns == "" {
		ns = "default"
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - isolate %q to cut the ingress edge.
# Review and scope the ingress rules to only the senders this workload needs.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: perspective-deny-ingress-%s
  namespace: %s
spec:
  podSelector:
    matchLabels:
      app: %s
  policyTypes:
    - Ingress
  ingress: []   # default-deny: no ingress until explicitly allowed
`, c.Name, app, ns, app)

	return Suggestion{
		Title:     "Deny ingress to " + c.Name,
		Kind:      "k8s-networkpolicy",
		Filename:  "networkpolicy-" + app + ".yaml",
		Content:   content,
		Rationale: "Severs the network exposure edge into the container, breaking the path at the entry point.",
	}
}

func sgRevoke(lb, vm ontology.Node) Suggestion {
	name := sanitize(vm.Name)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - remove the public ingress fronting %q (via %q).
# Replace the 0.0.0.0/0 rule on the relevant security group with your trusted CIDRs.
resource "aws_security_group_rule" "perspective_restrict_%s" {
  type              = "ingress"
  description       = "Restricted by PerspectiveGraph (was 0.0.0.0/0)"
  security_group_id = "REPLACE_WITH_SG_ID"
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/8"] # TODO: your trusted ranges
}
`, vm.Name, lb.Name, name)

	return Suggestion{
		Title:     "Restrict public ingress to " + vm.Name,
		Kind:      "terraform",
		Filename:  "sg-restrict-" + name + ".tf",
		Content:   content,
		Rationale: "Removes the internet exposure on the load balancer / security group fronting the instance.",
	}
}

func iamScopeDown(role ontology.Node) Suggestion {
	name := sanitize(role.Name)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - scope down over-privileged role %q.
# Detach the broad managed policy and attach a least-privilege one:
#   aws iam detach-role-policy --role-name %s --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
resource "aws_iam_role_policy" "perspective_least_privilege_%s" {
  name = "%s-least-privilege"
  role = %s
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = [] # TODO: only the actions this workload actually needs
      Resource = []
    }]
  })
}
`, role.Name, shellArg(role.Name), name, name, hclString(role.Name))

	return Suggestion{
		Title:     "Scope down IAM role " + role.Name,
		Kind:      "terraform",
		Filename:  "iam-scopedown-" + name + ".tf",
		Content:   content,
		Rationale: "Cuts the ASSUMES edge's value by removing admin permissions from the role.",
	}
}

func dataStorePolicy(role, store ontology.Node) Suggestion {
	name := sanitize(store.Name)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - remove %q's access to %q.
# Tighten the resource policy / role permissions so this principal can no longer reach the data store.
resource "aws_iam_role_policy" "perspective_revoke_%s_%s" {
  name = "revoke-%s-access"
  role = %s
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*" # TODO: scope to the ARN of %q
    }]
  })
}
`, role.Name, store.Name, sanitize(role.Name), name, name, hclString(role.Name), store.Name)

	return Suggestion{
		Title:     fmt.Sprintf("Revoke %s access to %s", role.Name, store.Name),
		Kind:      "terraform",
		Filename:  fmt.Sprintf("revoke-%s-%s.tf", sanitize(role.Name), name),
		Content:   content,
		Rationale: "Cuts the HAS_PERMISSION edge from the role to the crown-jewel data store.",
	}
}

// privescDeny attaches a deny policy on the well-known IAM privilege-escalation
// actions to the source principal - apply-ready: it needs only the principal's
// name (no placeholders). A public-trust role gets an extra note to fix its
// trust policy, the other half of why it is reachable.
func privescDeny(p ontology.Node) Suggestion {
	name := sanitize(p.Name)
	resourceType, attr := "aws_iam_role_policy", "role"
	kind := "role"
	if p.Label == ontology.LabelUser {
		resourceType, attr, kind = "aws_iam_user_policy", "user", "user"
	}
	trustNote := ""
	if p.InternetExposed() {
		trustNote = fmt.Sprintf(
			"\n# NOTE: %q is publicly assumable (trust policy allows Principal \"*\").\n"+
				"# Also restrict its AssumeRolePolicyDocument to the principals that truly need it.\n",
			p.Name)
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - neutralize the privilege-escalation
# primitive on %s %q so it can no longer reach admin-equivalent access.%s
resource "%s" "perspective_block_privesc_%s" {
  name = "%s-block-privesc"
  %s = %s
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PerspectiveGraphDenyPrivesc"
      Effect   = "Deny"
      Action   = [
        "iam:PassRole", "iam:AttachRolePolicy", "iam:AttachUserPolicy",
        "iam:PutRolePolicy", "iam:PutUserPolicy", "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
        "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"
      ]
      Resource = "*"
    }]
  })
}
`, kind, p.Name, trustNote, resourceType, name, name, attr, hclString(p.Name))

	return Suggestion{
		Title:     "Block privilege escalation for " + p.Name,
		Kind:      "terraform",
		Filename:  "block-privesc-" + name + ".tf",
		Content:   content,
		Rationale: "Cuts the CAN_ESCALATE_TO edge by denying the IAM actions (PassRole, Attach*/Put* policy, CreatePolicyVersion…) that let this principal escalate to admin.",
	}
}

// githubIssuer is GitHub Actions' OIDC issuer, as the IAM collector records it.
const githubIssuer = "token.actions.githubusercontent.com"

// pinGitHubSubject rewrites the trust of a role any GitHub repository can assume so that
// only named repositories can. The repository is not known here - the trust never said
// it, which is the bug - so the condition carries a placeholder to fill in.
func pinGitHubSubject(role ontology.Node) Suggestion {
	name := sanitize(role.Name)
	account, _ := role.Properties[ontology.PropAccount].(string)
	if account == "" {
		account = "<ACCOUNT_ID>"
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - role %q trusts GitHub Actions without pinning
# the token's subject, so a workflow in ANY repository on GitHub can assume it.
# Name the repositories (and branches or environments) that deploy with it, then set
#   assume_role_policy = data.aws_iam_policy_document.perspective_pin_github_%s.json
# on the role.
data "aws_iam_policy_document" "perspective_pin_github_%s" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::%s:oidc-provider/%s"]
    }
    condition {
      test     = "StringEquals"
      variable = "%s:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "%s:sub"
      values   = ["repo:<OWNER>/<REPO>:ref:refs/heads/main"] # replace with yours
    }
  }
}
`, role.Name, name, name, account, githubIssuer, githubIssuer, githubIssuer)

	return Suggestion{
		Title:    "Pin the GitHub repositories that can assume " + role.Name,
		Kind:     "terraform",
		Filename: "pin-github-subject-" + name + ".tf",
		Content:  content,
		Rationale: "Cuts the AUTHENTICATES edge from GitHub Actions: with the token's sub pinned to your " +
			"repositories, a token minted for any other repository no longer matches the trust.",
	}
}

// networkSegment cuts the discovered lateral reachability (a CONNECTS_TO edge,
// typically an SG-to-SG ingress) between two assets.
func networkSegment(from, to ontology.Node) Suggestion {
	a, z := sanitize(from.Name), sanitize(to.Name)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - cut lateral reachability %q -> %q.
# A security-group rule lets %q reach %q. Remove the SG-to-SG ingress (or VPC
# peering) that admits it; if some access is required, scope it to the exact
# ports/protocols instead of the whole security group.
resource "aws_security_group_rule" "perspective_segment_%s_to_%s" {
  type                     = "ingress"
  description              = %s
  security_group_id        = "REPLACE_WITH_%s_SG_ID"
  source_security_group_id = "REPLACE_WITH_%s_SG_ID"
  protocol                 = "tcp"
  from_port                = 0    # TODO: only the ports this dependency needs
  to_port                  = 0
}
`, from.Name, to.Name, from.Name, to.Name, a, z,
		hclString("Tightened by PerspectiveGraph: "+from.Name+" should not freely reach "+to.Name), z, a)

	return Suggestion{
		Title:     fmt.Sprintf("Segment %s ↛ %s", from.Name, to.Name),
		Kind:      "terraform",
		Filename:  fmt.Sprintf("segment-%s-%s.tf", a, z),
		Content:   content,
		Rationale: "Cuts the CONNECTS_TO edge by removing the security-group reachability the attacker would use for lateral movement.",
	}
}

func propStr(n ontology.Node, key string) string {
	s, _ := n.Properties[key].(string)
	return s
}

// k8sName renders an environment-controlled string as an RFC 1123 label - what a
// Kubernetes namespace or object name must be - bounded to the 63 characters the API
// server accepts. Empty when nothing survives, so the caller decides the fallback.
func k8sName(s string) string {
	out := sanitize(s)
	if len(out) > 63 {
		out = strings.Trim(out[:63], "-")
	}
	return out
}

// hclString renders s as one HCL quoted string, for a name that comes from the
// environment. Go's %q is not one: it leaves "${" and "%{" alone, which HCL reads as the
// start of a template interpolation or directive, and it writes escapes such as \x00
// that HCL does not have. Here a line break, a quote or a backslash stays inside the
// string, and "${" and "%{" are doubled, so they stand for themselves.
func hclString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case (r == '$' || r == '%') && strings.HasPrefix(s[i+1:], "{"):
			b.WriteRune(r)
			b.WriteRune(r)
		case !unicode.IsPrint(r) && r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04X`, r)
		case !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\U%08X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// shellSafe is every character AWS allows in an IAM or Lambda name, plus the separators
// of an ARN: none of them means anything to a shell inside double quotes.
const shellSafe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+=,.@_-:/"

// shellArg renders s as one shell word, for a command a comment shows for someone to
// copy. A name AWS would accept is double-quoted as it always was. Anything else is
// single-quoted, so nothing in it expands when the line is pasted into a shell, and kept
// to one line, so it cannot end the comment it sits in.
func shellArg(s string) string {
	if s != "" && strings.Trim(s, shellSafe) == "" {
		return `"` + s + `"`
	}
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sanitize makes a node name safe for use in k8s/terraform identifiers.
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune('-')
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

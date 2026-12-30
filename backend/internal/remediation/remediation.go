// Package remediation turns an attack path into concrete "cut an edge"
// artifacts. The insight from the analyzer is that breaking *any* single edge
// of a path neutralizes it - so instead of demanding every finding be fixed,
// PerspectiveGraph proposes the cheapest cut: isolate the exposed workload with a
// Kubernetes NetworkPolicy, scope down an over-broad IAM role, or tighten a
// data store's access, generated as ready-to-review code.
package remediation

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Suggestion is one generated remediation artifact.
type Suggestion struct {
	Title     string `json:"title"`
	Kind      string `json:"kind"`      // "k8s-networkpolicy" (YAML) | "terraform" (HCL) | "shell" (aws or kubectl commands)
	Filename  string `json:"filename"`  // suggested file name
	Content   string `json:"content"`   // the artifact body
	Rationale string `json:"rationale"` // which edge it cuts and why; goes into Markdown, so no name of an asset
	// ToFill is what the artifact still misses before it does what its title says, a short
	// phrase each: until somebody fills it in, it is a draft.
	ToFill []string `json:"to_fill,omitempty"`
	// Target is the id of the asset the artifact closes, for one that cuts no edge (Cuts).
	Target string `json:"target,omitempty"`
	// Cut is the graph edge this artifact severs, in structured form, so the API
	// can *verify* the fix by simulating its removal (what-if) instead of trusting
	// the generator's word.
	Cut CutEdge `json:"cut"`
	// Cuts is every edge it severs, Cut the first of them. None for an asset that is open to
	// anyone: no edge stands for that access, and the artifact closes Target instead.
	Cuts []CutEdge `json:"cuts,omitempty"`
}

// alsoCuts adds edges that the same artifact severs, on other routes.
func (s *Suggestion) alsoCuts(edges []CutEdge) {
	for _, e := range edges {
		if !slices.Contains(s.Cuts, e) {
			s.Cuts = append(s.Cuts, e)
		}
	}
}

// Complete reports whether the artifact does what its title says as it stands. It can still
// take away access that something needs, so a person reads a complete one as well.
func (s Suggestion) Complete() bool { return len(s.ToFill) == 0 }

// AppliedTo is the graph once the artifact has done what it is for.
func (s Suggestion) AppliedTo(snap graph.Snapshot) graph.Snapshot {
	if len(s.Cuts) == 0 {
		return analyzer.Without(snap, nil, s.Target)
	}
	return analyzer.Without(snap, EdgeCuts(s.Cuts))
}

// CutEdge identifies the edge a remediation severs (node ids + edge type).
type CutEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

// EdgeCuts gives edges as a what-if takes them.
func EdgeCuts(edges []CutEdge) []analyzer.EdgeCut {
	cuts := make([]analyzer.EdgeCut, len(edges))
	for i, c := range edges {
		cuts[i] = analyzer.EdgeCut{From: c.From, To: c.To, Type: ontology.EdgeType(c.Type)}
	}
	return cuts
}

// Rule matches one step of a path and builds the artifact that cuts it. New
// remediations are added by appending to Registry - no switch to edit, and the
// API and the PR commenter automatically pick them up.
type Rule struct {
	Name  string
	Match func(step analyzer.Step, from, to ontology.Node) bool
	Build func(step analyzer.Step, from, to ontology.Node) Suggestion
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
		Build: func(_ analyzer.Step, _, to ontology.Node) Suggestion { return networkPolicy(to) },
	},
	{
		Name: "restrict-public-ingress",
		Match: func(st analyzer.Step, from, to ontology.Node) bool {
			return edgeIn(st.EdgeType, ontology.EdgeExposes, ontology.EdgeRoutesTo, ontology.EdgeHosts) &&
				(to.Label == ontology.LabelVirtualMachine || isECSService(to)) && from.Label == ontology.LabelLoadBalancer
		},
		Build: func(_ analyzer.Step, from, to ontology.Node) Suggestion { return sgRevoke(from, to) },
	},
	{
		// A role of a cluster: no change in a cloud account touches it. What gives it to the
		// account - a binding, on EKS also a mapping or an access policy - is what goes.
		Name: "unbind-kubernetes-role",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeAssumes && to.KubernetesRole()
		},
		Build: unbindRole,
	},
	{
		Name: "scope-down-admin-role",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeAssumes &&
				to.Label == ontology.LabelIAMRole && to.Bool(ontology.PropCrownJewel) && !to.KubernetesRole() && !serviceLinked(to)
		},
		Build: func(_ analyzer.Step, _, to ontology.Node) Suggestion { return iamScopeDown(to) },
	},
	{
		Name: "revoke-datastore-access",
		Match: func(st analyzer.Step, _, to ontology.Node) bool {
			return st.EdgeType == ontology.EdgeHasPermission &&
				(to.Label == ontology.LabelBucket || to.Label == ontology.LabelDatabase)
		},
		Build: func(_ analyzer.Step, from, to ontology.Node) Suggestion { return dataStorePolicy(from, to) },
	},
	{
		// IAM privilege escalation: deny the source principal the actions it escalates
		// with, or take the policy away that makes it an administrator as it stands. On a
		// route by a role of a cluster, the hop before this one has the fix.
		Name: "block-privilege-escalation",
		Match: func(st analyzer.Step, from, _ ontology.Node) bool {
			return st.EdgeType == ontology.EdgeCanEscalateTo && !from.KubernetesRole() && !serviceLinked(from) &&
				(from.Label == ontology.LabelIAMRole || from.Label == ontology.LabelUser)
		},
		Build: func(st analyzer.Step, from, _ ontology.Node) Suggestion { return privescDeny(st, from) },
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
		Build: func(_ analyzer.Step, _, to ontology.Node) Suggestion { return pinGitHubSubject(to) },
	},
	{
		// Cloud lateral movement: cut the discovered reachability between two
		// instances (SG-to-SG ingress) so the source can no longer reach the target.
		Name: "segment-lateral-reachability",
		Match: func(st analyzer.Step, _, _ ontology.Node) bool {
			return st.EdgeType == ontology.EdgeConnectsTo
		},
		Build: func(_ analyzer.Step, from, to ontology.Node) Suggestion { return networkSegment(from, to) },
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
		Build: func(_ analyzer.Step, from, to ontology.Node) Suggestion {
			return closePublicLambda(from, to)
		},
	},
}

// Generate inspects a path and emits remediation artifacts for the edges that
// are cheapest to cut. Two edges that one artifact cuts give it once: its file name says which
// asset it is for (slug).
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
	for _, st := range p.Steps {
		from, to := index[st.From], index[st.To]
		for _, rule := range Registry {
			if !rule.Match(st, from, to) {
				continue
			}
			s := rule.Build(st, from, to)
			// The artifact cuts the matched step's edge; record it so the fix is
			// verifiable by simulating that exact removal.
			s.Cut = CutEdge{From: st.From, To: st.To, Type: string(st.EdgeType)}
			s.Cuts = []CutEdge{s.Cut}
			if !s.Complete() {
				s.Content = "# DRAFT: before you apply this file, fill in " + strings.Join(s.ToFill, "; ") + ".\n" + s.Content
			}
			if i := slices.IndexFunc(out, func(o Suggestion) bool { return o.Filename == s.Filename }); i >= 0 {
				out[i].alsoCuts(s.Cuts)
			} else {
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
	// fix key -> the suggestion, and the indices of the paths it breaks, ascending. The file
	// name in the key says which asset the fix is for: two of one name have a fix each.
	//
	// A slice in path order rather than a set: the risks below are summed over it, and a
	// float sum depends on its order. Ranging over a map summed in a different order on
	// every call, so a fix's coverage moved in its last digits from one pass to the next
	// - and so could the plan's ORDER, because two fixes covering the same risk tie on
	// `risk == bestRisk`, which that noise decides.
	sugg := map[string]*Suggestion{}
	breaks := map[string][]int{}
	totalRisk := 0.0
	for i, p := range paths {
		totalRisk += p.Score
		for _, s := range Generate(p) {
			key := s.Kind + "|" + s.Filename
			if first, ok := sugg[key]; ok {
				first.alsoCuts(s.Cuts)
			} else {
				sugg[key] = &s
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
			Suggestion:  *sugg[bestKey],
			PathsCut:    ids,
			PathCount:   len(ids),
			RiskCovered: bestRisk,
			CoveragePct: cov,
		})
		delete(breaks, bestKey)
	}
	// A fix is asked for by its title (remediationPlan(title:)). Where no source tells two
	// assets of one name apart, their files do.
	titles := map[string]int{}
	for _, f := range plan {
		titles[f.Suggestion.Title]++
	}
	for i, f := range plan {
		if titles[f.Suggestion.Title] > 1 {
			plan[i].Suggestion.Title += " (" + f.Suggestion.Filename + ")"
		}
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
// complete: an S3 public access block needs only the bucket's name, and it overrides
// every public ACL and policy grant at once. A role has no artifact (see its hint). The
// fix carries no Cut - there is no edge to simulate removing.
func closePublicAccess(n ontology.Node) (Suggestion, bool) {
	if n.Label != ontology.LabelBucket || !n.Bool(ontology.PropPublicAccess) {
		return Suggestion{}, false
	}
	name := slug(n.Name, n.ID)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - %q is readable by anyone. Block every
# public ACL and bucket-policy grant on it; a grant that must stay public belongs on a
# bucket that holds nothing sensitive. A website that is served from this one goes offline.
# If your Terraform has this resource for the bucket already, change that one: two undo each other.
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
		Target:    n.ID,
	}, true
}

func closePublicLambda(lambda, role ontology.Node) Suggestion {
	name := slug(lambda.Name, lambda.ID)
	exposure := propStr(lambda, ontology.PropExposure)

	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - Lambda %q%s is publicly invokable.
# This closes the way in. What the execution role of the function may do stays as it is.

`, lambda.Name, place(lambda))

	// The change is one in a resource the reader has: the file says which, and applies nothing.
	var toFill gaps
	function := toFill.arg(lambda.Name, functionName, "the name of the function")
	switch exposure {
	case ontology.ExposureFunctionURL:
		content += "# This function uses an unauthenticated Lambda Function URL.\n" + lambdaURLFix(function)
		toFill = append(toFill, "authorization_type in the aws_lambda_function_url resource you have")

	case ontology.ExposureFunctionPolicy:
		content += "# This function policy allows any AWS principal to invoke the function.\n" + lambdaPolicyFix
		toFill = gaps{"the principal in the aws_lambda_permission resource you have"} // it has no command

	default:
		toFill = append(toFill, "the change that matches, in the resource you have")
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
#   aws lambda get-function-url-config --function-name=%s
#   aws lambda get-policy --function-name=%s

# If the function URL's authorization_type is "NONE":
`, recorded, function, function) + lambdaURLFix(function) + `
# If the function policy lets principal "*" invoke the function:
` + lambdaPolicyFix
	}

	return Suggestion{
		Title:     "Close public access to Lambda " + lambda.Name + place(lambda),
		Kind:      "terraform",
		Filename:  "close-public-lambda-" + name + ".tf",
		Content:   content,
		Rationale: "Removes the public Lambda entry point so the internet can no longer reach the function through this path. What its execution role may do stays as it is.",
		ToFill:    toFill,
		Cut: CutEdge{
			From: lambda.ID,
			To:   role.ID,
			Type: string(ontology.EdgeAssumes),
		},
	}
}

// lambdaURLFix closes a function URL without authentication. The function is a word for a command.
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
#   aws lambda remove-permission --function-name=%s --statement-id <STATEMENT_ID>
`, function)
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

// networkPolicy denies all ingress to a workload's pods. It selects them by the labels the
// collector read from the cluster: a selector made up from the pod's name selects no pod, and
// a policy that selects none is accepted and changes nothing. What is not known is left as a
// value the API server refuses.
//
// Policies add up: one takes nothing away that another allows, and the engine reads none of
// them. So the file lists them, and asks for a check before the route is suppressed.
func networkPolicy(c ontology.Node) Suggestion {
	_, app := workload(c)
	app = slug(app, ontology.RouteKey(c))
	fix := Suggestion{
		Title:     "Deny ingress to " + called(c) + place(c),
		Kind:      "k8s-networkpolicy",
		Filename:  "networkpolicy-" + app + ".yaml",
		Rationale: "Closes the network route into the pods, where no other policy lets the traffic in, and so breaks the path at its entry point.",
	}
	if c.Bool("k8s_host_network") {
		fix.Rationale = "A NetworkPolicy closes the network route into the pods, once they no longer use the network of their node."
		fix.ToFill = []string{"hostNetwork: false in the pod template of the workload"}
		fix.Content = fmt.Sprintf(`# PerspectiveGraph auto-remediation - isolate %q%s to cut the ingress edge.
# There is no policy in this file yet. The pods use the network of their node (hostNetwork: true), and
# most network plugins do not apply a NetworkPolicy to such pods: it is accepted, and closes nothing.
# Set hostNetwork: false in the pod template of the workload, and send the dump of the cluster again:
# this fix then has the policy.
# If the pods need the network of the node, close their ports in the firewall of the nodes instead. On
# AWS that is the security group of the nodes.
`, called(c), place(c))
		return fix
	}
	var toFill []string
	// The namespace comes from the cluster and is written as it is, so a value that is no
	// namespace - one with a line break would insert keys of its own - is left out.
	ns := propStr(c, "k8s_ns")
	if ns == "" || ns != k8sName(ns) {
		ns = "REPLACE_WITH_THE_NAMESPACE"
		toFill = append(toFill, "the namespace of the pods")
	}
	selector, matchLabels := "", ""
	for _, l := range selectorOf(c) {
		selector += "," + l.key + "=" + l.value
		matchLabels += fmt.Sprintf("\n      %q: %q", l.key, l.value)
	}
	check := "It applies to the pods this command lists. Check that they are the ones you mean:\n" +
		"#   kubectl get pods -n " + ns + " -l " + shellArg(strings.TrimPrefix(selector, ","))
	if selector == "" {
		matchLabels = " REPLACE_WITH_THE_LABELS_OF_THE_PODS # as a map, one line each:  app: my-app"
		toFill = append(toFill, "the labels of the pods")
		check = "Take the labels that every pod of this workload has, and keeps when it is replaced:\n" +
			"#   kubectl get pods -n " + ns + " --show-labels"
	}
	ingress := "[]   # default-deny: no ingress until explicitly allowed"
	if ns == "kube-system" {
		// DNS for one: with nobody let in, no pod of the cluster finds another by its name.
		ingress = "REPLACE_WITH_WHO_NEEDS_THESE_PODS # a list of rules; [] lets nobody in"
		toFill = append(toFill, "who needs these pods, because the whole cluster can depend on them")
	}
	fix.ToFill = toFill
	fix.Content = fmt.Sprintf(`# PerspectiveGraph auto-remediation - isolate %q%s to cut the ingress edge.
# %s
# It blocks every sender that no other policy lets in, the ones the pods need as well: name those
# under ingress first. What another policy allows stays open. This command lists the policies:
#   kubectl get networkpolicy -n %s
# It takes effect where the network plugin of the cluster enforces network policies, and seldom on pods
# that use the network of their node (hostNetwork: true).
# Check from outside that the route is closed. Only then suppress it, with the reason mitigating-control.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: perspective-deny-ingress-%s
  namespace: %q
spec:
  podSelector:
    matchLabels:%s
  policyTypes:
    - Ingress
  ingress: %s
`, called(c), place(c), check, ns, app, ns, matchLabels, ingress)
	return fix
}

// What Kubernetes takes as the key and as the value of a label.
var (
	labelKey   = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	labelValue = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?$`)
)

type label struct{ key, value string }

// selectorOf gives the labels the collector kept of a pod (k8s_labels). None unless every one
// is a label: the redaction writes over a value that looks like a secret, and with that in its
// selector a policy selects no pod. None either with a key there twice, which no pod has: the policy
// would go by the last value, and the command that lists its pods by both.
func selectorOf(pod ontology.Node) []label {
	var labels []label
	for _, l := range strings.Split(propStr(pod, "k8s_labels"), ",") {
		key, value, _ := strings.Cut(l, "=")
		if !labelKey.MatchString(key) || !labelValue.MatchString(value) ||
			slices.ContainsFunc(labels, func(l label) bool { return l.key == key }) {
			return nil
		}
		labels = append(labels, label{key, value})
	}
	return labels
}

func sgRevoke(lb, vm ontology.Node) Suggestion {
	_, name := workload(vm)
	var toFill gaps
	find := fmt.Sprintf(`# Find the security groups of the load balancer, and the rule that is open to 0.0.0.0/0 or ::/0:
#   aws elbv2 describe-load-balancers --names %s --query "LoadBalancers[].SecurityGroups[]"
%s# A network load balancer can have no group: the rule is then in a group of the workload itself.
# Everyone loses this way in. If some addresses need it, give them a rule of their own first.
`, toFill.arg(lb.Name, loadBalancerName, "the name of the load balancer"), rulesOfGroup)
	return Suggestion{
		Title:    "Restrict public ingress to " + called(vm) + place(vm),
		Kind:     "shell",
		Filename: "sg-restrict-" + slug(name, ontology.RouteKey(vm)) + ".sh",
		Content: fmt.Sprintf("# PerspectiveGraph auto-remediation - remove the public ingress fronting %s%s (via %s).\n",
			quoted(called(vm)), place(vm), quoted(lb.Name)) + find + revokeRule,
		Rationale: "Removes the internet exposure on the load balancer / security group fronting the instance.",
		ToFill:    append(toFill, "the security group", "its rule that is open to the internet"),
	}
}

// What closes a security group is to take the open rule away: a rule beside it, however narrow,
// leaves it as it is. The graph keeps no ids of groups and rules, so a person looks them up.
const (
	rulesOfGroup = `#   aws ec2 describe-security-group-rules --filters "Name=group-id,Values=<ID_OF_THE_GROUP>"
`
	revokeRule = `# If Terraform manages the rule, take it out there: its next apply brings it back.
aws ec2 revoke-security-group-ingress --group-id REPLACE_WITH_THE_ID_OF_THE_GROUP \
  --security-group-rule-ids REPLACE_WITH_THE_ID_OF_THE_RULE
`
)

// iamScopeDown takes from a principal the policy that gives it too much. Which one that is,
// how the principal has it, and what it needs in its place, the graph does not say: a draft.
func iamScopeDown(p ontology.Node) Suggestion {
	if ssoRole(p) {
		return permissionSet(p, "#   Take the policy that allows everything out of it, and allow what its users need.\n")
	}
	var toFill gaps
	kind := "role"
	if p.Label == ontology.LabelUser {
		kind = "user"
	}
	name := toFill.arg(p.Name, iamName, "the name of the "+kind)
	group := ""
	if kind == "user" {
		group = "\n# or, from a group (the user loses all that the group gives):\n" +
			"#   aws iam remove-user-from-group --user-name=" + name + " --group-name REPLACE_WITH_THE_NAME_OF_THE_GROUP"
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - scope down over-privileged %[1]s %[2]s%[5]s.
# See which of its policies allows more than it needs:
%[6]s
# The last command below takes away an attached policy. AdministratorAccess has the ARN
#   "arn:%[4]s:iam::aws:policy/AdministratorAccess"
# If it is an inline policy, put this in the place of the last command:
#   aws iam delete-%[1]s-policy --%[1]s-name=%[3]s --policy-name REPLACE_WITH_THE_NAME_OF_THE_POLICY%[7]s
# If Terraform manages the %[1]s, make the change there: its next apply undoes this one.

# Give it the permissions it needs and, once that is done, take the broad policy away.
aws iam put-%[1]s-policy --%[1]s-name=%[3]s --policy-name perspectivegraph-least-privilege \
  --policy-document file://REPLACE_WITH_THE_PERMISSIONS_IT_NEEDS.json &&
aws iam detach-%[1]s-policy --%[1]s-name=%[3]s \
  --policy-arn REPLACE_WITH_THE_ARN_OF_THE_BROAD_POLICY
`, kind, quoted(p.Name), name, cmp.Or(partition(p), "<PARTITION>"), place(p), policiesOf(kind, name), group)

	return Suggestion{
		Title:     "Scope down IAM " + kind + " " + p.Name + place(p),
		Kind:      "shell",
		Filename:  "iam-scopedown-" + slug(p.Name, p.ID) + ".sh",
		Content:   content,
		Rationale: "Whoever takes over this " + kind + " gets all that it may do. With only the permissions it needs, it no longer leads to the whole account.",
		ToFill:    append(toFill, "the permissions the "+kind+" needs", "the policy that gives it everything"),
	}
}

// policiesOf are the commands that list the policies of a principal, in a comment.
func policiesOf(kind, name string) string {
	list := fmt.Sprintf("#   aws iam list-attached-%[1]s-policies --%[1]s-name=%[2]s\n#   aws iam list-%[1]s-policies --%[1]s-name=%[2]s", kind, name)
	if kind == "user" {
		list += "\n#   aws iam list-groups-for-user --user-name=" + name
	}
	return list
}

// ssoRole reports whether IAM Identity Center made a role. The ConfigMap aws-auth writes the ARN
// of such a role without its path, and then its name tells.
func ssoRole(n ontology.Node) bool {
	return n.Label == ontology.LabelIAMRole &&
		(strings.Contains(propStr(n, ontology.PropARN), ":role/aws-reserved/") || strings.HasPrefix(n.Name, "AWSReservedSSO_"))
}

// serviceLinked reports whether a role is one that an AWS service made for its own use. Only the
// service can change what it may do, so there is no fix to give for it.
func serviceLinked(n ontology.Node) bool {
	return strings.Contains(propStr(n, ontology.PropARN), ":role/aws-service-role/")
}

// permissionSet is the fix for a role of IAM Identity Center. AWS refuses every change of such a
// role, whoever asks for it: what it may do is in the permission set it is made from. The change
// is what to do there, in lines of a comment.
func permissionSet(role ontology.Node, change string) Suggestion {
	return Suggestion{
		Title:    "Change the permission set of IAM role " + role.Name + place(role),
		Kind:     "shell",
		Filename: "permission-set-" + slug(role.Name, role.ID, change) + ".sh",
		Content: fmt.Sprintf(`# PerspectiveGraph auto-remediation - change the permission set of IAM role %s%s.
# There is nothing to run here. IAM Identity Center made this role, and AWS refuses every change of the
# role itself. What it may do is in its permission set, whose name is a part of the name of the role:
# "AWSReservedSSO_<permission set>_<id>". In the account that manages Identity Center, change that one:
%s# The change is for everybody who signs in with this permission set, in every account that has it.
`, quoted(role.Name), place(role), change),
		Rationale: "What this role may do comes from a permission set of IAM Identity Center, and is changed there. With only the permissions its users need, it no longer leads further.",
		ToFill:    []string{"the change of its permission set in IAM Identity Center"},
	}
}

// unbindRole takes a role of a cluster from an account by undoing what gives it.
func unbindRole(st analyzer.Step, from, role ontology.Node) Suggestion {
	switch policy, entry := st.Via[ontology.PropAccessPolicy], st.Via[ontology.PropAWSAuth]; {
	case policy != "":
		return dropAccessPolicy(policy, entry, from, role)
	case entry != "":
		return dropAWSAuthEntry(entry, from, role)
	}
	who, whoKey, commands := from.Name, ontology.RouteKey(from), ""
	bindings := bindingsOf(st, from, role)
	for _, b := range slices.Backward(bindings) { // the last subject first: the places of the others stay
		if group := "group " + b.Subject.Name; strings.EqualFold(b.Subject.Kind, "Group") && len(bindings) == 1 {
			who, whoKey = group, group
		}
		commands += "\n" + undo(b, role)
	}
	kind := plain(cmp.Or(propStr(role, "k8s_kind"), "role"))
	s := Suggestion{
		Title:    fmt.Sprintf("Remove the binding of %s %s to %s", kind, role.Name, who) + place(role),
		Kind:     "shell",
		Filename: "unbind-" + slug(role.Name+"-"+who, ontology.RouteKey(role), whoKey) + ".sh",
		Rationale: "The binding is what gives the account the role. Without it, taking over the account " +
			"no longer leads to the rights of the role.",
	}
	if commands == "" {
		s.ToFill = []string{"the binding that gives the role"}
		commands = `
# The graph does not say which binding that is, or gives one that no script should change. Look for one
# that names the account, or a group it is in:
#   kubectl get clusterrolebindings,rolebindings --all-namespaces -o wide
# Leave one alone whose name starts with "system:". The cluster makes it for its own parts, and puts it back.
# If the binding names other accounts too, take only this one out:
#   kubectl edit clusterrolebinding -- REPLACE_WITH_THE_NAME_OF_THE_BINDING
kubectl delete clusterrolebinding -- REPLACE_WITH_THE_NAME_OF_THE_BINDING
`
	} else {
		commands = `# Run it with the kubectl context of that cluster. The cluster refuses a command, and changes nothing,
# when the binding is no longer as it was: another role, or another account at that place. Another fix of
# the plan can be the reason. Send the dump of the cluster again then, and take the new file.
` + commands
	}
	s.Content = fmt.Sprintf(`# PerspectiveGraph auto-remediation - take %s %s from %s%s.
# If the account needs a part of what the role allows, give it that part in a role of its own first.
# If a chart or a repository makes the binding, take it out there: the next roll-out brings it back.
%s`, kind, quoted(role.Name), quoted(who), place(role), commands)
	return s
}

// bindingsOf reads what the collector says binds an account to a role. Nothing when one of them is
// not for a script to change, or when a name in it was taken for a secret, and written over.
func bindingsOf(st analyzer.Step, account, role ontology.Node) []k8s.Binding {
	var bindings []k8s.Binding
	raw := st.Via[ontology.PropK8sBindings]
	if strings.Contains(raw, "***redacted:") || json.Unmarshal([]byte(raw), &bindings) != nil ||
		slices.ContainsFunc(bindings, func(b k8s.Binding) bool { return !changeable(b, account, role) }) {
		return nil
	}
	return bindings
}

// changeable reports whether a script may take an account out of a binding. A report can hold any
// text, and a script runs without a second look: so the binding has to be one that a cluster can
// have, with names that a command takes as they are, and its subject the account the fix is for, or
// a group that the account is in.
func changeable(b k8s.Binding, account, role ontology.Node) bool {
	switch b.Kind {
	case "ClusterRoleBinding":
	case "RoleBinding":
		if b.Namespace == "" || b.Namespace != k8sName(b.Namespace) {
			return false
		}
	default:
		return false
	}
	// Kubernetes takes any name without a "/" or a "%".
	for _, name := range []string{b.Name, roleIn(b, role)} {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/%") {
			return false
		}
	}
	if strings.ContainsFunc(b.Name+role.Name+account.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return false
	}
	// The cluster makes these for its own parts, and puts them back.
	if strings.HasPrefix(b.Name, "system:") {
		return false
	}
	ns, _, _ := strings.Cut(account.Name, "/")
	switch name := b.Subject.Name; strings.ToLower(b.Subject.Kind) {
	case "serviceaccount":
		return account.Name == cmp.Or(b.Subject.Namespace, "default")+"/"+name
	case "user":
		return account.Name == "user:"+name
	case "group":
		return account.Name == "group:"+name || account.Name == name || account.Label == ontology.LabelServiceAccount &&
			slices.Contains([]string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + ns}, name)
	}
	return false
}

// roleIn is the name of a role as a binding writes it, and "" for a role that the binding cannot
// give: one that is of a namespace only a binding of that namespace gives.
func roleIn(b k8s.Binding, role ontology.Node) string {
	switch propStr(role, "k8s_kind") {
	case "ClusterRole":
		return role.Name
	case "Role":
		if name, ok := strings.CutPrefix(role.Name, b.Namespace+"/"); ok && b.Kind == "RoleBinding" {
			return name
		}
	}
	return ""
}

// undo is the command that takes one subject out of a binding. By a place in a list the wrong one
// could go, so the command names the one it means, and the role: the API server refuses it when
// either is no longer there. The binding stays, for somebody may have added an account since, and
// without a subject it gives the role to nobody.
//
// Its name comes after "--": there "--all" is a name, and no option.
func undo(b k8s.Binding, role ontology.Node) string {
	target := "clusterrolebinding"
	if b.Kind == "RoleBinding" {
		target = "rolebinding --namespace " + shellArg(b.Namespace)
	}
	at := fmt.Sprintf("/subjects/%d", b.At)
	type operation struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value string `json:"value,omitempty"`
	}
	patch := []operation{
		{"test", "/roleRef/kind", propStr(role, "k8s_kind")}, {"test", "/roleRef/name", roleIn(b, role)},
		{"test", at + "/kind", b.Subject.Kind}, {"test", at + "/name", b.Subject.Name},
	}
	who := b.Subject.Name
	if b.Subject.Namespace != "" {
		who = b.Subject.Namespace + "/" + who
		patch = append(patch, operation{"test", at + "/namespace", b.Subject.Namespace})
	}
	raw, _ := json.Marshal(append(patch, operation{Op: "remove", Path: at})) // strings alone: cannot fail

	note := fmt.Sprintf("# %s %s: this takes out %s %s", b.Kind, quoted(b.Name), b.Subject.Kind, quoted(who))
	if b.Of > 1 {
		note += fmt.Sprintf(", one of %d subjects.", b.Of)
	} else {
		note += ". The binding stays, and gives the role to nobody."
	}
	if strings.EqualFold(b.Subject.Kind, "Group") {
		note += " Every account in the group loses the role."
	}
	return fmt.Sprintf("%s\nkubectl patch %s --type=json \\\n  -p %s \\\n  -- %s\n", note, target, shellArg(string(raw)), shellArg(b.Name))
}

// dropAccessPolicy takes an EKS access policy from an IAM principal, and its entry out of aws-auth
// where the graph knows that one as well: each of the two lets the principal in. Not every graph
// store keeps both, so without an entry the file says how to look for one.
func dropAccessPolicy(policy, entry string, from, role ontology.Node) Suggestion {
	var toFill gaps
	arn := propStr(from, ontology.PropARN)
	if !strings.HasSuffix(arn, "/"+from.Name) {
		arn = "" // of somebody else than the title says
	}
	command := fmt.Sprintf(`aws eks disassociate-access-policy --cluster-name %s \
  --principal-arn %s \
  --policy-arn %s
`, toFill.arg(propStr(role, "k8s_cluster"), clusterName, "the name of the cluster"),
		toFill.arg(arn, iamARN, "the ARN of the principal"), toFill.arg(policy, accessPolicyARN, "the ARN of the access policy"))

	name := policy[strings.LastIndex(policy, "/")+1:]
	what, other := plain(name), `# An entry in the ConfigMap aws-auth can let the principal in as well. Look for its ARN there:
#   kubectl get configmap aws-auth --namespace kube-system -o yaml
`
	if entry != "" {
		what += " and the entry in aws-auth"
		other = "# The graph has two ways in for the principal. With one of the two left, it is still in the cluster.\n"
		command += "\n" + awsAuthEdit(entry)
		toFill = append(toFill, awsAuthGap)
	}
	return Suggestion{
		Title:    "Take " + what + " from " + principal(from) + place(role),
		Kind:     "shell",
		Filename: "eks-access-" + slug(from.Name+"-"+name, ontology.RouteKey(role), ontology.RouteKey(from)) + ".sh",
		Content: fmt.Sprintf(`# PerspectiveGraph auto-remediation - %s.
# Run it with the AWS profile and the Region of the cluster. If Terraform or eksctl manages the access
# entry, make the change there: its next run brings the policy back.
# If this is the only administrator of the cluster, let another one in first.
%s%s`, OneLine("take the EKS access policy "+what+" from "+principal(from)+place(role)), other, command),
		Rationale: "The access policy is what gives the principal its rights in the cluster. Without it, taking over the principal no longer leads into the cluster by this way.",
		ToFill:    toFill,
	}
}

// dropAWSAuthEntry takes an IAM principal out of the ConfigMap that lets it into a cluster.
func dropAWSAuthEntry(arn string, from, role ontology.Node) Suggestion {
	cluster := new(gaps).arg(propStr(role, "k8s_cluster"), clusterName, "the name of the cluster") // not for this file to fill in
	return Suggestion{
		Title:    "Take " + principal(from) + " out of aws-auth" + place(role),
		Kind:     "shell",
		Filename: "aws-auth-" + slug(from.Name, ontology.RouteKey(role), ontology.RouteKey(from)) + ".sh",
		Content: fmt.Sprintf(`# PerspectiveGraph auto-remediation - %s.
# An access entry of EKS can let the principal in as well. Look for its ARN in the list:
#   aws eks list-access-entries --cluster-name %s
%s`, OneLine("take "+principal(from)+" out of the ConfigMap aws-auth"+place(role)), cluster, awsAuthEdit(arn)),
		Rationale: "The entry in aws-auth is what gives the principal its rights in the cluster. Without it, taking over the principal no longer leads into the cluster by this way.",
		ToFill:    []string{awsAuthGap},
	}
}

const awsAuthGap = "aws-auth without the entry of the principal"

// awsAuthEdit is how an entry is taken out of aws-auth. The ConfigMap holds its entries as one
// text, so what is left of it is for a person to write.
func awsAuthEdit(arn string) string {
	return fmt.Sprintf(`# Take the entry with this ARN out of mapRoles or mapUsers in the ConfigMap:
#   %s
# Save what this command prints in a file, and make the change there:
#   kubectl get configmap aws-auth --namespace kube-system -o yaml
# If system:nodes or system:bootstrappers is among the groups of the entry, the nodes of the cluster
# join it by this role: leave the entry, and take the rights from the binding that gives them to the
# group. Leave the other entries as they are too.
# If Terraform or eksctl manages the ConfigMap, make the change there.
kubectl apply -f REPLACE_WITH_THE_CHANGED_AWS_AUTH.yaml
`, quoted(arn))
}

// principal names an IAM identity in a sentence.
func principal(n ontology.Node) string {
	if n.Label == ontology.LabelUser {
		return "IAM user " + plain(n.Name)
	}
	return "IAM role " + plain(n.Name)
}

// workload gives what puts an asset in the place of the one before it, "Deployment" and "web",
// and only the asset's own name where nothing does.
func workload(n ontology.Node) (kind, name string) {
	if w := strings.Split(propStr(n, ontology.PropWorkload), "/"); len(w) > 2 {
		return w[len(w)-2], w[len(w)-1]
	}
	return "", n.Name
}

// called names an asset in a title so that two of one name read differently: a pod by its
// namespace and workload, an instance by its id too, for a Name tag can be on any of them.
func called(n ontology.Node) string {
	kind, name := workload(n)
	if kind == "AutoScalingGroup" {
		return "Auto Scaling group " + name
	}
	if ns := propStr(n, "k8s_ns"); ns != "" {
		return strings.TrimSpace(kind + " " + ns + "/" + name)
	}
	if id := propStr(n, "instance_id"); id != "" && id != name {
		return name + " (" + id + ")"
	}
	if cluster := propStr(n, "ecs_cluster"); cluster != "" {
		return name + " of ECS cluster " + cluster
	}
	return name
}

// place says where an asset is, for a title: two clusters, accounts or Regions can each have
// one of that name. Nothing when no source says.
func place(n ontology.Node) string {
	if cluster := propStr(n, "k8s_cluster"); cluster != "" {
		return " in cluster " + plain(cluster)
	}
	account := accountOf(n)
	if account == "" {
		return ""
	}
	if region := ingestion.RegionFromARN(propStr(n, ontology.PropARN)); region != "" {
		account += ", " + region
	}
	return " in account " + plain(account)
}

func accountOf(n ontology.Node) string {
	return cmp.Or(propStr(n, ontology.PropAccount), ingestion.AccountFromARN(propStr(n, ontology.PropARN)))
}

// slug names an asset in a file and in a Terraform resource: its name, for a person, and a hash
// of what tells it from another of that name.
func slug(name string, keys ...string) string {
	if name = sanitize(name); len(name) > 48 {
		name = strings.Trim(name[:48], "-")
	}
	return strings.TrimPrefix(name+"-"+ontology.NewID("", keys...)[1:9], "-")
}

// awsPartition is the name of a part of AWS that has accounts of its own: aws-cn, aws-us-gov,
// aws-eusc, aws-iso-b. The same name of a bucket or a policy in another one is another resource.
var awsPartition = regexp.MustCompile(`^aws(-[a-z]+)*$`)

// partition is the part of AWS an asset is in, by its ARN: the general one for an asset that has
// no ARN, and "" for one whose ARN does not name any.
func partition(n ontology.Node) string {
	arn := propStr(n, ontology.PropARN)
	if arn == "" {
		return "aws"
	}
	if parts := strings.Split(arn, ":"); len(parts) > 5 && awsPartition.MatchString(parts[1]) {
		return parts[1]
	}
	return ""
}

// administrator reports whether a report says that a principal may do everything: Custodian's by the
// name of a policy it has, or the IAM one by what all of its policies allow. A Deny does not hold it.
func administrator(n ontology.Node) bool { return n.Bool("admin") || n.Bool("iam_admin") }

// bucketName is what S3 takes as one: anything else in an ARN, a "*" say, names other buckets.
var bucketName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]$`)

// dataStorePolicy denies a principal one data store. The Deny is its own, and wins over whatever
// lets it in, the policy of the bucket included. It does not hold an administrator, who can take
// it off. A principal of another account is not for the owner of the bucket to change, and neither
// is a role that AWS keeps to itself.
func dataStorePolicy(from, store ontology.Node) Suggestion {
	if administrator(from) && !serviceLinked(from) {
		return iamScopeDown(from)
	}
	bucket := store.Label == ontology.LabelBucket
	if a, z := accountOf(from), accountOf(store); bucket && (a != "" && z != "" && a != z || ssoRole(from) || serviceLinked(from)) {
		return leaveBucketPolicy(from, store)
	}
	var toFill []string
	kind, who := "role", hclString(from.Name)
	switch from.Label {
	case ontology.LabelIAMRole:
	case ontology.LabelUser:
		kind = "user"
	default:
		who = `"REPLACE_WITH_THE_ROLE_IT_USES"`
		toFill = append(toFill, "the role it uses")
	}
	arn := "arn:" + partition(from) + ":s3:::" + store.Name
	if !bucket || !bucketName.MatchString(store.Name) || partition(from) == "" {
		arn = "REPLACE_WITH_THE_ARN_OF_THE_DATA_STORE"
		toFill = append(toFill, "the ARN of the data store")
	}
	name := slug(from.Name+"-"+store.Name, from.ID, store.ID)
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - remove %[1]q's access to %[2]q.
# An explicit Deny wins over whatever lets it in. It takes all access away: check first that
# nothing it does needs this data store. It does not hold an administrator, who can take it off again.
# Apply it where the %[3]s is%[4]s.
resource "aws_iam_%[3]s_policy" "perspective_revoke_%[5]s" {
  name = "perspectivegraph-revoke-%[5]s"
  %[3]s = %[6]s
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PerspectiveGraphRevokeAccess"
      Effect   = "Deny"
      Action   = "*"
      Resource = [%[7]q, "%[7]s/*"]
    }]
  })
}
`, from.Name, store.Name, kind, place(from), name, who, arn)

	return Suggestion{
		Title:     fmt.Sprintf("Revoke %s access to %s", from.Name, store.Name) + place(from),
		Kind:      "terraform",
		Filename:  "revoke-" + name + ".tf",
		Content:   content,
		Rationale: "Cuts the HAS_PERMISSION edge from the " + kind + " to the crown-jewel data store.",
		ToFill:    toFill,
	}
}

// leaveBucketPolicy takes a principal out of the policy of the bucket that lets it in. The policy
// is one text with the statements others need, so what is left of it a person writes.
func leaveBucketPolicy(from, bucket ontology.Node) Suggestion {
	who := principal(from) + place(from)
	var toFill gaps
	name := toFill.arg(bucket.Name, bucketName, "the name of the bucket")
	more := ""
	if ssoRole(from) {
		more = "# If its permission set in IAM Identity Center allows this access too, take it out there as well.\n"
	}
	return Suggestion{
		Title:    "Take " + who + " out of the policy of bucket " + bucket.Name,
		Kind:     "shell",
		Filename: "bucket-policy-" + slug(bucket.Name+"-"+from.Name, bucket.ID, from.ID) + ".sh",
		Content: fmt.Sprintf(`# PerspectiveGraph auto-remediation - %[1]s.
# Save what this command prints in a file, and take the principal out of the statements that name it:
#   aws s3api get-bucket-policy --bucket %[2]s --query Policy --output text
%[3]s# If Terraform manages the policy, make the change there: its next apply undoes this one.
aws s3api put-bucket-policy --bucket %[2]s \
  --policy file://REPLACE_WITH_THE_CHANGED_POLICY.json
`, OneLine("take "+who+" out of the policy of bucket "+plain(bucket.Name)), name, more),
		Rationale: "The policy of the bucket is what lets the principal in. Without its name there, taking it over no longer leads to the data.",
		ToFill:    append(toFill, "the bucket policy without the principal"),
	}
}

// privescDeny denies a principal the IAM actions it can become an administrator with: for each
// technique the source found, the one every use of it needs, so that a policy that hands a
// role to a service is closed by iam:PassRole alone. A principal that is an administrator as
// it stands is not held by such a list, and is scoped down instead. Where nothing says which of
// the two it is, the list is a draft.
//
// It is for the whole account, on every resource: the grant it answers may be too.
func privescDeny(st analyzer.Step, p ontology.Node) Suggestion {
	if st.Via[ontology.PropReason] == iam.AlreadyAdmin || administrator(p) {
		return iamScopeDown(p)
	}
	name := slug(p.Name, p.ID)
	resourceType, kind, undo := "aws_iam_role_policy", "role", "iam:DeleteRolePolicy"
	if p.Label == ontology.LabelUser {
		resourceType, kind, undo = "aws_iam_user_policy", "user", "iam:DeleteUserPolicy"
	}
	// Every technique, where the source does not say which or names one that is not in the table.
	all := iam.PrivescPrimitives()
	held := strings.Split(st.Via[ontology.PropPrimitives], "; ")
	found := slices.DeleteFunc(slices.Clone(all), func(t iam.PrivescPrimitive) bool { return !slices.Contains(held, t.Name) })
	var toFill gaps
	var techniques, deny []string
	unknown := ""
	if len(found) != len(held) {
		found = slices.DeleteFunc(all, func(t iam.PrivescPrimitive) bool { return t.UserOnly && kind == "role" })
		who := toFill.arg(p.Name, iamName, "the name of the "+kind)
		toFill = append(toFill, "whether it is an administrator already", "the action it escalates with")
		unknown = fmt.Sprintf(`
# The engine does not know which one it can use, so these are all that it has. Look at the policies:
%s
# If one of them allows everything, this file does not hold the %s: take that policy away instead.
# If none does, name the action that it can use in the place of the first one below.`, policiesOf(kind, who), kind)
		deny = append(deny, "REPLACE_WITH_THE_ACTION_IT_ESCALATES_WITH")
	}
	for _, t := range found {
		techniques = append(techniques, "#   "+t.Name)
		if !slices.Contains(deny, t.Actions[0]) {
			deny = append(deny, t.Actions[0])
		}
	}
	if ssoRole(p) {
		return permissionSet(p, "#   Deny these actions in its inline policy:\n#     "+strings.Join(deny, "\n#     ")+"\n")
	}
	deny = append(deny, undo)
	trustNote := ""
	if p.InternetExposed() {
		trustNote = fmt.Sprintf(
			"\n# NOTE: %q is publicly assumable (trust policy allows Principal \"*\").\n"+
				"# Also restrict its AssumeRolePolicyDocument to the principals that truly need it.",
			p.Name)
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - deny %s %q%s the IAM actions that can make it
# an administrator:
%s%s
# The %s loses them for everything it does, so check first that it needs none of them: what deploys
# a service often needs iam:PassRole.
# The last action below is the one that would take this policy off again. So do not apply this file as
# the %s itself: you could not undo it.%s
resource "%s" "perspective_block_privesc_%s" {
  name = "perspectivegraph-block-privesc"
  %s = %s
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PerspectiveGraphDenyPrivesc"
      Effect   = "Deny"
      Resource = "*"
      Action = [
        "%s",
      ]
    }]
  })
}
`, kind, p.Name, place(p), strings.Join(techniques, "\n"), unknown, kind, kind, trustNote, resourceType, name, kind, hclString(p.Name),
		strings.Join(deny, "\",\n        \""))

	return Suggestion{
		Title:     "Block privilege escalation for " + p.Name + place(p),
		Kind:      "terraform",
		Filename:  "block-privesc-" + name + ".tf",
		Content:   content,
		Rationale: "Denies the IAM actions that let this " + kind + " make itself an administrator. An explicit Deny wins over every policy that allows them, a group's included.",
		ToFill:    toFill,
	}
}

// githubIssuer is GitHub Actions' OIDC issuer, as the IAM collector records it.
const githubIssuer = "token.actions.githubusercontent.com"

// pinGitHubSubject rewrites the trust of a role any GitHub repository can assume so that
// only named repositories can. The repository is not known here - the trust never said
// it, which is the bug - so the condition carries a placeholder to fill in.
func pinGitHubSubject(role ontology.Node) Suggestion {
	name := slug(role.Name, role.ID)
	toFill := []string{"the repositories that deploy with the role", "assume_role_policy in the resource of the role"}
	part, account := partition(role), accountOf(role)
	if part == "" {
		part = "<PARTITION>"
		toFill = append(toFill, "the partition of the account")
	}
	if !accountID.MatchString(account) {
		account = "<ACCOUNT_ID>"
		toFill = append(toFill, "the id of the account")
	}
	content := fmt.Sprintf(`# PerspectiveGraph auto-remediation - role %q%s trusts GitHub Actions without pinning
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
      identifiers = ["arn:%s:iam::%s:oidc-provider/%s"]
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
`, role.Name, place(role), name, name, part, account, githubIssuer, githubIssuer, githubIssuer)

	return Suggestion{
		Title:    "Pin the GitHub repositories that can assume " + role.Name + place(role),
		Kind:     "terraform",
		Filename: "pin-github-subject-" + name + ".tf",
		Content:  content,
		Rationale: "Cuts the AUTHENTICATES edge from GitHub Actions: with the token's sub pinned to your " +
			"repositories, a token minted for any other repository no longer matches the trust.",
		ToFill: toFill,
	}
}

// networkSegment cuts the discovered lateral reachability (a CONNECTS_TO edge,
// typically an SG-to-SG ingress) between two assets.
func networkSegment(from, to ontology.Node) Suggestion {
	_, a := workload(from)
	_, z := workload(to)
	find := "# A rule of a security group of the second lets a group of the first in. Find the groups, and the rule:\n"
	if one, two := propStr(from, "instance_id"), propStr(to, "instance_id"); instanceID.MatchString(one) && instanceID.MatchString(two) {
		find += fmt.Sprintf(`#   aws ec2 describe-instances --instance-ids %s %s \
#     --query "Reservations[].Instances[].[InstanceId,SecurityGroups]"
`, shellArg(one), shellArg(two))
	}
	return Suggestion{
		Title:    "Segment " + called(from) + " ↛ " + called(to) + place(to),
		Kind:     "shell",
		Filename: "segment-" + slug(a+"-to-"+z, ontology.RouteKey(from), ontology.RouteKey(to)) + ".sh",
		Content: fmt.Sprintf("# PerspectiveGraph auto-remediation - cut lateral reachability from %s to %s%s.\n", quoted(called(from)), quoted(called(to)), place(to)) +
			find + rulesOfGroup +
			"# Every instance of the group that the rule names loses this way. If one needs it, give it a rule for its ports first.\n" +
			revokeRule,
		Rationale: "Cuts the CONNECTS_TO edge by removing the security-group reachability the attacker would use for lateral movement.",
		ToFill:    []string{"the security group", "its rule that lets the other in"},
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
		return strconv.Quote(s) // nothing in it to escape
	}
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// quoted gives a text in quotes, for a comment of a script. The dashboard copies a script for somebody
// to paste, and a shell that is typed into can take a comment for a command, as zsh does: it would run
// what a name holds. Between these quotes it expands nothing. For the same reason no comment of a
// script writes to a file: that would empty the one somebody saved.
func quoted(s string) string {
	if q := strconv.Quote(s); !strings.ContainsAny(q, "$`\\!") {
		return q
	}
	return shellArg(s)
}

// plain gives a name for a sentence, on one line: as it is, or in quotes, for the same reason, where
// it holds more than a name does.
func plain(s string) string {
	if s = OneLine(s); strings.Trim(s, shellSafe+" ") == "" {
		return s
	}
	return shellArg(s)
}

// The shapes of what a command of the AWS CLI takes. The name of a role, a user or a function can
// start with a dash: written as --role-name="-ops" it is no option.
var (
	iamName          = regexp.MustCompile(`^[\w+=,.@-]+$`)
	functionName     = regexp.MustCompile(`^[\w-]+$`)
	loadBalancerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
	instanceID       = regexp.MustCompile(`^i-[0-9a-f]+$`)
	clusterName      = regexp.MustCompile(`^[A-Za-z0-9][\w-]*$`)
	accountID        = regexp.MustCompile(`^[0-9]{12}$`)
	iamARN           = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[!-~]+$`)
	accessPolicyARN  = regexp.MustCompile(`^arn:aws(-[a-z]+)*:eks::aws:cluster-access-policy/\w+$`)
)

// gaps is what a file leaves to fill in (Suggestion.ToFill).
type gaps []string

// arg gives s as one word of a command. A command reads more into a value than its text: one that
// starts with a dash is an option ("--endpoint-url=..." sends an aws command to another server), and
// the AWS CLI puts what a file holds in the place of "file://...". So s has to have the shape of what
// the command asks for. Where it has not, the word is left to fill in: with the name written in
// another way the command would be about something else.
func (g *gaps) arg(s string, shape *regexp.Regexp, what string) string {
	if shape.MatchString(s) {
		return shellArg(s)
	}
	blank := "REPLACE_WITH_" + strings.ToUpper(strings.ReplaceAll(what, " ", "_"))
	if s != "" {
		what += ", because the one in the graph is not safe in a command"
	}
	*g = append(*g, what)
	return blank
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

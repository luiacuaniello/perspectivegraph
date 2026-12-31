package redteam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	pgiam "github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

var clock = time.Date(2026, 7, 26, 0, 0, 0, 0, time.UTC)

const (
	roleARN = "arn:aws:iam::111111111111:role/ec2-role"
	userARN = "arn:aws:iam::111111111111:user/dev"
)

func ssrfPath() analyzer.AttackPath { return ssrfPathFor(roleARN) }

// ssrfPathFor is the ec2_ssrf shape: internet EC2 --ASSUMES--> role --CAN_ESCALATE_TO-->
// admin. The role carries its ARN the way the IAM collector records it; the instance
// and the synthetic admin node have none, which is what the real graph looks like.
func ssrfPathFor(arn string) analyzer.AttackPath {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "ec2-app",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "ec2-role",
				Properties: map[string]any{ontology.PropARN: arn}},
			{ID: "admin", Label: ontology.LabelIAMRole, Name: "account-admin",
				Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeAssumes, From: "vm", To: "role", ExploitProbability: 0.9},
			{Type: ontology.EdgeCanEscalateTo, From: "role", To: "admin", ExploitProbability: 0.9},
		},
	}
	paths := analyzer.FindCriticalPaths(snap)
	if len(paths) != 1 {
		panic(fmt.Sprintf("fixture expected 1 path, got %d", len(paths)))
	}
	return paths[0]
}

// fakeIAM answers a fixed decision per action, so the oracle's whole decision path is
// exercised without an AWS account.
type fakeIAM struct {
	decisions map[string]iamtypes.PolicyEvaluationDecisionType
	// missing mirrors AWS's MissingContextValues: the condition keys a policy needed and
	// the simulation was not given. AWS returns implicitDeny alongside them, which is
	// what makes the naive reading dangerous.
	missing map[string][]string
	// byOrg are the actions that the policies of the AWS organisation refuse.
	byOrg []string
	asked []string
	err   error
}

func (f *fakeIAM) SimulatePrincipalPolicy(_ context.Context, in *iam.SimulatePrincipalPolicyInput, _ ...func(*iam.Options)) (*iam.SimulatePrincipalPolicyOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := &iam.SimulatePrincipalPolicyOutput{}
	for _, act := range in.ActionNames {
		f.asked = append(f.asked, act)
		d, ok := f.decisions[act]
		if !ok {
			d = iamtypes.PolicyEvaluationDecisionTypeImplicitDeny
		}
		out.EvaluationResults = append(out.EvaluationResults, iamtypes.EvaluationResult{
			EvalActionName: aws.String(act), EvalDecision: d,
			MissingContextValues:        f.missing[act],
			OrganizationsDecisionDetail: &iamtypes.OrganizationsDecisionDetail{AllowedByOrganizations: !slices.Contains(f.byOrg, act)},
		})
	}
	return out, nil
}

func allow(actions ...string) *fakeIAM {
	m := map[string]iamtypes.PolicyEvaluationDecisionType{}
	for _, a := range actions {
		m[a] = iamtypes.PolicyEvaluationDecisionTypeAllowed
	}
	return &fakeIAM{decisions: m}
}

// ── assertion mapping ───────────────────────────────────────────────────────

func TestAssertionsResolveARNsNotGraphIDs(t *testing.T) {
	as := assertionsFor(ssrfPath())
	if len(as) != 2 {
		t.Fatalf("expected 2 assertions, got %d", len(as))
	}

	// The escalation hop acts as the role, so it carries the role's ARN - reality
	// cannot answer a question about a content-hashed graph id.
	esc := as[1]
	if esc.Principal != roleARN {
		t.Errorf("escalation principal = %q, want the role ARN", esc.Principal)
	}
	if !esc.Testable {
		t.Error("an escalation from a principal with an ARN must be checkable")
	}
	if esc.Action == "iam:*" {
		t.Error("the escalation assertion must not carry iam:*, which AWS reads as 'every IAM action'")
	}

	// The ASSUMES hop acts as the instance, which has no ARN of its own, so it is
	// honestly not settleable rather than asked about a hash.
	if as[0].Testable {
		t.Error("an ASSUMES hop from a node with no ARN must not be marked testable")
	}
}

func TestUntestableHopIsNotConfirmable(t *testing.T) {
	a := assertionForStep(
		analyzer.Step{EdgeType: ontology.EdgeExploits, From: "cve", To: "role"},
		ontology.Node{ID: "cve"}, ontology.Node{ID: "role"},
	)
	if a.Testable {
		t.Error("a CVE-exploit hop must not be testable")
	}
}

// ── the AWS oracle ──────────────────────────────────────────────────────────

// The regression that matters most: asking AWS about "iam:*" means "may perform EVERY
// IAM action", so a principal holding one genuine privesc permission would come back
// denied and be recorded as a REFUTED verdict. That is a false outcome fed straight
// into the calibration dataset - worse than having no oracle at all.
func TestEscalationNeverAsksForWildcardIAM(t *testing.T) {
	f := allow("iam:AttachRolePolicy")
	res, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range f.asked {
		if strings.Contains(act, "*") {
			t.Errorf("oracle asked AWS about wildcard action %q", act)
		}
	}
	if res.Decision != Allowed {
		t.Errorf("a principal holding iam:AttachRolePolicy escalates; got %s (%s)", res.Decision, res.Evidence)
	}
	if !strings.Contains(res.Evidence, "AttachRolePolicy") {
		t.Errorf("evidence should name the primitive that held, got %q", res.Evidence)
	}
}

// A primitive needing two actions holds only when BOTH are permitted - the same
// all-of rule the detector applies, so the oracle grades the engine on what it
// actually claims.
func TestEscalationRequiresEveryActionOfAPrimitive(t *testing.T) {
	esc := assertionsFor(ssrfPath())[1]

	half, err := NewAWSOracle(allow("iam:PassRole")).Check(context.Background(), esc)
	if err != nil {
		t.Fatal(err)
	}
	if half.Decision != Denied {
		t.Errorf("iam:PassRole alone is not an escalation; got %s", half.Decision)
	}

	both, err := NewAWSOracle(allow("iam:PassRole", "lambda:CreateFunction")).Check(context.Background(), esc)
	if err != nil {
		t.Fatal(err)
	}
	if both.Decision != Allowed {
		t.Errorf("PassRole + lambda:CreateFunction is a known primitive; got %s (%s)", both.Decision, both.Evidence)
	}
}

// This is the verdict the flywheel cannot get any other honest way: the engine
// surfaced an escalation, and AWS - which evaluates the SCPs and condition keys the
// engine skips - says no.
func TestEscalationDeniedByAWSIsARefutation(t *testing.T) {
	res, err := NewAWSOracle(allow()).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Denied {
		t.Fatalf("no permitted primitive must refute the claim, got %s", res.Decision)
	}
	if !strings.Contains(res.Evidence, "no escalation primitive is permitted") {
		t.Errorf("evidence should say nothing was permitted, got %q", res.Evidence)
	}
}

// AWS applies the conditions of the organisation's policies and does not report them. So one that
// only refuses other regions, or a session without MFA, refuses the simulation as well, and the
// refusal is no evidence that the engine was wrong. A role that lacks a permission of its own for
// each technique is refused whatever the organisation says.
func TestARefusalByTheOrganisationRefutesNoClaim(t *testing.T) {
	ctx := context.Background()
	deny := func(actions ...string) *fakeIAM {
		f := allow("iam:PassRole")
		for _, act := range actions {
			f.decisions[act] = iamtypes.PolicyEvaluationDecisionTypeExplicitDeny
		}
		f.byOrg = actions
		return f
	}
	stopped := deny("lambda:CreateFunction", "lambda:InvokeFunction")
	res, err := NewAWSOracle(stopped).Check(ctx, assertionsFor(ssrfPath())[1])
	if err != nil || res.Decision != Denied || !res.ByOrganization || res.Refutes() || !strings.Contains(res.Evidence, "by the policies of the AWS organisation") {
		t.Errorf("refused by the organisation: %+v (%v), want a denial that says so and refutes nothing", res, err)
	}
	if audit, err := AuditEscalations(ctx, NewAWSOracle(stopped), []analyzer.AttackPath{ssrfPath()}); err != nil || audit.Refuted != 0 || audit.Unsettled != 1 {
		t.Errorf("the audit counts %+v (%v), want one claim unsettled", audit, err)
	}
	if rec, err := Attempt(ctx, NewAWSOracle(stopped), ssrfPath(), "default", clock); err != nil || rec.Outcome != validation.Partial || CalibrationGrade(rec) {
		t.Errorf("the path is %s (%v), want no evidence for the calibration", rec.Outcome, err)
	}

	// Without iam:PassRole of its own, the role has none of the techniques that these belong to.
	stopped.decisions["iam:PassRole"] = iamtypes.PolicyEvaluationDecisionTypeImplicitDeny
	if res, err = NewAWSOracle(stopped).Check(ctx, assertionsFor(ssrfPath())[1]); err != nil || !res.Refutes() {
		t.Errorf("refused by its own policies: %+v (%v), want a refutation", res, err)
	}

	// One action by itself.
	assume := Assertion{Kind: KindIAM, Principal: roleARN, Action: "sts:AssumeRole", Resource: userARN, Testable: true}
	one := &fakeIAM{byOrg: []string{"sts:AssumeRole"}}
	if res, err = NewAWSOracle(one).Check(ctx, assume); err != nil || res.Decision != Denied || res.Refutes() {
		t.Errorf("an action that the organisation refuses: %+v (%v)", res, err)
	}
	one.byOrg = nil
	if res, err = NewAWSOracle(one).Check(ctx, assume); err != nil || !res.Refutes() {
		t.Errorf("an action that its own policies refuse: %+v (%v)", res, err)
	}
}

// conditionGated mirrors what AWS actually returns for a grant carrying a Condition the
// simulation was not given a value for: implicitDeny, plus the key in
// MissingContextValues. Verified against the real API - a role granted
// iam:AttachUserPolicy under aws:MultiFactorAuthPresent answers exactly this.
func conditionGated(key string, actions ...string) *fakeIAM {
	f := &fakeIAM{
		decisions: map[string]iamtypes.PolicyEvaluationDecisionType{},
		missing:   map[string][]string{},
	}
	for _, a := range actions {
		f.decisions[a] = iamtypes.PolicyEvaluationDecisionTypeImplicitDeny
		f.missing[a] = []string{key}
	}
	return f
}

// The regression this whole change exists for. AWS answers a condition-gated grant with
// implicitDeny AND MissingContextValues; reading only the decision turns "I could not
// evaluate the Condition" into "reality refuses", which is a fabricated refutation. If
// the condition were an aws:SourceIp the attacker actually matches, the engine's claim
// would have been right and the oracle would have recorded it as wrong.
func TestConditionGatedEscalationIsNotARefutation(t *testing.T) {
	f := conditionGated("aws:MultiFactorAuthPresent", "iam:AttachRolePolicy")
	res, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision == Denied {
		t.Fatal("a grant blocked only by unevaluated request context must not be reported as refused")
	}
	if res.Decision != Inconclusive || res.Err != nil {
		t.Fatalf("decision = %s (%v), want inconclusive, from an answer", res.Decision, res.Err)
	}
	if !strings.Contains(res.Evidence, "aws:MultiFactorAuthPresent") {
		t.Errorf("evidence must name the condition key that gated it, got %q", res.Evidence)
	}
	// AWS reports the missing key on every action in the simulation, including ones the
	// policies never grant, so naming which primitives are gated would be a guess. The
	// evidence must not pretend to know.
	if strings.Contains(res.Evidence, "would hold") {
		t.Errorf("evidence must not attribute gating to specific primitives, got %q", res.Evidence)
	}
}

// passRoleTo stands in for AWS about a principal that holds some actions outright, and
// iam:PassRole for some services only, as AWS's own policies grant it. AWS reports a key that it
// was not given on every action that is not simply allowed, the ones no policy grants included.
type passRoleTo struct {
	services []string
	holds    []string
	needs    string // one more key that the grant of iam:PassRole is under
	failing  string // the service about which AWS does not answer
	asked    []string
}

func (f *passRoleTo) SimulatePrincipalPolicy(_ context.Context, in *iam.SimulatePrincipalPolicyInput, _ ...func(*iam.Options)) (*iam.SimulatePrincipalPolicyOutput, error) {
	service, missing := "", []string{"iam:PassedToService"}
	if len(in.ContextEntries) > 0 {
		service, missing = in.ContextEntries[0].ContextKeyValues[0], nil
		f.asked = append(f.asked, service)
		if service == f.failing {
			return nil, errors.New("Throttling: Rate exceeded")
		}
	}
	if f.needs != "" {
		missing = append(missing, f.needs)
	}
	out := &iam.SimulatePrincipalPolicyOutput{}
	for _, act := range in.ActionNames {
		r := iamtypes.EvaluationResult{EvalActionName: aws.String(act), EvalDecision: iamtypes.PolicyEvaluationDecisionTypeImplicitDeny, MissingContextValues: missing}
		if slices.Contains(f.holds, act) || act == "iam:PassRole" && slices.Contains(f.services, service) && f.needs == "" {
			r.EvalDecision, r.MissingContextValues = iamtypes.PolicyEvaluationDecisionTypeAllowed, nil
		}
		out.EvaluationResults = append(out.EvaluationResults, r)
	}
	return out, nil
}

// A role with AWSLambda_FullAccess can hand an administrator's role to a function of its own.
// The policy grants iam:PassRole under iam:PassedToService, and without a value for that key the
// best known way up came back unsettled, as if the attacker had something to satisfy.
func TestARoleIsPassedToTheServiceOfTheTechnique(t *testing.T) {
	const lambda, ec2, ecs = "lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com"
	for _, c := range []struct {
		name      string
		principal string
		aws       passRoleTo
		want      Decision
		evidence  string
		asked     []string // the services it was asked about, in order
	}{
		{"to Lambda, with a function to make", roleARN, passRoleTo{services: []string{lambda}, holds: []string{"lambda:CreateFunction"}},
			Allowed, "holds iam:PassRole + lambda:CreateFunction (run code as a passed role) (account-wide)", []string{lambda}},
		{"to Lambda, with nothing to make there", roleARN, passRoleTo{services: []string{lambda}, holds: []string{"ec2:RunInstances"}},
			Denied, "no escalation primitive", []string{ec2}},
		{"to a service of no technique", roleARN, passRoleTo{services: []string{ecs}, holds: []string{"lambda:CreateFunction", "ec2:RunInstances"}},
			Denied, "no escalation primitive", []string{lambda, ec2}},
		{"and only from some address", roleARN, passRoleTo{services: []string{lambda}, holds: []string{"lambda:CreateFunction"}, needs: "aws:SourceIp"},
			Inconclusive, "was not given (aws:SourceIp)", []string{lambda}},
		{"in China, where the services have other names", "arn:aws-cn:iam::111111111111:role/app", passRoleTo{services: []string{lambda}, holds: []string{"lambda:CreateFunction"}},
			Inconclusive, "was not given (iam:PassedToService)", nil},
		{"with one service AWS did not answer for", roleARN, passRoleTo{services: []string{lambda}, holds: []string{"lambda:CreateFunction", "ec2:RunInstances"}, failing: ec2},
			Allowed, "lambda:CreateFunction", []string{lambda, ec2}},
		{"and AWS does not answer", roleARN, passRoleTo{services: []string{lambda}, holds: []string{"lambda:CreateFunction"}, failing: lambda},
			Inconclusive, "Rate exceeded", []string{lambda}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := NewAWSOracle(&c.aws).Check(context.Background(), EscalationClaim(c.principal))
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision != c.want || !strings.Contains(res.Evidence, c.evidence) || (res.Err != nil) != (c.aws.failing != "" && c.want == Inconclusive) {
				t.Errorf("%s (%s; %v), want %s with %q", res.Decision, res.Evidence, res.Err, c.want, c.evidence)
			}
			if !slices.Equal(c.aws.asked, c.asked) {
				t.Errorf("asked about passing the role to %q, want %q", c.aws.asked, c.asked)
			}
		})
	}
	// One without a service would never be asked about again, and be refused for want of a value.
	for _, p := range pgiam.PrivescPrimitives() {
		if needs := slices.Contains(p.Actions, "iam:PassRole"); needs != (p.PassedTo != "") {
			t.Errorf("%s: passed to %q", p.Name, p.PassedTo)
		}
	}
}

// ── resource scope ──────────────────────────────────────────────────────────

// Measured on the real API: a grant confined to `user/target-user` answers implicitDeny
// when simulated with no resource named (AWS evaluates that against `*`) and `allowed`
// when the ARN is supplied. So settling a scoped grant means sending the resource, and
// this asserts it actually reaches the request rather than being dropped.
func TestScopedClaimSendsTheResourceToAWS(t *testing.T) {
	const target = "arn:aws:iam::111111111111:user/target-user"
	f := &recordingIAM{fakeIAM: *allow("iam:AttachUserPolicy")}

	res, err := NewAWSOracle(f).Check(context.Background(), EscalationClaimOn(userARN, target))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.resources) != 1 || f.resources[0] != target {
		t.Fatalf("resource ARNs sent = %v, want [%s]", f.resources, target)
	}
	if res.Decision != Allowed {
		t.Fatalf("decision = %s, want allowed", res.Decision)
	}
	if !strings.Contains(res.Evidence, target) {
		t.Errorf("evidence should say the permit is over that resource, got %q", res.Evidence)
	}
}

// Five techniques work only on the principal's own user or groups. A role allowed them
// really is allowed them - AWS says so - but it cannot turn them on itself, so asking
// AWS about them for a role confirmed escalations that do not exist, and agreed with an
// engine that made the same mistake. A user holding the same permissions still escalates.
func TestUserTechniquesDoNotMakeARoleEscalate(t *testing.T) {
	userOnly := []string{"iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:AddUserToGroup",
		"iam:AttachGroupPolicy", "iam:PutGroupPolicy"}

	f := allow(userOnly...)
	res, err := NewAWSOracle(f).Check(context.Background(), EscalationClaim(roleARN))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Denied {
		t.Errorf("a role holding only user techniques cannot escalate; got %s (%s)", res.Decision, res.Evidence)
	}
	for _, act := range f.asked {
		for _, u := range userOnly {
			if act == u {
				t.Errorf("asked AWS about %s for a role, which cannot use it", act)
			}
		}
	}

	res, err = NewAWSOracle(allow(userOnly...)).Check(context.Background(), EscalationClaim(userARN))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Allowed {
		t.Errorf("a user holding them escalates; got %s (%s)", res.Decision, res.Evidence)
	}
}

// The account-wide question must not be reported as if it settled everything: a grant
// scoped to specific resources answers implicitDeny to it and is indistinguishable from
// holding no grant at all, so the evidence has to say what was actually established.
func TestAccountWideDenialNamesItsOwnLimit(t *testing.T) {
	res, err := NewAWSOracle(allow()).Check(context.Background(), EscalationClaim(roleARN))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Denied {
		t.Fatalf("decision = %s, want denied", res.Decision)
	}
	if !strings.Contains(res.Evidence, "account-wide") {
		t.Errorf("evidence must scope its own claim, got %q", res.Evidence)
	}
	if !strings.Contains(res.Evidence, "scoped to specific resources") {
		t.Errorf("evidence must say a scoped grant would not appear, got %q", res.Evidence)
	}
}

// A non-ARN resource (the synthetic account-admin target the path assembler produces)
// must leave the question account-wide rather than being sent to AWS as a resource.
func TestSyntheticTargetIsNotSentAsAResource(t *testing.T) {
	f := &recordingIAM{fakeIAM: *allow("iam:AttachRolePolicy")}
	if _, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1]); err != nil {
		t.Fatal(err)
	}
	if len(f.resources) != 0 {
		t.Errorf("a graph id must never be sent to AWS as a resource ARN, got %v", f.resources)
	}
}

// recordingIAM captures the resource ARNs each simulation carried.
type recordingIAM struct {
	fakeIAM
	resources []string
}

func (r *recordingIAM) SimulatePrincipalPolicy(ctx context.Context, in *iam.SimulatePrincipalPolicyInput, opts ...func(*iam.Options)) (*iam.SimulatePrincipalPolicyOutput, error) {
	r.resources = append(r.resources, in.ResourceArns...)
	return r.fakeIAM.SimulatePrincipalPolicy(ctx, in, opts...)
}

// An unconditional grant must survive the guard: AWS reports it as allowed with no
// missing context even when other statements on the same principal carry Conditions, so
// a real escalation is still confirmed rather than lost to caution.
func TestUnconditionalGrantStillConfirmsAlongsideConditionalOnes(t *testing.T) {
	f := allow("iam:PutRolePolicy")
	f.missing = map[string][]string{"iam:AttachRolePolicy": {"aws:MultiFactorAuthPresent"}}
	res, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Allowed {
		t.Fatalf("an unconditional privesc grant must still confirm; got %s (%s)", res.Decision, res.Evidence)
	}
}

// The guard must not be a blanket amnesty: a principal that simply lacks the permission
// still gets refuted, because there is no Condition involved and AWS answered plainly.
func TestPlainDenialIsStillARefutation(t *testing.T) {
	res, err := NewAWSOracle(allow()).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Denied {
		t.Fatalf("an unconditional implicitDeny is a real refusal; got %s", res.Decision)
	}
}

// "allowed" alongside missing context is not a permit either - a Deny whose Condition
// could not be evaluated would read that way, and treating it as allowed would confirm
// a path reality might block.
func TestAllowedWithMissingContextIsNotAPermit(t *testing.T) {
	f := allow("iam:AttachRolePolicy")
	f.missing = map[string][]string{"iam:AttachRolePolicy": {"aws:SourceIp"}}
	res, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision == Allowed {
		t.Fatal("an allow that turns on unevaluated context must not be reported as permitted")
	}
}

// And the consequence that matters: a condition-gated verdict never reaches the
// calibration dataset, so the engine is not graded on a question the oracle failed to
// ask. Without the fix this path scored a refutation - the label 0.
func TestConditionGatedVerdictStaysOutOfCalibration(t *testing.T) {
	f := conditionGated("aws:SourceIp", "iam:AttachRolePolicy")
	rec, err := Attempt(context.Background(), NewAWSOracle(f), ssrfPath(), "t1", clock)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome == validation.Refuted {
		t.Fatal("a condition-gated escalation must not be recorded as refuted")
	}
	if CalibrationGrade(rec) {
		t.Errorf("outcome %s must not be admissible as calibration evidence", rec.Outcome)
	}
}

// A failed question is not a refutation. If the call errors - throttling, a bad ARN,
// a missing simulate permission - the oracle must stay silent rather than manufacture
// evidence against the engine.
func TestOracleFailureIsInconclusiveNotDenied(t *testing.T) {
	f := &fakeIAM{err: fmt.Errorf("AccessDenied: not authorized to perform iam:SimulatePrincipalPolicy")}
	res, err := NewAWSOracle(f).Check(context.Background(), assertionsFor(ssrfPath())[1])
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != Inconclusive {
		t.Errorf("a failed simulation must be inconclusive, got %s", res.Decision)
	}
	if res.Err == nil {
		t.Error("a failed simulation must say that no answer came back")
	}
}

func TestUnconfiguredOracleIsInert(t *testing.T) {
	rec, err := Attempt(context.Background(), NewAWSOracle(nil), ssrfPath(), "t1", clock)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != validation.Partial {
		t.Errorf("an unconfigured oracle must yield partial, got %s", rec.Outcome)
	}
}

// ── the runner ──────────────────────────────────────────────────────────────

func TestAttemptRefutesWhenRealityDenies(t *testing.T) {
	esc := assertionsFor(ssrfPath())[1]
	o := NewFixtureOracle(map[string]Result{
		esc.Key(): {Decision: Denied, Evidence: "permission boundary caps iam:*"},
	}, Allowed)

	rec, err := Attempt(context.Background(), o, ssrfPath(), "t1", clock)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != validation.Refuted {
		t.Fatalf("outcome = %s, want refuted", rec.Outcome)
	}
	if rec.PredictedScore == 0 {
		t.Error("a refuted verdict still needs the predicted score it refutes")
	}
	if !strings.Contains(rec.Evidence, "permission boundary") {
		t.Errorf("evidence should cite the denial, got %q", rec.Evidence)
	}
}

// An internet-origin path contains a hop no policy oracle can settle - whether an
// attacker gets code execution on the exposed host - so it is never Confirmed. Feeding
// those Partial verdicts to the store would enter them as the label 0.5 and pull the
// observed rate to 0.30, reporting the engine as badly overconfident purely because the
// oracle could not ask. CalibrationGrade is what keeps that out of the dataset.
func TestUnsettledVerdictsAreNotCalibrationEvidence(t *testing.T) {
	rec, err := Attempt(context.Background(), NewFixtureOracle(nil, Allowed), ssrfPath(), "t1", clock)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != validation.Partial {
		t.Fatalf("an unsettleable code-execution hop must yield partial, got %s", rec.Outcome)
	}
	if CalibrationGrade(rec) {
		t.Error("a partial verdict must not be admissible as calibration evidence")
	}

	// Show what admitting it would have done, so the guard's value is measured rather
	// than asserted.
	contaminated, err := validation.New("")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		r := rec
		r.PathID = fmt.Sprintf("ap-%02d", i)
		if _, err := contaminated.Put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	cal, _ := contaminated.Calibration(context.Background(), "t1")
	if cal.ObservedRate > 0.55 {
		t.Fatalf("expected the contaminated set to read low, got %.2f", cal.ObservedRate)
	}
	t.Logf("guard justified: admitting unsettled verdicts would report observed %.2f vs predicted %.2f (verdict %q)",
		cal.ObservedRate, cal.MeanPredicted, cal.Verdict)
}

// A refutation IS admissible: reality was asked and said no.
func TestRefutationIsCalibrationEvidence(t *testing.T) {
	esc := assertionsFor(ssrfPath())[1]
	o := NewFixtureOracle(map[string]Result{
		esc.Key(): {Decision: Denied, Evidence: "permission boundary blocks every primitive"},
	}, Allowed)

	rec, err := Attempt(context.Background(), o, ssrfPath(), "t1", clock)
	if err != nil {
		t.Fatal(err)
	}
	if !CalibrationGrade(rec) {
		t.Fatalf("a refuted verdict is real evidence; outcome was %s", rec.Outcome)
	}
}

// TestEscalationAuditIsTheUncensoredMeasurement is the honest calibration product: the
// escalation claim is one AWS answers BOTH ways, so precision over it is a real number
// rather than an artefact of what the oracle can observe.
func TestEscalationAuditIsTheUncensoredMeasurement(t *testing.T) {
	// Ten DIFFERENT principals: an assertion is keyed by principal and action, not by
	// path, because reality's answer does not depend on which path prompted the
	// question. Ten paths through one role are one question, not ten.
	paths := make([]analyzer.AttackPath, 0, 10)
	for i := 0; i < 10; i++ {
		p := ssrfPathFor(fmt.Sprintf("arn:aws:iam::111111111111:role/app-%02d", i))
		p.ID = fmt.Sprintf("ap-%02d", i)
		paths = append(paths, p)
	}

	// Reality upholds 6 of the 10 escalation claims and blocks 4.
	decisions := map[string]Result{}
	for i, p := range paths {
		d := Result{Decision: Allowed, Evidence: "holds iam:AttachUserPolicy"}
		if i < 4 {
			d = Result{Decision: Denied, Evidence: "permission boundary caps iam:AttachUserPolicy"}
		}
		decisions[assertionsFor(p)[1].Key()] = d
	}

	audit, err := AuditEscalations(context.Background(), NewFixtureOracle(decisions, Inconclusive), paths)
	if err != nil {
		t.Fatal(err)
	}
	if audit.Claims != 10 {
		t.Fatalf("claims = %d, want 10", audit.Claims)
	}
	if audit.Confirmed != 6 || audit.Refuted != 4 {
		t.Fatalf("confirmed/refuted = %d/%d, want 6/4", audit.Confirmed, audit.Refuted)
	}
	p, ok := audit.Precision()
	if !ok || p < 0.55 || p > 0.65 {
		t.Errorf("precision = %.2f (ok=%v), want ~0.60", p, ok)
	}
	if len(audit.Findings) != 4 {
		t.Errorf("every refutation needs its evidence recorded, got %d of 4", len(audit.Findings))
	}
	t.Logf("%s", audit.Summary())
}

// Precision with an empty denominator must not read as 0.00 or 1.00.
func TestPrecisionUndefinedWithoutCoverage(t *testing.T) {
	audit, err := AuditEscalations(context.Background(), NewAWSOracle(nil), []analyzer.AttackPath{ssrfPath()})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := audit.Precision(); ok {
		t.Error("precision must be undefined when nothing was settled")
	}
	if audit.Unsettled != 1 {
		t.Errorf("unsettled = %d, want 1", audit.Unsettled)
	}
}

// ── the fixture oracle ──────────────────────────────────────────────────────

func TestLoadFixtureOracle(t *testing.T) {
	o, err := LoadFixtureOracle("testdata/lab-run.json")
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := o.Check(context.Background(), Assertion{Kind: KindIAM, Principal: "x", Action: "sts:AssumeRole", Resource: "y"})
	if fb.Decision != Allowed {
		t.Errorf("fallback = %s, want allowed", fb.Decision)
	}
}

func TestFixtureRejectsUnknownDecision(t *testing.T) {
	var r Result
	if err := r.UnmarshalJSON([]byte(`"maybe"`)); err == nil {
		t.Error("an unknown decision string must fail loudly, not default to allowed")
	}
}

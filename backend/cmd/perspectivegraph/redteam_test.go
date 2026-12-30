package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/redteam"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// awsAccount stands in for AWS over HTTP: the IAM and STS calls the command makes, for an
// account whose roles hold the given permissions. It refuses every other call.
type awsAccount struct {
	roles  int                 // role/team-0001 and on, in the order ListRoles gives them
	linked int                 // service-linked ones, listed first
	named  []string            // more roles, by name, listed last
	grants map[string][]string // role name -> the actions it is granted, each "action", "action on arn" or "action to service"
	refuse []string            // calls it refuses as well
}

const accountPrefix = "arn:aws:iam::111111111111:role/"

func (a awsAccount) arns() []string {
	var arns []string
	for i := range a.linked {
		arns = append(arns, fmt.Sprintf("%saws-service-role/svc%d.amazonaws.com/Linked%d", accountPrefix, i, i))
	}
	for i := range a.roles {
		arns = append(arns, fmt.Sprintf("%steam-%04d", accountPrefix, i+1))
	}
	for _, name := range a.named {
		arns = append(arns, accountPrefix+name)
	}
	return arns
}

func (a awsAccount) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := r.FormValue("Action")
	if slices.Contains(a.refuse, op) {
		a.deny(w, op)
		return
	}
	var body strings.Builder
	switch op {
	case "GetCallerIdentity":
		body.WriteString("<Account>111111111111</Account>")
	case "ListRoles":
		const page = 100
		from, _ := strconv.Atoi(r.FormValue("Marker"))
		all := a.arns()
		to := min(from+page, len(all))
		body.WriteString("<Roles>")
		for _, arn := range all[from:to] {
			fmt.Fprintf(&body, "<member><Path>/</Path><RoleName>r</RoleName><RoleId>r</RoleId><Arn>%s</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate></member>", arn)
		}
		fmt.Fprintf(&body, "</Roles><IsTruncated>%t</IsTruncated>", to < len(all))
		if to < len(all) {
			fmt.Fprintf(&body, "<Marker>%d</Marker>", to)
		}
	case "SimulatePrincipalPolicy":
		over := "*" // what AWS evaluates against when no resource is named
		if res := r.FormValue("ResourceArns.member.1"); res != "" {
			over = res
		}
		service := r.FormValue("ContextEntries.member.1.ContextKeyValues.member.1")
		body.WriteString("<EvaluationResults>")
		for i := 1; r.FormValue("ActionNames.member."+strconv.Itoa(i)) != ""; i++ {
			action, decision, missing := r.FormValue("ActionNames.member."+strconv.Itoa(i)), "implicitDeny", ""
			for _, grant := range a.grants[strings.TrimPrefix(r.FormValue("PolicySourceArn"), accountPrefix)] {
				if granted, to, named := strings.Cut(grant, " to "); named {
					if service == "" {
						missing = "<member>iam:PassedToService</member>"
					} else if granted == action && to == service {
						decision = "allowed"
					}
				} else if granted, on, named := strings.Cut(grant, " on "); granted == action && (!named || on == over) {
					decision = "allowed"
				}
			}
			if decision == "allowed" {
				missing = ""
			}
			fmt.Fprintf(&body, "<member><EvalActionName>%s</EvalActionName><EvalDecision>%s</EvalDecision><MissingContextValues>%s</MissingContextValues></member>", action, decision, missing)
		}
		body.WriteString("</EvaluationResults>")
	case "GetAccountAuthorizationDetails":
		body.WriteString("<RoleDetailList>")
		for _, arn := range a.arns() {
			name := strings.TrimPrefix(arn, accountPrefix)
			fmt.Fprintf(&body, "<member><RoleName>%s</RoleName><Arn>%s</Arn><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument><RolePolicyList>", name, arn, url.QueryEscape(`{"Statement":[]}`))
			for i, grant := range a.grants[name] {
				grant, to, given := strings.Cut(grant, " to ")
				action, on, named := strings.Cut(grant, " on ")
				if !named {
					on = "*"
				}
				condition := ""
				if given {
					condition = fmt.Sprintf(`,"Condition":{"StringEquals":{"iam:PassedToService":%q}}`, to)
				}
				fmt.Fprintf(&body, "<member><PolicyName>p%d</PolicyName><PolicyDocument>%s</PolicyDocument></member>", i,
					url.QueryEscape(fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Action":%q,"Resource":%q%s}]}`, action, on, condition)))
			}
			body.WriteString("</RolePolicyList></member>")
		}
		body.WriteString("</RoleDetailList>")
	default:
		a.deny(w, op)
		return
	}
	fmt.Fprintf(w, "<%[1]sResponse><%[1]sResult>%[2]s</%[1]sResult></%[1]sResponse>", op, body.String())
}

func (awsAccount) deny(w http.ResponseWriter, op string) {
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized to perform %s</Message></Error></ErrorResponse>", op)
}

// signIn points the AWS SDK of a child process at the account, and at nothing else.
func (a awsAccount) signIn(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	none := t.TempDir() + "/none"
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL": srv.URL, "AWS_ENDPOINT_URL_IAM": srv.URL, "AWS_ENDPOINT_URL_STS": srv.URL,
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false", "AWS_EC2_METADATA_DISABLED": "true",
		"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "",
		"AWS_PROFILE": "", "AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none,
		"AWS_ROLE_ARN": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "",
		"AWS_REGION": "eu-west-1", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(name, value)
	}
}

// What a run of the command ends with is what gets read, pasted and scheduled. It says how
// many of the account's roles were asked about and what the answers leave out, and a run that
// could not check exits non-zero.
func TestRedteamSaysNoMoreThanItAsked(t *testing.T) {
	const passRole = "arn:aws:iam::111111111111:role/admin"
	small := awsAccount{roles: 5, linked: 1, grants: map[string][]string{
		"team-0002": {"iam:PassRole on " + passRole, "lambda:CreateFunction on " + passRole},
		"team-0003": {"iam:CreatePolicyVersion"},
	}}
	large := awsAccount{roles: 250, grants: map[string][]string{"team-0201": {"iam:CreatePolicyVersion"}}}
	builds := awsAccount{roles: 1, grants: map[string][]string{ // as AWSLambda_FullAccess
		"team-0001": {"iam:PassRole to lambda.amazonaws.com", "lambda:CreateFunction"},
	}}
	refused, noAssume := small, small
	refused.refuse = []string{"SimulatePrincipalPolicy"}
	noAssume.refuse = []string{"AssumeRole"}
	noIAM := small
	noIAM.refuse = []string{"GetAccountAuthorizationDetails"}

	for _, c := range []struct {
		name, args string
		account    awsAccount
		exit       int
		stdout     []string // must appear, in this order
		last       string   // the last line of stdout contains it
		stderr     string
		never      string // must not appear on stdout
	}{
		{name: "every role", args: "-roles", account: small,
			stdout: []string{"settling escalation claims for 5 role(s) in the account", "no privesc  role/team-0002", "ESCALATES  role/team-0003",
				"5 principal(s): 1 hold an escalation primitive, 4 hold none account-wide, 0 unsettled", "settled 5 of them",
				"One granted on named\n    resources only", "-resource <the ARN it is granted on>"},
			last: "1 service-linked role(s), which AWS manages, were not asked about", never: "-limit"},
		{name: "more roles than -limit", args: "-roles", account: large,
			stdout: []string{"for the first 200 of the account's 250 roles (-limit 0 asks about all)", "200 hold none account-wide"},
			last:   "50 of the account's 250 roles were not asked about: -limit is 200, and -limit 0 asks about all", never: "team-0201"},
		{name: "every role of many", args: "-roles -limit 0", account: large,
			stdout: []string{"for 250 role(s) in the account", "ESCALATES  role/team-0201", "249 hold none account-wide"}, never: "not asked about"},
		{name: "the resource the grant names", args: "-principal " + accountPrefix + "team-0002 -resource " + passRole, account: small,
			stdout: []string{"ESCALATES  role/team-0002", "1 hold an escalation primitive, 0 hold none over " + passRole}, last: "Nothing was created or changed", never: "leaves out"},
		{name: "another resource", args: "-principal " + accountPrefix + "team-0002 -resource " + passRole + "2", account: small,
			stdout: []string{"no privesc  role/team-0002", "1 hold none over " + passRole + "2"}, last: "about this one resource, and says nothing about others", never: "account-wide"},
		{name: "a role that may pass others to Lambda", args: "-roles", account: builds,
			stdout: []string{"ESCALATES  role/team-0001", "iam:PassRole + lambda:CreateFunction", "1 hold an escalation primitive", "0 unsettled",
				"service control policies applied", "such as MFA or an address, comes back unsettled"}},
		{name: "a role that may pass others to Lambda, and the engine", args: "-compare -roles", account: builds,
			stdout: []string{"1 agree, 0 disagree, 0 unsettled"}, stderr: "partial collect"},
		{name: "AWS refuses every question", args: "-roles", account: refused, exit: 1,
			stdout: []string{"5 unsettled"}, last: "AWS did not answer for 5 principal(s)", never: "evaluator settled",
			stderr: "redteam: AWS did not answer for 5 of 5 principal(s) and nothing was settled; the first cause: SimulatePrincipalPolicy failed"},
		{name: "the role to assume is refused", args: "-principal " + accountPrefix + "team-0001 -role " + accountPrefix + "reader", account: noAssume, exit: 1,
			stdout: []string{"1 unsettled"}, never: "evaluator settled", stderr: "AssumeRole"},

		{name: "the engine and AWS", args: "-compare -roles", account: small,
			stdout: []string{"role/team-0002", "unsettled (scoped)", "5 principal(s): 4 agree, 0 disagree, 1 unsettled",
				"returned the same verdict for the 4 settled", "One granted on named\n    resources only"},
			last: "service-linked", stderr: "partial collect"},
		{name: "the engine and AWS, over part of the account", args: "-compare -roles -limit 4", account: small, exit: 1,
			stdout: []string{"3 agree, 0 disagree, 1 unsettled"}, last: "1 of the account's 5 roles were not asked about",
			stderr: "1 of the account's 5 roles were not compared: raise -limit"},
		{name: "the engine, and an AWS that refuses", args: "-compare -roles", account: refused, exit: 1,
			stdout: []string{"0 agree, 0 disagree, 5 unsettled"}, never: "same verdict", stderr: "AWS did not answer for 5 of 5 principal(s)"},
		{name: "an engine that may not read IAM", args: "-compare -roles", account: noIAM, exit: 1,
			stdout: []string{"not collected", "0 agree, 0 disagree, 5 unsettled"}, never: "same verdict", stderr: "the engine read no principal of this account"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.account.signIn(t)
			exit, stdout, stderr := runBinary(t, "redteam "+c.args)
			if exit != c.exit {
				t.Errorf("exit %d, want %d", exit, c.exit)
			}
			rest := stdout
			for _, want := range c.stdout {
				_, after, found := strings.Cut(rest, want)
				if !found {
					t.Errorf("stdout lacks %q, or has it too early", want)
				}
				rest = after
			}
			// The child process is a test binary, which ends a clean run with words of its own.
			said, _, _ := strings.Cut(stdout, "\nPASS\n")
			lines := strings.Split(strings.TrimSpace(said), "\n")
			if last := lines[len(lines)-1]; !strings.Contains(last, c.last) {
				t.Errorf("the last line is %q, want %q in it", last, c.last)
			}
			if c.never != "" && strings.Contains(stdout, c.never) {
				t.Errorf("stdout says %q", c.never)
			}
			if !strings.Contains(stderr, c.stderr) {
				t.Errorf("stderr lacks %q", c.stderr)
			}
			if t.Failed() {
				t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
			}
		})
	}
}

// slowOracle takes its time over each question, as AWS does when it throttles.
type slowOracle struct{ each time.Duration }

func (o slowOracle) Check(ctx context.Context, _ redteam.Assertion) (redteam.Result, error) {
	select {
	case <-time.After(o.each):
		return redteam.Result{Decision: redteam.Denied}, nil
	case <-ctx.Done():
		return redteam.Result{Evidence: ctx.Err().Error(), Err: ctx.Err()}, nil
	}
}

// -compare asks account-wide, so a -resource beside it would settle nothing the reader asked
// about: it is refused before AWS is asked anything.
func TestCompareTakesNoResource(t *testing.T) {
	err := runRedteam([]string{"-compare", "-principal", accountPrefix + "a", "-resource", "arn:aws:s3:::b"})
	if err == nil || !strings.Contains(err.Error(), "no -resource") {
		t.Errorf("got %v, want -resource refused", err)
	}
}

// The time a run may take grows with the roles it asks about: with one deadline for all of
// them, raising -limit on a large account only turned its last roles into unsettled ones.
func TestALongRunSettlesItsLastRole(t *testing.T) {
	asked := roleList{arns: awsAccount{roles: 1000}.arns()}
	claims := map[string]claim{}
	for _, arn := range asked.arns {
		claims[arn] = claim{collected: true}
	}
	for name, run := range map[string]func(context.Context, io.Writer, redteam.Oracle) error{
		"settle": func(ctx context.Context, out io.Writer, o redteam.Oracle) error {
			return settleClaims(ctx, out, o, asked, "")
		},
		"compare": func(ctx context.Context, out io.Writer, o redteam.Oracle) error {
			return compareClaims(ctx, out, o, claims, asked, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if err := run(t.Context(), io.Discard, slowOracle{each: 2 * time.Second}); err != nil {
					t.Errorf("a run of 33 minutes, 2 s a role: %v", err)
				}
				if err := run(t.Context(), io.Discard, slowOracle{each: time.Hour}); err == nil {
					t.Error("a question nobody answers has no deadline")
				}
			})
		})
	}
}

// The comparison grades the engine only on questions the oracle actually answered. A claim
// the engine itself qualified - held on specific resources only, or blocked under a
// condition it cannot evaluate - is not refuted by AWS's answer for one context.
func TestGradeSettlesOnlyComparableClaims(t *testing.T) {
	for _, c := range []struct {
		name    string
		claim   claim
		aws     redteam.Decision
		mark    string
		outcome int
		byOrg   bool
	}{
		{"never collected", claim{}, redteam.Denied, "unsettled", outcomeUnsettled, false},
		{"oracle could not settle", claim{collected: true, escalates: true}, redteam.Inconclusive, "unsettled", outcomeUnsettled, false},
		{"both escalate", claim{collected: true, escalates: true}, redteam.Allowed, "agree", outcomeAgree, false},
		{"neither escalates", claim{collected: true}, redteam.Denied, "agree", outcomeAgree, false},
		{"false positive", claim{collected: true, escalates: true}, redteam.Denied, "DISAGREE", outcomeDisagree, false},
		{"miss", claim{collected: true}, redteam.Allowed, "DISAGREE", outcomeDisagree, false},
		{"scoped, refused account-wide", claim{collected: true, escalates: true, scoped: true}, redteam.Denied, "unsettled (scoped)", outcomeUnsettled, false},
		{"conditional, refused in one context", claim{collected: true, escalates: true, conditional: true}, redteam.Denied, "unsettled (conditional)", outcomeUnsettled, false},
		{"conditional, allowed anyway", claim{collected: true, escalates: true, conditional: true}, redteam.Allowed, "agree", outcomeAgree, false},
		{"refused by the organisation", claim{collected: true, escalates: true}, redteam.Denied, "unsettled (organisation)", outcomeUnsettled, true},
		{"neither, and the organisation refuses it too", claim{collected: true}, redteam.Denied, "agree", outcomeAgree, true},
	} {
		if _, mark, outcome := grade(c.claim, redteam.Result{Decision: c.aws, ByOrganization: c.byOrg}); mark != c.mark || outcome != c.outcome {
			t.Errorf("%s: mark %q outcome %d, want %q %d", c.name, mark, outcome, c.mark, c.outcome)
		}
	}
}

// The claims are read off the engine's own edges, qualifiers included.
func TestEngineEscalationsReadsTheQualifiers(t *testing.T) {
	ev := ontology.Event{
		Nodes: []ontology.Node{
			{ID: "r1", Properties: map[string]any{ontology.PropARN: "arn:aws:iam::1:role/conditional"}},
			{ID: "r2", Properties: map[string]any{ontology.PropARN: "arn:aws:iam::1:role/plain"}},
			{ID: "r3", Properties: map[string]any{ontology.PropARN: "arn:aws:iam::1:role/none"}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeCanEscalateTo, From: "r1", To: "admin", Properties: map[string]any{"deny_condition_unevaluated": true}},
			{Type: ontology.EdgeCanEscalateTo, From: "r2", To: "admin"},
		},
	}
	got := engineEscalations([]ontology.Event{ev})
	if c := got["arn:aws:iam::1:role/conditional"]; !c.collected || !c.escalates || !c.conditional {
		t.Errorf("conditional claim read as %+v", c)
	}
	if c := got["arn:aws:iam::1:role/plain"]; !c.escalates || c.conditional || c.scoped {
		t.Errorf("plain claim read as %+v", c)
	}
	if c := got["arn:aws:iam::1:role/none"]; !c.collected || c.escalates {
		t.Errorf("a collected principal with no edge read as %+v", c)
	}
}

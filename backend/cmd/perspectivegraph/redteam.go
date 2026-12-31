package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	awsconn "github.com/luiacuaniello/perspectivegraph/internal/connector/aws"
	"github.com/luiacuaniello/perspectivegraph/internal/redteam"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// runRedteam settles the engine's privilege-escalation claims against AWS's own policy
// evaluator, so the scores can be graded by something other than the engine that
// produced them:
//
//	perspectivegraph redteam -principal arn:aws:iam::123:role/app     # one principal
//	perspectivegraph redteam -principal arn:…:role/a,arn:…:role/b     # several
//	perspectivegraph redteam -roles                                   # the account's roles, the first 200
//	perspectivegraph redteam -roles -limit 0                          # every role in the account
//	perspectivegraph redteam -roles -role arn:aws:iam::123:role/pg-ro # via a read-only role
//	perspectivegraph redteam -compare -roles                          # engine vs AWS, and fail on disagreement
//
// It is READ-ONLY and creates nothing. Every check is one `iam:SimulatePrincipalPolicy`
// call - AWS's own evaluator, run as a dry run - so this costs nothing and needs no
// vulnerable infrastructure to point at. `-roles` additionally calls `iam:ListRoles`,
// also read-only and free.
//
// What makes the answer worth having is that the simulation applies what the engine's
// own policy evaluator deliberately skips: service control policies
// (and, until the connector carried it through, permission boundaries), and that it says when
// a condition decides. A principal the
// engine reports as able to escalate but that reality stops comes back DENIED here - a
// genuine false positive, found without exploiting anything.
//
// `-compare` closes the loop: it runs the ENGINE over the same account and puts the two
// verdicts side by side, exiting non-zero on any disagreement. That turns "the oracle
// says X" into a check something can fail, which is what `make boundary-lab-aws` needs
// in order to prove a false positive is actually gone rather than asserting it is.
//
// A run that could not check is not a clean one: it exits non-zero when AWS did not answer
// for some principal, when nothing was settled, and with -compare when -limit left roles out.
func runRedteam(args []string) error {
	fs := flag.NewFlagSet("redteam", flag.ContinueOnError)
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region (defaults to $AWS_REGION; IAM is global but the SDK needs one)")
	assumeRole := fs.String("role", "", "optional cross-account read-only role ARN to assume first, with the credentials this command has already (environment, profile or instance role)")
	principal := fs.String("principal", "", "ARN of an IAM user/role/group to settle (comma-separated for several)")
	allRoles := fs.Bool("roles", false, "list the account's roles and settle each, up to -limit; AWS's own service-linked roles are left out")
	compare := fs.Bool("compare", false, "also run the engine over the account and report where it disagrees with AWS (non-zero exit on disagreement)")
	limit := fs.Int("limit", 200, "with -roles, ask about at most this many (0 = every role); the output says how many it left out, and with -compare that is a non-zero exit")
	resource := fs.String("resource", "", "settle the claim over this resource ARN instead of account-wide, which is what reveals a grant scoped to specific resources; not with -compare")
	record := fs.String("record", "", "with -compare, append each principal's two verdicts to this file as a lab check (one JSON object per line, for scripts/lab-record.py)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *principal == "" && !*allRoles {
		return fmt.Errorf("need -principal <arn> or -roles")
	}
	if *compare && *resource != "" {
		return errors.New("-compare asks account-wide, as the engine's claims are, so it takes no -resource: settle one resource without -compare")
	}

	ctx := context.Background()
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()

	opts := []func(*awsconfig.LoadOptions) error{}
	if *region != "" {
		opts = append(opts, awsconfig.WithRegion(*region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(setup, opts...)
	if err != nil {
		return fmt.Errorf("load aws config: %w", err)
	}
	if *assumeRole != "" {
		cfg.Credentials = stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), *assumeRole)
	}
	client := iam.NewFromConfig(cfg)
	oracle := redteam.NewAWSOracle(client)

	asked := roleList{arns: splitARNs(*principal)}
	if *allRoles {
		asked, err = listRoleARNs(setup, client, *limit)
		if err != nil {
			return err
		}
		if asked.leftOut() > 0 {
			fmt.Printf("settling escalation claims for the first %d of the account's %d roles (-limit 0 asks about all)\n\n", len(asked.arns), asked.total)
		} else {
			fmt.Printf("settling escalation claims for %d role(s) in the account\n\n", len(asked.arns))
		}
	}

	if *compare {
		return compareEngineToAWS(ctx, oracle, *region, *assumeRole, asked, *record)
	}
	return settleClaims(ctx, os.Stdout, oracle, asked, *resource)
}

const (
	// setupTimeout bounds what comes before the questions: signing in, listing the roles, and
	// with -compare the engine's own read of the account.
	setupTimeout = 5 * time.Minute
	// checkTimeout bounds one question to AWS, retries included. Each has its own: one deadline
	// for the whole run left the last roles of a large account unsettled.
	checkTimeout = time.Minute
)

// settle asks the oracle one question, within the question's own deadline.
func settle(ctx context.Context, oracle redteam.Oracle, claim redteam.Assertion) (redteam.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	return oracle.Check(ctx, claim)
}

// settleClaims asks AWS about each principal and prints what it said, then what that leaves out.
func settleClaims(ctx context.Context, out io.Writer, oracle redteam.Oracle, asked roleList, resource string) error {
	// As the oracle reads it: only an ARN narrows the question to one resource.
	over := "account-wide"
	if strings.HasPrefix(resource, "arn:") {
		over = "over " + resource
	} else {
		resource = ""
	}

	var got answers
	for _, arn := range asked.arns {
		res, err := settle(ctx, oracle, redteam.EscalationClaimOn(arn, resource))
		if err != nil {
			return fmt.Errorf("check %s: %w", arn, err)
		}
		got.add(res)
		switch res.Decision {
		case redteam.Allowed:
			fmt.Fprintf(out, "  ESCALATES  %s\n             %s\n", shortARN(arn), res.Evidence)
		case redteam.Denied:
			fmt.Fprintf(out, "  no privesc  %s%s\n", shortARN(arn), ofOrganization(res))
		default:
			fmt.Fprintf(out, "  unsettled   %s (%s)\n", shortARN(arn), res.Evidence)
		}
	}

	settled := got.allowed + got.denied
	fmt.Fprintf(out, "\n%d principal(s): %d hold an escalation primitive, %d hold none %s, %d unsettled\n",
		len(asked.arns), got.allowed, got.denied, over, len(asked.arns)-settled)
	if settled > 0 {
		fmt.Fprintf(out, "AWS's own evaluator settled %d of them, service control policies applied. A permission that\n", settled)
		fmt.Fprint(out, "depends on who asks and from where, such as MFA or an address, comes back unsettled, if a policy\nof the principal's own says so. ")
	}
	fmt.Fprintln(out, "Nothing was created or changed.")
	printLeftOut(out, asked, got, resource)
	return got.shortfall(len(asked.arns), settled)
}

// roleList is who a run asks about, and with -roles which of the account's roles it does not.
type roleList struct {
	arns          []string // asked about, in the order AWS lists them
	total         int      // -roles: the account's roles, its service-linked ones apart
	serviceLinked int      // -roles: AWS's own, never asked about
}

// leftOut is how many roles -limit kept out of the run.
func (l roleList) leftOut() int { return max(0, l.total-len(l.arns)) }

// ofOrganization marks a refusal that the AWS organisation's policies decided.
func ofOrganization(res redteam.Result) string {
	if !res.ByOrganization {
		return ""
	}
	return " (refused by the organisation)"
}

// answers counts what AWS said to a run's questions.
type answers struct {
	allowed, denied int
	byOrganization  int // of the denied ones, by the AWS organisation's policies
	failed          int // no answer at all: refused, throttled, or AWS was not reached
	firstFailure    error
}

func (a *answers) add(res redteam.Result) {
	switch {
	case res.Decision == redteam.Allowed:
		a.allowed++
	case res.Decision == redteam.Denied:
		a.denied++
		if res.ByOrganization {
			a.byOrganization++
		}
	case res.Err != nil:
		if a.failed++; a.firstFailure == nil {
			a.firstFailure = res.Err
		}
	}
}

// shortfall is the error of a run that asked and got no answer, or none that settles
// anything: a scheduled check that lost its permission has to fail, not to look clean.
func (a answers) shortfall(asked, settled int) error {
	switch {
	case a.failed > 0 && settled == 0:
		return fmt.Errorf("AWS did not answer for %d of %d principal(s) and nothing was settled; the first cause: %w", a.failed, asked, a.firstFailure)
	case a.failed > 0:
		return fmt.Errorf("AWS did not answer for %d of %d principal(s); the first cause: %w", a.failed, asked, a.firstFailure)
	case settled == 0:
		return fmt.Errorf("nothing was settled, so this run checked nothing (%d principal(s) asked about)", asked)
	}
	return nil
}

// printLeftOut ends a run with what its verdicts do not cover. It comes last, and the roles
// nobody asked about last of all, because the last lines are the ones that get read.
func printLeftOut(out io.Writer, asked roleList, got answers, resource string) {
	var notes []string
	switch {
	case got.denied > 0 && resource != "":
		notes = append(notes, `AWS's "no privesc" is about this one resource, and says nothing about others.`)
	case got.denied > 0:
		notes = append(notes, `AWS's "no privesc" is about permissions held account-wide. One granted on named
    resources only, such as iam:PassRole on a single role, does not show. To settle one:
    perspectivegraph redteam -principal <ARN> -resource <the ARN it is granted on>`)
	}
	if got.byOrganization > 0 {
		notes = append(notes, fmt.Sprintf(`%d "no privesc" come from the policies of the AWS organisation. AWS does not report their
    conditions: one that only refuses other regions, or a session without MFA, refuses here too.`, got.byOrganization))
	}
	if asked.serviceLinked > 0 {
		notes = append(notes, fmt.Sprintf("%d service-linked role(s), which AWS manages, were not asked about.", asked.serviceLinked))
	}
	if got.failed > 0 {
		notes = append(notes, fmt.Sprintf("AWS did not answer for %d principal(s): nothing is known about them.", got.failed))
	}
	if n := asked.leftOut(); n > 0 {
		notes = append(notes, fmt.Sprintf("%d of the account's %d roles were not asked about: -limit is %d, and -limit 0 asks about all.", n, asked.total, len(asked.arns)))
	}
	if len(notes) == 0 {
		return
	}
	fmt.Fprintln(out, "\nWhat this leaves out:")
	for _, n := range notes {
		fmt.Fprintf(out, "  - %s\n", n)
	}
}

// compareEngineToAWS grades the ENGINE against AWS on the same principals: it runs the
// live connector over the account, reads which principals the engine claims can reach
// account-admin, and puts that next to what SimulatePrincipalPolicy says.
//
// This is the part that makes a fix checkable. An oracle alone can only report what AWS
// believes; only running both can show that the engine now believes the same thing. A
// disagreement is a real finding either way - the engine over-reporting (a false
// positive) or under-reporting (a miss) - so it exits non-zero rather than printing a
// number nobody has to act on.
//
// The collect is read-only, like everything else here.
func compareEngineToAWS(ctx context.Context, oracle redteam.Oracle, region, assumeRole string, asked roleList, recordPath string) error {
	collect, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	conn, err := awsconn.NewFromConfig(collect, awsconn.Config{Mode: "sdk", Region: region, RoleARN: assumeRole})
	if err != nil {
		return fmt.Errorf("build sdk connector: %w", err)
	}
	events, err := conn.Collect(collect)
	if err != nil {
		// Collect joins per-feed errors and still returns what did arrive; the IAM feed
		// is the one this needs, so a network-feed failure must not stop the comparison.
		fmt.Fprintf(os.Stderr, "redteam: partial collect: %v\n", err)
	}
	return compareClaims(ctx, os.Stdout, oracle, engineEscalations(events), asked, recordPath)
}

// compareClaims puts the engine's claims next to AWS's answers, one principal at a time.
func compareClaims(ctx context.Context, out io.Writer, oracle redteam.Oracle, claims map[string]claim, asked roleList, recordPath string) error {
	fmt.Fprintf(out, "\n  %-42s %-12s %-12s\n", "principal", "engine", "AWS")
	fmt.Fprintf(out, "  %s\n", strings.Repeat("-", 74))

	var agree, disagree int
	var got answers
	for _, arn := range asked.arns {
		res, err := settle(ctx, oracle, redteam.EscalationClaim(arn))
		if err != nil {
			return fmt.Errorf("check %s: %w", arn, err)
		}
		got.add(res)
		awsSays := "unsettled"
		switch res.Decision {
		case redteam.Allowed:
			awsSays = "ESCALATES"
		case redteam.Denied:
			awsSays = "no privesc"
		}
		engineSays, mark, outcome := grade(claims[arn], res)
		verdict := "unsettled"
		switch outcome {
		case outcomeAgree:
			agree++
			verdict = "agree"
		case outcomeDisagree:
			disagree++
			verdict = "disagree"
		}
		fmt.Fprintf(out, "  %-42s %-12s %-12s %s\n", shortARN(arn), engineSays, awsSays, mark)
		if recordPath != "" {
			if err := appendCheck(recordPath, map[string]string{"case": shortARN(arn),
				"question": "Can this identity make itself administrator?", "referee": "IAM SimulatePrincipalPolicy",
				"aws": awsSays, "engine": engineSays, "verdict": verdict}); err != nil {
				return err
			}
		}
	}

	settled := agree + disagree
	fmt.Fprintf(out, "\n%d principal(s): %d agree, %d disagree, %d unsettled\n",
		len(asked.arns), agree, disagree, len(asked.arns)-settled)
	if disagree == 0 && settled > 0 {
		fmt.Fprintf(out, "The engine and AWS's own policy evaluator returned the same verdict for the %d settled.\n", settled)
	}
	fmt.Fprintln(out, "Nothing was created or changed.")
	printLeftOut(out, asked, got, "")

	var wrong []error
	if disagree > 0 {
		wrong = append(wrong, fmt.Errorf("the engine disagrees with AWS on %d principal(s) - each is a false positive or a miss", disagree))
	}
	if len(claims) == 0 {
		wrong = append(wrong, errors.New("the engine read no principal of this account, so there was nothing to compare"))
	}
	if len(claims) > 0 || got.failed > 0 {
		wrong = append(wrong, got.shortfall(len(asked.arns), settled))
	}
	if n := asked.leftOut(); n > 0 {
		wrong = append(wrong, fmt.Errorf("%d of the account's %d roles were not compared: raise -limit, or -limit 0 for all of them", n, asked.total))
	}
	return errors.Join(wrong...)
}

// engineEscalations reads the engine's escalation claims out of the collected events, keyed
// by principal ARN: which principals it says can reach account-admin, and which it saw at
// all.
//
// The two are separate on purpose. A principal absent from the graph produced no claim,
// and scoring that as "the engine says no" would turn a coverage gap into fake agreement.
//
// `scoped` marks the claims the engine itself qualified as resource-scoped: the
// permission is held only over specific resources, never account-wide. That matters for
// the comparison, because the oracle's unscoped question is account-wide - AWS evaluates
// an unnamed resource as `*` - so a scoped grant answers implicitDeny there. Grading
// that as a disagreement would fail the engine for a question nobody asked it.
//
// `conditional` marks the claims the engine reported unverified because a Deny it cannot
// evaluate might block them (deny_condition_unevaluated). The oracle answers for one
// request context - with an IfExists condition and no MFA key supplied, the Deny applies -
// so its "no" settles only that context, not the claim.
func engineEscalations(events []ontology.Event) map[string]claim {
	claims := map[string]claim{}
	arnByID := map[string]string{}
	for _, ev := range events {
		for _, n := range ev.Nodes {
			if arn, ok := n.Properties[ontology.PropARN].(string); ok && arn != "" {
				arnByID[n.ID] = arn
				c := claims[arn]
				c.collected = true
				claims[arn] = c
			}
		}
	}
	for _, ev := range events {
		for _, e := range ev.Edges {
			if e.Type != ontology.EdgeCanEscalateTo {
				continue
			}
			arn := arnByID[e.From]
			if arn == "" {
				continue
			}
			c := claims[arn]
			c.escalates = true
			// The engine draws one escalation edge per principal, and its qualifiers are the
			// claim's: resource-scoped, or blocked under a condition it cannot evaluate.
			c.scoped, _ = e.Properties["resource_scoped"].(bool)
			c.conditional, _ = e.Properties["deny_condition_unevaluated"].(bool)
			claims[arn] = c
		}
	}
	return claims
}

// claim is what the engine said about one principal.
type claim struct{ collected, escalates, scoped, conditional bool }

const (
	outcomeAgree = iota
	outcomeDisagree
	outcomeUnsettled
)

// grade puts the engine's claim about one principal next to AWS's answer.
func grade(c claim, res redteam.Result) (engineSays, mark string, outcome int) {
	engineSays = verdict(c.escalates)
	switch d := res.Decision; {
	case !c.collected:
		// The engine never saw this principal, so it made no claim to grade. Saying
		// "agree" here would credit the engine for a question it was not asked.
		return "not collected", "unsettled", outcomeUnsettled
	case d == redteam.Inconclusive:
		return engineSays, "unsettled", outcomeUnsettled
	case c.scoped && d == redteam.Denied:
		// The engine qualified this claim as resource-scoped and the oracle asked
		// the account-wide question, so the two are not answering the same thing.
		// Calling it a disagreement would fail the engine for a question nobody
		// asked it; settling it means a run of its own, with -resource <arn>.
		return "scoped", "unsettled (scoped)", outcomeUnsettled
	case c.conditional && d == redteam.Denied:
		// The engine said the escalation holds only when a condition does not, and the
		// oracle evaluated the one request context it was given. Its "no" is the case
		// the engine already named, not a refutation.
		return "conditional", "unsettled (conditional)", outcomeUnsettled
	case c.escalates && d == redteam.Denied && !res.Refutes():
		// The principal's own policies allow it, as far as the engine reads them. What
		// refuses is a policy of the organisation, and nobody says under which condition.
		return engineSays, "unsettled (organisation)", outcomeUnsettled
	case c.escalates == (d == redteam.Allowed):
		return engineSays, "agree", outcomeAgree
	default:
		return engineSays, "DISAGREE", outcomeDisagree
	}
}

func verdict(escalates bool) string {
	if escalates {
		return "ESCALATES"
	}
	return "no privesc"
}

// splitARNs accepts one ARN or a comma-separated list, so a caller can settle a
// handful of principals in a single account collect.
func splitARNs(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// listRoleARNs pages through the account's roles. Read-only and free. It goes on to the last
// page when limit is reached, because a run has to say how many roles it left out.
func listRoleARNs(ctx context.Context, client *iam.Client, limit int) (roleList, error) {
	var l roleList
	p := iam.NewListRolesPaginator(client, &iam.ListRolesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return roleList{}, fmt.Errorf("iam:ListRoles: %w", err)
		}
		for _, r := range page.Roles {
			if r.Arn == nil {
				continue
			}
			// AWS service-linked roles are managed by AWS and not an operator's
			// attack surface to fix, so they only add noise to the report.
			if strings.Contains(*r.Arn, ":role/aws-service-role/") {
				l.serviceLinked++
				continue
			}
			l.total++
			if limit <= 0 || len(l.arns) < limit {
				l.arns = append(l.arns, *r.Arn)
			}
		}
	}
	return l, nil
}

// shortARN trims the account prefix so the output stays readable.
func shortARN(arn string) string {
	if i := strings.Index(arn, ":role/"); i >= 0 {
		return "role/" + arn[i+len(":role/"):]
	}
	if i := strings.Index(arn, ":user/"); i >= 0 {
		return "user/" + arn[i+len(":user/"):]
	}
	return arn
}

// appendCheck adds one check to a lab's rows file, the form scripts/lab-record.py reads.
func appendCheck(path string, check map[string]string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- a path the operator names with -record
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(check)
}

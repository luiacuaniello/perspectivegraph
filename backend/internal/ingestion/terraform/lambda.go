package terraform

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// The Lambda feed, in the shape the lambda collector reads: per function, its execution
// role, its URL and its resource policy - here built from the aws_lambda_permission
// resources the way Lambda builds the policy from AddPermission calls.

type lambdaBundle struct {
	Functions []lambdaFunction `json:"functions"`
	// closed are the functions whose URL the plan destroys, by ARN: there is no other it would
	// not hold.
	closed map[string]bool
	// read are the roles of the functions another configuration defines and this one reads as
	// data sources, by the function's ARN.
	read map[string]string
}

type lambdaFunction struct {
	FunctionName string            `json:"FunctionName"`
	FunctionArn  string            `json:"FunctionArn"`
	Role         string            `json:"Role,omitempty"`
	URL          *functionURL      `json:"Url,omitempty"`
	Policy       any               `json:"Policy,omitempty"`
	Tags         map[string]string `json:"Tags,omitempty"`
	// callers are the APIs and the target groups its policy names as what may call it.
	callers []caller
}

// caller is what a permission lets call a function: the ARN it lets it in with - any API, by a
// pattern, where it names none - or, where that is known only after apply, what the
// configuration builds it from.
type caller struct {
	arn  string
	from *built
}

// built are the texts an expression is built from, as far as the plan holds them, and what else
// may be in it: the same for every instance of its block.
type built struct {
	texts []string
	unshown
	other bool // whether the expression itself names what may be another API's, as one that picks one of two does
}

type functionURL struct {
	AuthType     string `json:"AuthType"`
	FunctionURL  string `json:"FunctionUrl"`
	CreationTime string `json:"CreationTime,omitempty"`
}

func (p *Plan) lambda(v View) (lambdaBundle, []string) {
	b := lambdaBundle{Functions: []lambdaFunction{}, closed: map[string]bool{}, read: map[string]string{}}
	var notes []string
	var fns []*lambdaFunction
	named := map[string][]*lambdaFunction{} // AWS keeps one of a name in each Region
	statements := map[*lambdaFunction][]any{}
	add := func(name, arn string) *lambdaFunction {
		f := &lambdaFunction{FunctionName: name, FunctionArn: arn}
		fns, named[name] = append(fns, f), append(named[name], f)
		return f
	}
	for _, r := range p.Resources(v, "aws_lambda_function") {
		if !r.Managed() {
			continue
		}
		f := add(p.nameOf(v, r), p.arnOf(v, r))
		role, settled := p.Single(v, r, "role")
		f.Role = role
		if !settled || role == "" {
			notes = append(notes, r.Address+": its execution role is known only after apply")
		}
		tags, settled := p.Tags(v, r)
		f.Tags = tags
		if !settled {
			notes = append(notes, r.Address+": its tags are known only after apply")
		}
		// A function the configuration defines has the permissions it defines, and those the
		// provider adds with a URL open to everyone (below).
		statements[f] = []any{}
	}
	for _, r := range p.Resources(v, "aws_lambda_function") {
		// Of one the plan manages too, it says what was so before the plan.
		if arn := unversioned(p.arnOf(v, r)); !r.Managed() && !slices.ContainsFunc(fns, func(f *lambdaFunction) bool { return f.FunctionArn == arn }) {
			b.read[arn], _ = p.Single(v, r, "role") // unsettled: not known, as that of one nothing reads
		}
	}
	// held finds the functions a URL or a permission is for, which it names by name or by ARN,
	// with or without a version. Where neither says the Region, and the configuration holds
	// that name in several, it is read as for each of them, which errs toward reporting.
	held := func(r *Resource, s string) []*lambdaFunction {
		name, region := functionNamed(s)
		region = cmp.Or(region, p.saidRegion(r))
		var out []*lambdaFunction
		for _, f := range named[name] {
			if in := ingestion.RegionFromARN(f.FunctionArn); region == "" || in == "" || in == region {
				out = append(out, f)
			}
		}
		return out
	}
	// on is held, and one the configuration does not hold gets a record of its own.
	on := func(r *Resource, s string) []*lambdaFunction {
		out := held(r, s)
		if len(out) == 0 {
			name, region := functionNamed(s)
			region = cmp.Or(region, p.saidRegion(r))
			arn := unversioned(s)
			if !strings.HasPrefix(s, "arn:") {
				region = cmp.Or(region, p.Region)
				arn = "arn:" + partitionOf(region) + ":lambda:" + region + ":" + p.accountOr() + ":function:" + name
			}
			f := add(name, arn)
			f.Role = b.read[arn]
			out = append(out, f)
		}
		return out
	}
	regranted, from := p.regranted(), map[followKey]*built{}
	for _, r := range p.Resources(v, "aws_lambda_function_url") {
		if !r.Managed() {
			continue
		}
		fn, settled := p.Single(v, r, "function_name")
		name, _ := functionNamed(fn)
		if !settled || name == "" {
			notes = append(notes, r.Address+": the function it opens is known only after apply")
			continue
		}
		if a := p.mayName(v, "aws_lambda_function", "function_name", name); a != "" {
			notes = append(notes, r.Address+": the function it opens may be "+a+", whose name is known only after apply")
		}
		auth, settled := p.Single(v, r, "authorization_type")
		if !settled {
			notes = append(notes, r.Address+": whether it lets anyone in is known only after apply")
		}
		u := &functionURL{AuthType: auth}
		u.FunctionURL, _ = p.Assigned(v, r, "function_url") // shown only, settled or not
		if u.FunctionURL == "" {
			u.FunctionURL = placeholderAddress
		}
		// Only a URL created by this plan has a known creation time - now - and so falls
		// under the rule for URLs created since October 2025. Of an existing one the state
		// records none, and the lambda collector holds it to the older rule.
		created := v == Planned && contains(r.Actions, "create")
		if created {
			t := p.Timestamp
			if t.IsZero() {
				t = time.Now().UTC()
			}
			u.CreationTime = t.Format(time.RFC3339Nano)
		}
		// The provider lets everyone through a URL it creates open to everyone, with both the
		// grants one needs, and grants nothing when one is opened in place: what is open
		// before the plan is taken for created so, unless the plan is what grants it. Of a
		// function the configuration does not hold the policy is elsewhere, and read as
		// letting everyone through but there.
		granted := created || !regranted[name] && p.openURL(Prior, r.Address)
		for _, f := range on(r, fn) {
			// A function can have a URL of its own and one for each alias: one that asks for
			// nothing opens it whatever the others ask, soonest where it needs one grant.
			if f.URL == nil || u.openness() > f.URL.openness() {
				f.URL = u
			}
			switch _, held := statements[f]; {
			case !strings.EqualFold(auth, "NONE"):
			case granted || !held && !regranted[name]:
				statements[f] = append(statements[f], urlGrants(f.FunctionArn)...)
			case !held:
				statements[f] = []any{} // what the plan grants, and no more
			}
		}
	}
	for _, r := range p.Resources(v, "aws_lambda_permission") {
		if !r.Managed() {
			continue
		}
		fn, settled := p.Single(v, r, "function_name")
		name, _ := functionNamed(fn)
		if !settled || name == "" {
			notes = append(notes, r.Address+": the function it opens is known only after apply")
			continue
		}
		if a := p.mayName(v, "aws_lambda_function", "function_name", name); a != "" {
			notes = append(notes, r.Address+": the function it opens may be "+a+", whose name is known only after apply")
		}
		principal, settled := p.Single(v, r, "principal")
		if !settled || principal == "" {
			notes = append(notes, r.Address+": whom it lets in is known only after apply")
			continue
		}
		action, settled := p.Single(v, r, "action")
		if !settled {
			notes = append(notes, r.Address+": what it lets them do is known only after apply")
			continue
		}
		cond := map[string]map[string]any{}
		set := func(op, key, val string) {
			if val == "" {
				return
			}
			if cond[op] == nil {
				cond[op] = map[string]any{}
			}
			cond[op][key] = val
		}
		// A condition only narrows whom the statement lets in: unsettled, the statement reads
		// as having none, which errs toward reporting.
		sourceARN, _ := p.Single(v, r, "source_arn")           // unsettled: no condition
		sourceAccount, _ := p.Single(v, r, "source_account")   // unsettled: no condition
		urlAuth, _ := p.Single(v, r, "function_url_auth_type") // unsettled: no condition
		org, _ := p.Single(v, r, "principal_org_id")           // unsettled: no condition
		via, _, _ := p.Flag(v, r, "invoked_via_function_url")  // unsettled: no condition
		set("ArnLike", "AWS:SourceArn", sourceARN)
		set("StringEquals", "AWS:SourceAccount", sourceAccount)
		set("StringEquals", "lambda:FunctionUrlAuthType", urlAuth)
		set("StringEquals", "aws:PrincipalOrgID", org)
		if via {
			set("Bool", "lambda:InvokedViaFunctionUrl", "true")
		}
		var source *built // where it is known only after apply
		if principal == "apigateway.amazonaws.com" && p.unsettled(r, "source_arn") {
			k := followKey{v: v, module: r.Module, t: referent{typ: r.Type, name: r.Name}}
			if from[k] == nil {
				from[k] = p.builtFrom(v, r, "source_arn")
			}
			source = from[k]
		}
		sid, _ := p.Single(v, r, "statement_id") // shown only, settled or not
		for _, f := range on(r, fn) {
			stmt := map[string]any{
				"Sid":       sid,
				"Effect":    "Allow",
				"Principal": principalOf(principal),
				"Action":    action,
				"Resource":  f.FunctionArn,
			}
			if len(cond) > 0 {
				stmt["Condition"] = cond
			}
			statements[f] = append(statements[f], stmt)
			switch {
			case principal != "apigateway.amazonaws.com" && principal != "elasticloadbalancing.amazonaws.com":
			case strings.HasPrefix(sourceARN, "arn:") && (source == nil || !source.other):
				f.callers = append(f.callers, caller{arn: sourceARN})
			case source != nil: // read as the one part of it that is known, if as anything
				f.callers = append(f.callers, caller{from: source})
			case principal == "apigateway.amazonaws.com" && sourceARN == "": // it names none
				_, in, _ := strings.Cut(f.FunctionArn, ":")
				partition, _, _ := strings.Cut(in, ":")
				f.callers = append(f.callers, caller{arn: "arn:" + partition + ":execute-api:*:" + cmp.Or(sourceAccount, "*") + ":*"})
			}
		}
	}
	if v == Planned {
		for _, r := range p.Resources(Prior, "aws_lambda_function_url") {
			if actions := p.actions[r.Address]; !r.Managed() || !contains(actions, "delete") || contains(actions, "create") {
				continue
			}
			fn, _ := p.Single(Prior, r, "function_name") // settled: the state holds every value
			for _, f := range held(r, fn) {
				b.closed[f.FunctionArn] = f.URL == nil
			}
		}
	}
	for _, f := range fns {
		if st, ok := statements[f]; ok {
			f.Policy = map[string]any{"Version": "2012-10-17", "Statement": st}
		}
		b.Functions = append(b.Functions, *f)
	}
	return b, notes
}

// functionNamed is the name in what a URL, a permission or an integration names a function
// by - its name, its ARN, whole or without the Region, with or without a version or an
// alias - and the Region, where that says it.
func functionNamed(s string) (name, region string) {
	if IsPlaceholder(s) && !strings.HasPrefix(s, "arn:") {
		return s, ""
	}
	parts := strings.Split(s, ":")
	switch {
	case parts[0] == "arn" && len(parts) >= 7:
		if IsPlaceholder(s) { // of a name generated on apply, which holds a colon
			return strings.Join(parts[6:], ":"), parts[3]
		}
		return parts[6], parts[3]
	case len(parts) >= 3 && parts[1] == "function":
		return parts[2], ""
	}
	return parts[0], ""
}

// openness ranks a URL by how little it takes to get through it.
func (u *functionURL) openness() int {
	switch {
	case !strings.EqualFold(u.AuthType, "NONE"):
		return 0
	case u.CreationTime != "":
		return 1 // both grants
	}
	return 2
}

// letsAnyone reports whether a function's policy lets everyone do something through its URL.
func (f lambdaFunction) letsAnyone(action string) bool {
	pol, err := ingestion.ParseResourcePolicy(f.Policy)
	return err == nil && pol.PublicThroughURL("NONE", action)
}

// calledBy are the APIs and the target groups that may call a function, by ARN or pattern.
func (f lambdaFunction) calledBy() []string {
	var out []string
	for _, by := range f.callers {
		if by.arn != "" {
			out = append(out, by.arn)
		}
	}
	return dedupe(out)
}

// openURL reports whether, in a state, the URL at an address lets everyone in.
func (p *Plan) openURL(v View, address string) bool {
	r := p.byAddr[v][address]
	if r == nil {
		return false
	}
	auth, _ := p.Single(v, r, "authorization_type") // unsettled: not known to be
	return strings.EqualFold(auth, "NONE")
}

// regranted are the names of the functions the plan lets everyone call by a permission it
// adds. What such a permission opens was not open before it: of these, a URL there before
// the plan has the grants the configuration writes and no others.
func (p *Plan) regranted() map[string]bool {
	out := map[string]bool{}
	for _, r := range p.Resources(Planned, "aws_lambda_permission") {
		// Unsettled, the permission is noted where it is read.
		if by, _ := p.Single(Planned, r, "principal"); by == "*" && r.Managed() && contains(r.Actions, "create") {
			fn, _ := p.Single(Planned, r, "function_name") // unsettled: as above
			name, _ := functionNamed(fn)
			out[name] = true
		}
	}
	return out
}

// urlGrants are the statements the provider adds to the policy of a function with a URL it
// creates open to everyone.
func urlGrants(arn string) []any {
	return []any{
		map[string]any{"Sid": "FunctionURLAllowPublicAccess", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunctionUrl", "Resource": arn,
			"Condition": map[string]any{"StringEquals": map[string]any{"lambda:FunctionUrlAuthType": "NONE"}}},
		map[string]any{"Sid": "FunctionURLAllowInvokeAction", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction", "Resource": arn,
			"Condition": map[string]any{"Bool": map[string]any{"lambda:InvokedViaFunctionUrl": "true"}}},
	}
}

// principalOf writes a permission's principal the way Lambda writes it into the policy:
// "*" as it is, a service by its domain, an account or role as AWS.
func principalOf(s string) any {
	switch {
	case s == "*":
		return "*"
	case strings.HasSuffix(s, ".amazonaws.com") || strings.HasSuffix(s, ".amazonaws.com.cn"):
		return map[string]any{"Service": s}
	}
	return map[string]any{"AWS": s}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

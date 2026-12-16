package terraform_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The gate's question asked of plans that change something already deployed: the prior
// state carries real identifiers, and the comparison is between the estate as the plan
// finds it and as it would leave it. Each plan is built here in the documented JSON shape,
// one resource at a time, so each case says exactly what changes.

const account = "111122223333"

// res is a resource instance in one state of a plan.
type res struct {
	addr    string
	values  map[string]any
	unknown map[string]any      // planned state only: known after apply
	refs    map[string][]string // the configuration's references, by attribute
	actions []string            // planned state only; default no-op
}

var addrParts = regexp.MustCompile(`^(?:(data)\.)?([a-z0-9_]+)\.([A-Za-z0-9_-]+)(\[.*\])?$`)

func resourceJSON(r res) map[string]any {
	m := addrParts.FindStringSubmatch(r.addr)
	mode := "managed"
	if m[1] == "data" {
		mode = "data"
	}
	out := map[string]any{"address": r.addr, "mode": mode, "type": m[2], "name": m[3], "values": r.values}
	if m[4] != "" {
		var idx any
		_ = json.Unmarshal([]byte(strings.Trim(m[4], "[]")), &idx)
		out["index"] = idx
	}
	return out
}

// planOf writes a plan: the prior state, the planned one, and the configuration's
// references, which the planned resources declare.
func planOf(t *testing.T, prior, planned []res) string {
	t.Helper()
	var pr, pl, changes, cfg []any
	for _, r := range prior {
		pr = append(pr, resourceJSON(r))
	}
	seenCfg := map[string]bool{}
	for _, r := range planned {
		pl = append(pl, resourceJSON(r))
		actions := r.actions
		if actions == nil {
			actions = []string{"no-op"}
		}
		unknown := r.unknown
		if unknown == nil {
			unknown = map[string]any{}
		}
		changes = append(changes, map[string]any{"address": r.addr, "change": map[string]any{"actions": actions, "after_unknown": unknown}})
		m := addrParts.FindStringSubmatch(r.addr)
		base := m[2] + "." + m[3]
		if seenCfg[base] {
			continue
		}
		seenCfg[base] = true
		exprs := map[string]any{}
		for attr, refs := range r.refs {
			exprs[attr] = map[string]any{"references": refs}
		}
		cfg = append(cfg, map[string]any{"address": base, "mode": "managed", "type": m[2], "name": m[3], "expressions": exprs})
	}
	doc := map[string]any{
		"format_version":   "1.2",
		"timestamp":        "2026-10-07T10:00:00Z",
		"planned_values":   map[string]any{"root_module": map[string]any{"resources": pl}},
		"prior_state":      map[string]any{"values": map[string]any{"root_module": map[string]any{"resources": pr}}},
		"resource_changes": changes,
		"configuration":    map[string]any{"provider_config": map[string]any{"aws": map[string]any{"expressions": map[string]any{"region": map[string]any{"constant_value": "eu-north-1"}}}}, "root_module": map[string]any{"resources": cfg}},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// verdict runs the plan through the gate's comparison, with nothing else in the estate:
// what the plan alone says.
func verdict(t *testing.T, plan string) impact.Result {
	t.Helper()
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := impact.Evaluate(context.Background(), impact.Input{Base: graph.Snapshot{}, BaseChange: ch.Before, Change: ch.After,
		Unknown: ch.Unknown, Outside: ch.Outside, Slug: "acme/infra", SHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func routes(r impact.Result) []string {
	var out []string
	for _, p := range r.Blocking {
		var names []string
		for _, n := range p.Nodes {
			names = append(names, n.Name)
		}
		out = append(out, string(p.Change)+": "+strings.Join(names, " -> "))
	}
	return out
}

func has(routes []string, want string) bool {
	for _, r := range routes {
		if r == want {
			return true
		}
	}
	return false
}

// A deployed web tier: an instance with a public address in a subnet routed to an internet
// gateway, holding a role that is account administrator, and a group that lets in nothing
// from the internet. The cases change one thing each.
func webTier(sgIngress []any, subnetRoute string, adminAttached bool) (prior []res) {
	routes := []any{map[string]any{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}
	if subnetRoute != "" {
		routes = append(routes, map[string]any{"cidr_block": "0.0.0.0/0", "gateway_id": subnetRoute})
	}
	prior = []res{
		{addr: "aws_route_table.main", values: map[string]any{"id": "rtb-0a1", "route": routes}},
		{addr: "aws_route_table_association.web", values: map[string]any{"id": "rtbassoc-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1"}},
		{addr: "aws_subnet.web", values: map[string]any{"id": "subnet-0a1", "map_public_ip_on_launch": false}},
		{addr: "aws_security_group.web", values: map[string]any{"id": "sg-0a1", "name": "web", "ingress": sgIngress}},
		{addr: "aws_iam_role.web", values: map[string]any{"name": "web", "path": "/", "arn": "arn:aws:iam::" + account + ":role/web",
			"assume_role_policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`}},
		{addr: "aws_iam_instance_profile.web", values: map[string]any{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}},
		{addr: "aws_instance.web", values: map[string]any{"id": "i-0a1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"},
			"iam_instance_profile": "web", "private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "associate_public_ip_address": true,
			"tags": map[string]any{"Name": "web-1"}}},
	}
	if adminAttached {
		prior = append(prior, res{addr: "aws_iam_role_policy_attachment.admin", values: map[string]any{"id": "web-x", "role": "web",
			"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}})
	}
	return prior
}

func ingress(port int, cidr string) map[string]any {
	return map[string]any{"from_port": port, "to_port": port, "protocol": "tcp", "cidr_blocks": []any{cidr},
		"ipv6_cidr_blocks": []any{}, "security_groups": []any{}, "self": false}
}

// changed returns the prior state as the plan would leave it: the resource at addr
// replaced by its planned values, marked as an update.
func changed(prior []res, addr string, values map[string]any) []res {
	out := make([]res, 0, len(prior))
	for _, r := range prior {
		if r.addr == addr {
			r.values = values
			r.actions = []string{"update"}
		}
		out = append(out, r)
	}
	return out
}

func TestOpeningSSHOnAnAdminInstanceIsBlocked(t *testing.T) {
	closed := []any{ingress(443, "10.0.0.0/8")}
	prior := webTier(closed, "igw-0a1", true)
	open := map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(443, "10.0.0.0/8"), ingress(22, "0.0.0.0/0")}}
	r := verdict(t, planOf(t, prior, changed(prior, "aws_security_group.web", open)))
	if got := routes(r); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("routes = %v, want the route the open SSH port makes", got)
	}
	// The group exists already, and the plan alone cannot say what else uses it: the route
	// it found stands, and the verdict says what it could not see.
	if !r.Analysed || !strings.Contains(r.Incomplete, "outside the plan - security group sg-0a1 is opened to the internet on tcp/22") {
		t.Errorf("analysed=%v incomplete=%q", r.Analysed, r.Incomplete)
	}
}

// The same group change in a subnet with no route to an internet gateway: the security
// group is open and nothing from the internet reaches it. This is the false positive a
// rule that reads security groups alone would raise.
func TestOpeningSSHInAPrivateSubnetIsNot(t *testing.T) {
	closed := []any{ingress(443, "10.0.0.0/8")}
	prior := webTier(closed, "", true)
	open := map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}
	r := verdict(t, planOf(t, prior, changed(prior, "aws_security_group.web", open)))
	if got := routes(r); len(got) != 0 {
		t.Errorf("routes = %v, want none: no internet-gateway route", got)
	}
	if !r.Analysed {
		t.Error("the plan describes the instance; it is analysed")
	}
}

// What the gate does not decide by, known only after apply, leaves a plan that passes as
// it passes: a group's name, a tag that cannot mark a crown jewel - on the route the
// internet already has to an instance and its role. Noted, each would make the gate answer
// UNKNOWN to every plan that names its resources after a variable, and a gate that answers
// UNKNOWN to everything gets turned off. A tag that can mark a crown jewel is another
// matter: known only after apply, it can make what a route reaches one.
func TestAValueTheGateDoesNotDecideByLeavesAPassAlone(t *testing.T) {
	prior := webTier([]any{ingress(443, "0.0.0.0/0")}, "igw-0a1", true)
	if r := verdict(t, planOf(t, prior, prior)); len(r.Blocking) != 0 || r.Incomplete != "" || r.Preexisting == 0 {
		t.Fatalf("the plan as it is: routes %v, incomplete %q, %d there before it - want a pass, past a route there before it",
			routes(r), r.Incomplete, r.Preexisting)
	}
	// unknownIn is the plan with values of the resource at addr known only after apply,
	// written from a variable.
	unknownIn := func(addr string, values, unknown map[string]any) []res {
		out := changed(prior, addr, values)
		for i := range out {
			if out[i].addr == addr {
				out[i].unknown, out[i].refs = unknown, map[string][]string{}
				for attr := range unknown {
					out[i].refs[attr] = []string{"var.from_the_pipeline"}
				}
			}
		}
		return out
	}
	instance := func(tags map[string]any) map[string]any {
		var v map[string]any
		for _, r := range prior {
			if r.addr == "aws_instance.web" {
				v = maps.Clone(r.values)
			}
		}
		v["tags"] = tags
		return v
	}
	for _, c := range []struct {
		what    string
		planned []res
		noted   string // "" where the plan still passes
	}{
		{"the group's name", unknownIn("aws_security_group.web", map[string]any{"id": "sg-0a1", "name": nil, "ingress": []any{ingress(443, "0.0.0.0/0")}},
			map[string]any{"name": true}), ""},
		{"the instance's Name tag", unknownIn("aws_instance.web", instance(map[string]any{}),
			map[string]any{"tags": map[string]any{"Name": true}}), ""},
		{"the instance's data-classification tag", unknownIn("aws_instance.web", instance(map[string]any{"Name": "web-1"}),
			map[string]any{"tags": map[string]any{"data-classification": true}}), "aws_instance.web: its tags are known only after apply"},
	} {
		r := verdict(t, planOf(t, prior, c.planned))
		switch {
		case len(r.Blocking) != 0:
			t.Errorf("%s known only after apply: routes %v", c.what, routes(r))
		case c.noted == "" && r.Incomplete != "":
			t.Errorf("%s known only after apply: incomplete %q, want the plan to pass", c.what, r.Incomplete)
		case c.noted != "" && !strings.Contains(r.Incomplete, c.noted):
			t.Errorf("%s known only after apply: incomplete %q, want %q", c.what, r.Incomplete, c.noted)
		}
	}
}

// Attaching AdministratorAccess to the role of an instance the internet already reaches:
// the route to account administrator is the plan's doing.
func TestAttachingAdministratorToAnExposedRoleIsBlocked(t *testing.T) {
	prior := webTier([]any{ingress(443, "0.0.0.0/0")}, "igw-0a1", false)
	planned := append(append([]res(nil), prior...), res{addr: "aws_iam_role_policy_attachment.admin", actions: []string{"create"},
		values:  map[string]any{"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
		unknown: map[string]any{"id": true}})
	r := verdict(t, planOf(t, prior, planned))
	if got := routes(r); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("routes = %v", got)
	}
}

// A plan that changes nothing: the routes through its resources were there before it.
func TestAPlanThatChangesNothingIsClean(t *testing.T) {
	prior := webTier([]any{ingress(443, "0.0.0.0/0")}, "igw-0a1", true)
	r := verdict(t, planOf(t, prior, prior))
	if got := routes(r); len(got) != 0 {
		t.Errorf("routes = %v, want none", got)
	}
	if r.Preexisting == 0 {
		t.Error("the existing route through the plan's assets is preexisting")
	}
	if !r.Analysed || !r.Reachable {
		t.Errorf("analysed=%v reachable=%v", r.Analysed, r.Reachable)
	}
	// Its groups exist and stay as they were: nothing it changes reaches beyond it.
	if r.Incomplete != "" {
		t.Errorf("incomplete = %q, want nothing: the plan opens nothing", r.Incomplete)
	}
}

// A bucket the plan opens to anyone holds sensitive data: the route is the bucket itself.
// The same plan with the bucket's Block Public Access restricting public policies is not.
func TestABucketPolicyOpenToAnyone(t *testing.T) {
	bucket := res{addr: "aws_s3_bucket.exports", values: map[string]any{"bucket": "acme-exports", "arn": "arn:aws:s3:::acme-exports",
		"tags": map[string]any{"crown-jewel": "true"}}}
	public := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-exports/*"}]}`
	policy := res{addr: "aws_s3_bucket_policy.exports", actions: []string{"create"}, values: map[string]any{"bucket": "acme-exports", "policy": public},
		unknown: map[string]any{"id": true}}
	r := verdict(t, planOf(t, []res{bucket}, []res{bucket, policy}))
	if !r.Analysed || len(r.Blocking) == 0 {
		t.Errorf("a public policy on a sensitive bucket must block: %v", routes(r))
	}

	block := res{addr: "aws_s3_bucket_public_access_block.exports", values: map[string]any{"bucket": "acme-exports",
		"block_public_acls": true, "ignore_public_acls": true, "block_public_policy": true, "restrict_public_buckets": true}}
	r = verdict(t, planOf(t, []res{bucket, block}, []res{bucket, block, policy}))
	if got := routes(r); len(got) != 0 {
		t.Errorf("RestrictPublicBuckets keeps strangers out of a public policy: %v", got)
	}
}

// A policy built from a resource the same plan creates is known only once that resource
// exists. No route found through it is not a clean answer.
func TestAPolicyKnownOnlyAfterApplyLeavesTheVerdictIncomplete(t *testing.T) {
	bucket := res{addr: "aws_s3_bucket.exports", actions: []string{"create"}, values: map[string]any{"bucket": "acme-exports",
		"tags": map[string]any{"crown-jewel": "true"}}, unknown: map[string]any{"arn": true, "id": true}}
	policy := res{addr: "aws_s3_bucket_policy.exports", actions: []string{"create"}, values: map[string]any{},
		unknown: map[string]any{"bucket": true, "policy": true, "id": true},
		refs:    map[string][]string{"bucket": {"aws_s3_bucket.exports.id", "aws_s3_bucket.exports"}, "policy": {"aws_s3_bucket.exports.arn", "aws_s3_bucket.exports"}}}
	r := verdict(t, planOf(t, nil, []res{bucket, policy}))
	if len(r.Blocking) != 0 {
		t.Errorf("routes = %v: the policy is unknown, not public", routes(r))
	}
	if !strings.Contains(r.Incomplete, "acme-exports") {
		t.Errorf("incomplete = %q, want the bucket's policy named", r.Incomplete)
	}
}

// Two policies and two attachments, each a block with count = 2: p[0] reads objects, p[1]
// is administrator, a[0] attaches one to web - the role of web-1, which the internet
// reaches - and a[1] the other to batch. Terraform writes the same plan whether a[i]
// attaches aws_iam_policy.p[count.index] or aws_iam_policy.p[(count.index + 1) % 2]
// (terraform 1.15.8 writes the whole JSON alike but for its timestamp): the references
// ["aws_iam_policy.p", "count.index"], and an ARN known only after apply. Read as the
// instance of its own key, the plan would pass - true of the first, and false of the
// second, where web gets the administrator policy. A reference by count.index or each.key
// names no one instance; while what it attaches is unknown, so is the verdict.
func TestAReferenceByCountIndexNamesNoInstance(t *testing.T) {
	docs := []string{
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
	}
	arn := func(i int) string { return fmt.Sprintf("arn:aws:iam::%s:policy/policy-%d", account, i) }
	prior := append(webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false),
		res{addr: "aws_iam_role.batch", values: map[string]any{"name": "batch", "path": "/", "arn": "arn:aws:iam::" + account + ":role/batch",
			"assume_role_policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`}})
	roles := []string{"web", "batch"}

	// The policies exist already, and what each attachment attaches is known: the plan says
	// which way it is written.
	known := func(shift int) string {
		before := append([]res(nil), prior...)
		for i := range docs {
			before = append(before, res{addr: fmt.Sprintf("aws_iam_policy.p[%d]", i),
				values: map[string]any{"name": fmt.Sprintf("policy-%d", i), "path": "/", "policy": docs[i], "arn": arn(i), "id": arn(i)}})
		}
		after := append([]res(nil), before...)
		for i, role := range roles {
			after = append(after, res{addr: fmt.Sprintf("aws_iam_role_policy_attachment.a[%d]", i), actions: []string{"create"},
				values: map[string]any{"role": role, "policy_arn": arn((i + shift) % 2)}, unknown: map[string]any{"id": true}})
		}
		return planOf(t, before, after)
	}
	if r := verdict(t, known(0)); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("a[i] attaching p[i]: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	exposed := "introduced: web-1 -> web -> account-admin (effective)"
	if got := routes(verdict(t, known(1))); !has(got, exposed) {
		t.Errorf("a[i] attaching p[(i + 1) %% 2]: routes %v, want %q", got, exposed)
	}

	// The policies created by the same plan: either way, the plan Terraform writes.
	after := append([]res(nil), prior...)
	for i, doc := range docs {
		after = append(after, res{addr: fmt.Sprintf("aws_iam_policy.p[%d]", i), actions: []string{"create"},
			values:  map[string]any{"name": fmt.Sprintf("policy-%d", i), "path": "/", "policy": doc},
			unknown: map[string]any{"arn": true, "id": true, "policy_id": true, "attachment_count": true},
			refs:    map[string][]string{"name": {"count.index"}, "policy": {"local.policies", "count.index"}}})
	}
	for i, role := range roles {
		after = append(after, res{addr: fmt.Sprintf("aws_iam_role_policy_attachment.a[%d]", i), actions: []string{"create"},
			values: map[string]any{"role": role}, unknown: map[string]any{"id": true, "policy_arn": true},
			refs: map[string][]string{"policy_arn": {"aws_iam_policy.p", "count.index"}, "role": {"var.roles", "count.index"}}})
	}
	r := verdict(t, planOf(t, prior, after))
	if len(r.Blocking) != 0 {
		t.Errorf("routes %v: what either attachment attaches is unknown", routes(r))
	}
	for _, a := range []string{"aws_iam_role_policy_attachment.a[0]", "aws_iam_role_policy_attachment.a[1]"} {
		if !strings.Contains(r.Incomplete, a+": what it attaches, or to which role, is known only after apply") {
			t.Errorf("incomplete = %q, want %s named: the verdict cannot be clean", r.Incomplete, a)
		}
	}
}

// A function URL opened to anyone, on a function whose role can make itself administrator.
func TestOpeningAFunctionURLIsBlocked(t *testing.T) {
	role := res{addr: "aws_iam_role.fn", values: map[string]any{"name": "fn", "path": "/", "arn": "arn:aws:iam::" + account + ":role/fn",
		"assume_role_policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`}}
	grant := res{addr: "aws_iam_role_policy.fn", values: map[string]any{"name": "deploy", "role": "fn",
		"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"*"}]}`}}
	fn := res{addr: "aws_lambda_function.api", values: map[string]any{"function_name": "orders-api",
		"arn": "arn:aws:lambda:eu-north-1:" + account + ":function:orders-api", "role": "arn:aws:iam::" + account + ":role/fn"}}
	prior := []res{role, grant, fn}
	url := res{addr: "aws_lambda_function_url.api", actions: []string{"create"}, values: map[string]any{"function_name": "orders-api", "authorization_type": "NONE"},
		unknown: map[string]any{"function_url": true}}
	perm := func(name, action string) res {
		return res{addr: "aws_lambda_permission." + name, actions: []string{"create"}, values: map[string]any{"function_name": "orders-api",
			"principal": "*", "action": action, "statement_id": name, "function_url_auth_type": "NONE"}}
	}
	planned := []res{role, grant, fn, url, perm("url", "lambda:InvokeFunctionUrl"), perm("invoke", "lambda:InvokeFunction")}
	r := verdict(t, planOf(t, prior, planned))
	if got := routes(r); !has(got, "introduced: orders-api -> fn -> account-admin (effective)") {
		t.Errorf("routes = %v", got)
	}

	// Without the second grant a URL created now answers 403: Lambda's rule since
	// October 2025, which the lambda collector applies to a URL this plan creates.
	r = verdict(t, planOf(t, prior, planned[:5]))
	if got := routes(r); len(got) != 0 {
		t.Errorf("a new URL with only lambda:InvokeFunctionUrl is closed: %v", got)
	}
}

// The real plans: a whole stack created at once, and one built from a module.
func TestRealPlans(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	r := verdict(t, read("web-create.json"))
	for _, want := range []string{
		"introduced: web-1 -> web-role -> account-admin (effective)",
		"introduced: web-1 -> db-0",
		"introduced: web-1 -> db-1",
	} {
		if !has(routes(r), want) {
			t.Errorf("web plan: missing %q in %v", want, routes(r))
		}
	}
	if !strings.Contains(r.Incomplete, "pg-tf-exports") {
		t.Errorf("web plan: the bucket's policy is known only after apply: %q", r.Incomplete)
	}
	r = verdict(t, read("mod-create.json"))
	if got := routes(r); len(got) != 0 {
		t.Errorf("module plan: its instances are open on IPv6 only and have no IPv6 address: %v", got)
	}
}

// A new instance gets its public address from its subnet, or from an Elastic IP bound to
// it in the same plan. Neither, and the open group reaches nothing.
func TestANewInstanceIsAddressedTheWayAWSWillAddressIt(t *testing.T) {
	base := func(mapPublic bool) []res {
		return []res{
			{addr: "aws_route_table.main", values: map[string]any{"id": "rtb-0a1", "route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}}},
			{addr: "aws_route_table_association.web", values: map[string]any{"id": "a-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1"}},
			{addr: "aws_subnet.web", values: map[string]any{"id": "subnet-0a1", "map_public_ip_on_launch": mapPublic}},
			{addr: "aws_security_group.web", values: map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}},
			{addr: "aws_instance.db", values: map[string]any{"id": "i-0db", "subnet_id": "subnet-0db", "vpc_security_group_ids": []any{"sg-0db"},
				"private_ip": "10.0.9.9", "public_ip": "", "tags": map[string]any{"Name": "db", "crown-jewel": "true"}}},
			{addr: "aws_security_group.db", values: map[string]any{"id": "sg-0db", "name": "db", "ingress": []any{
				map[string]any{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{},
					"security_groups": []any{"sg-0a1"}, "self": false}}}},
		}
	}
	instance := res{addr: "aws_instance.bastion", actions: []string{"create"},
		values:  map[string]any{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}, "tags": map[string]any{"Name": "bastion"}},
		unknown: map[string]any{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true}}
	eip := res{addr: "aws_eip.bastion", actions: []string{"create"}, values: map[string]any{"domain": "vpc"},
		unknown: map[string]any{"id": true, "instance": true, "public_ip": true}, refs: map[string][]string{"instance": {"aws_instance.bastion.id", "aws_instance.bastion"}}}
	want := "introduced: bastion -> db"

	prior := base(true)
	r := verdict(t, planOf(t, prior, append(append([]res(nil), prior...), instance)))
	if got := routes(r); !has(got, want) {
		t.Errorf("a subnet that hands out public addresses: %v", got)
	}
	// The groups and routes it joins are the configuration's, unchanged.
	if r.Incomplete != "" {
		t.Errorf("incomplete = %q, want nothing outside the plan", r.Incomplete)
	}
	prior = base(false)
	if got := routes(verdict(t, planOf(t, prior, append(append([]res(nil), prior...), instance)))); len(got) != 0 {
		t.Errorf("a subnet that hands out none, and no Elastic IP: %v", got)
	}
	if got := routes(verdict(t, planOf(t, prior, append(append([]res(nil), prior...), instance, eip)))); !has(got, want) {
		t.Errorf("an Elastic IP bound to it: %v", got)
	}
	assoc := res{addr: "aws_eip_association.bastion", actions: []string{"create"}, values: map[string]any{"allocation_id": "eipalloc-0a1"},
		unknown: map[string]any{"id": true, "instance_id": true}, refs: map[string][]string{"instance_id": {"aws_instance.bastion.id", "aws_instance.bastion"}}}
	if got := routes(verdict(t, planOf(t, prior, append(append([]res(nil), prior...), instance, assoc)))); !has(got, want) {
		t.Errorf("an Elastic IP associated with it: %v", got)
	}
}

// An Elastic IP bound to an instance's network interface gives it the address one bound to
// the instance does: AWS binds that one to the instance's primary interface, which it
// creates with the instance. aws_eip's network_interface and aws_eip_association's
// network_interface_id were not read, and a plan giving an administrator's instance a
// public address so passed. Each is read, named one by one or by count.index, which
// Terraform writes as the whole resource. One real plan: db-1, in the same subnet and group
// with no Elastic IP, has no address.
func TestAnElasticIPBoundToANetworkInterfaceAddressesItsInstance(t *testing.T) {
	r := verdict(t, realPlan(t, "eip-eni-create.json"))
	for _, name := range []string{"web-1", "api-1", "app-0", "job-0"} {
		if want := "introduced: " + name + " -> web -> account-admin (effective)"; !has(routes(r), want) {
			t.Errorf("missing %q in %v", want, routes(r))
		}
	}
	if len(r.Blocking) != 4 || r.Incomplete != "" {
		t.Errorf("routes %v, incomplete %q: want those four, and nothing known only after apply", routes(r), r.Incomplete)
	}
}

// An instance is reached through each network interface it has, not only the one AWS
// creates with it: one attached to it after - by an aws_network_interface_attachment, or by
// the interface's own attachment block - and one it is launched with, created apart from it
// (network_interface, primary_network_interface), whose subnet and groups it has. An
// Elastic IP bound to one gives the instance a public address, reached through that
// interface's groups. Two real plans. In the first, web-1 and api-1 are in a group that
// lets nothing in, api-1 in a subnet not routed to the internet, and the Elastic IP is on
// an interface in an open group and a routed subnet; app-1 and job-1 are launched with
// theirs; db-1 and ops-1 have such interfaces and no Elastic IP, and no address. In the
// second the interfaces already exist: web-1's and api-1's gain an Elastic IP, and app-1 is
// launched with one, whose address, which it may already have, the plan does not show -
// its open group alone decides.
func TestAnElasticIPOnAnyOfAnInstancesInterfacesAddressesIt(t *testing.T) {
	for _, c := range []struct {
		plan string
		want []string
	}{
		{"eip-eni-secondary-create.json", []string{"web-1", "api-1", "app-1", "job-1"}},
		{"eip-eni-existing.json", []string{"web-1", "api-1", "app-1"}},
	} {
		r := verdict(t, realPlan(t, c.plan))
		for _, name := range c.want {
			if want := "introduced: " + name + " -> web -> account-admin (effective)"; !has(routes(r), want) {
				t.Errorf("%s: missing %q in %v", c.plan, want, routes(r))
			}
		}
		if len(r.Blocking) != len(c.want) || r.Incomplete != "" {
			t.Errorf("%s: routes %v, incomplete %q: want %v, and nothing known only after apply", c.plan, routes(r), r.Incomplete, c.want)
		}
	}
}

// An Elastic IP bound to an interface the plan does not describe is an address it cannot
// place: attached by the plan to web-1, which is in a group that lets nothing in, the groups
// the address is reached through are that interface's; attached to nothing the plan holds,
// it may be any instance's. Each is noted. One real plan.
func TestAnElasticIPOnAnInterfaceOutsideThePlanIsNoted(t *testing.T) {
	r := verdict(t, realPlan(t, "eip-eni-outside-create.json"))
	for _, note := range []string{
		"aws_instance.web: its network interface eni-0aaaaaaaaaaaaaaa1, which an Elastic IP is bound to, is outside the plan",
		"aws_eip.spare: the network interface eni-0bbbbbbbbbbbbbbb2 it is bound to is outside the plan",
	} {
		if !strings.Contains(r.Incomplete, note) {
			t.Errorf("incomplete %q: want %q", r.Incomplete, note)
		}
	}
	if len(r.Blocking) != 0 {
		t.Errorf("routes %v: want none", routes(r))
	}
}

// An instance launched with an interface the plan does not describe has that interface's
// groups, which the plan does not say. Launched by the plan, in the closed group through its
// other interface, it is noted; already running, which the plan leaves as it is, it is
// not, or every plan of the configuration would be.
func TestAnInstanceLaunchedWithAnInterfaceOutsideThePlanIsNoted(t *testing.T) {
	prior := with(closedBase(), eipInterfaceIn("c", "sg-0c1", 0, false, nil))
	ifaces := []any{vals{"device_index": 0, "network_interface_id": "eni-0c0"}, vals{"device_index": 1, "network_interface_id": "eni-0zz0"}}
	launch := creates("aws_instance.w", vals{"iam_instance_profile": "web", "tags": vals{"Name": "w-0"}, "network_interface": ifaces},
		vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
			"vpc_security_group_ids": true, "primary_network_interface_id": true}, nil)
	const note = "aws_instance.w: it is launched with the network interface eni-0zz0, which is outside the plan"
	if r := verdict(t, planOf(t, prior, with(prior, launch))); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, note) {
		t.Errorf("launched: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, note)
	}
	running := exists("aws_instance.w", vals{"id": "i-0w0", "iam_instance_profile": "web", "tags": vals{"Name": "w-0"}, "network_interface": ifaces,
		"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0c1"}, "private_ip": "10.0.1.30", "public_ip": "",
		"associate_public_ip_address": false, "primary_network_interface_id": "eni-0c0"})
	prior = with(prior, running)
	other := creates("aws_security_group.other", vals{"name": "other", "ingress": []any{}}, vals{"id": true, "arn": true}, nil)
	if r := verdict(t, planOf(t, prior, with(prior, other))); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("running, left as it is: routes %v, incomplete %q: want neither", routes(r), r.Incomplete)
	}
}

// An interface the plan reads as a data source is one it describes: the instance its
// attachment names is the one an Elastic IP bound to it addresses, through its groups.
func TestAnElasticIPOnAnInterfaceReadAsADataSourceAddressesItsInstance(t *testing.T) {
	prior := with(eipBase(), eipInstance(0, false),
		exists("data.aws_network_interface.n", vals{"id": "eni-0n0", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0a1"},
			"attachment": []any{vals{"instance_id": "i-0w0", "device_index": 1}}}))
	r := verdict(t, planOf(t, prior, with(prior, eipOnInterface(0, "eni-0n0"))))
	if want := "introduced: w-0 -> web -> account-admin (effective)"; !has(routes(r), want) || r.Incomplete != "" {
		t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, want)
	}
}

// An instance whose interfaces are in subnets apart is in none the plan holds: its groups
// alone decide. Its own subnet counts, though the plan does not say which it is: read as
// the subnet of the interface the Elastic IP is on, which is not routed to the internet, the
// address the instance asks for in its own was lost.
func TestAnInstanceInSubnetsApartIsJudgedByItsGroups(t *testing.T) {
	prior := with(eipBase(),
		exists("aws_subnet.priv", vals{"id": "subnet-0b1", "map_public_ip_on_launch": false}),
		exists("aws_route_table.priv", vals{"id": "rtb-0b1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}}),
		exists("aws_route_table_association.priv", vals{"id": "rtbassoc-2", "subnet_id": "subnet-0b1", "route_table_id": "rtb-0b1"}),
		exists("aws_network_interface.n", vals{"id": "eni-0n0", "subnet_id": "subnet-0b1", "security_groups": []any{"sg-0a1"}}))
	launch := func(subnet any) res {
		v := vals{"vpc_security_group_ids": []any{"sg-0a1"}, "iam_instance_profile": "web", "associate_public_ip_address": true,
			"tags": vals{"Name": "w-0"}}
		u, r := vals{"id": true, "public_ip": true, "private_ip": true, "primary_network_interface_id": true}, refs(nil)
		if subnet != nil {
			v["subnet_id"] = subnet
		} else {
			u["subnet_id"], r = true, refs{"subnet_id": refTo("terraform_data.subnet", "output")}
		}
		return creates("aws_instance.w", v, u, r)
	}
	attach := creates("aws_network_interface_attachment.a", vals{"network_interface_id": "eni-0n0", "device_index": 1},
		vals{"id": true, "instance_id": true}, refs{"instance_id": refTo("aws_instance.w", "id")})
	const want = "introduced: w-0 -> web -> account-admin (effective)"
	for name, subnet := range map[string]any{"its own known only after apply": nil, "its own not routed either": "subnet-0b1"} {
		r := verdict(t, planOf(t, prior, with(prior, launch(subnet), attach, eipOnInterface(0, "eni-0n0"))))
		if got := has(routes(r), want); got != (subnet == nil) {
			t.Errorf("%s: routes %v, incomplete %q", name, routes(r), r.Incomplete)
		}
	}
}

// realPlan is a plan of testdata as Terraform writes it. The ones the tests below read were
// written by Terraform 1.15.8 and the AWS provider 6.68.0, offline, from a configuration and
// a state written for the test, with the provider's own settings - its endpoints and keys -
// cut from the configuration.
func realPlan(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An instance launched in no security group is in its VPC's default one, which the plan
// does not describe: what it lets in is not the plan's to say. Read as in no group, it was
// open to nothing, and a plan launching an administrator in a public subnet passed. Its
// groups are noted; with its group named, the gate judges it. One real plan: the provider
// asks for no group, and AWS picks it.
func TestAnInstanceInNoGroupIsInItsVPCsDefaultOne(t *testing.T) {
	const note = "its security groups are known only after apply"
	r := verdict(t, realPlan(t, "nosg-create.json"))
	if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, "aws_instance.web: "+note) {
		t.Errorf("a real plan launching an instance in no group: routes %v, incomplete %q", routes(r), r.Incomplete)
	}

	prior := webTier([]any{ingress(22, "10.0.0.0/8")}, "igw-0a1", true)
	launch := func(groups any) res {
		values := map[string]any{"subnet_id": "subnet-0a1", "iam_instance_profile": "web", "associate_public_ip_address": true,
			"tags": map[string]any{"Name": "bastion"}}
		unknown := map[string]any{"id": true, "public_ip": true, "private_ip": true, "security_groups": true}
		if groups == nil {
			unknown["vpc_security_group_ids"] = true
		} else {
			values["vpc_security_group_ids"] = groups
		}
		return res{addr: "aws_instance.bastion", actions: []string{"create"}, values: values, unknown: unknown}
	}
	r = verdict(t, planOf(t, prior, with(prior, launch(nil))))
	if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, "aws_instance.bastion: "+note) {
		t.Errorf("no group: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	r = verdict(t, planOf(t, prior, with(prior, launch([]any{"sg-0a1"}))))
	if len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("in web's group, which lets in only the VPC: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// An instance launched in a subnet that gives IPv6 addresses on creation gets one, though
// the plan says nothing of it: the provider asks for none, and AWS gives it one. Read as
// having none, an instance open to the internet on IPv6 alone was reached by nothing. A
// subnet that gives none leaves it so; one whose setting is known only after apply, or that
// the plan does not describe, may give it one. An instance already running keeps the
// addresses it has. One real plan.
func TestANewInstanceTakesAnIPv6AddressFromItsSubnet(t *testing.T) {
	if got := routes(verdict(t, realPlan(t, "ipv6-create.json"))); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("a real plan launching an instance open on IPv6 in a subnet that gives it an address: %v", got)
	}

	ssh6 := map[string]any{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"},
		"security_groups": []any{}, "self": false}
	tier := func(subnet map[string]any, ingress ...any) []res {
		out := []res{
			{addr: "aws_route_table.main", values: map[string]any{"id": "rtb-0a1", "route": []any{
				map[string]any{"cidr_block": "", "ipv6_cidr_block": "::/0", "gateway_id": "igw-0a1"}}}},
			{addr: "aws_route_table_association.web", values: map[string]any{"id": "rtbassoc-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1"}},
			{addr: "aws_security_group.web", values: map[string]any{"id": "sg-0a1", "name": "web", "ingress": ingress}},
			roleRes("aws_iam_role.web", "web", ec2Trust),
			adminAttach("aws_iam_role_policy_attachment.admin", "web"),
			exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
		}
		if subnet != nil {
			out = append(out, res{addr: "aws_subnet.web", values: subnet})
		}
		return out
	}
	bastion := res{addr: "aws_instance.bastion", actions: []string{"create"}, values: map[string]any{"subnet_id": "subnet-0a1",
		"vpc_security_group_ids": []any{"sg-0a1"}, "iam_instance_profile": "web", "associate_public_ip_address": false,
		"tags": map[string]any{"Name": "bastion"}},
		unknown: map[string]any{"id": true, "public_ip": true, "private_ip": true, "ipv6_addresses": true, "ipv6_address_count": true}}
	const route = "introduced: bastion -> web -> account-admin (effective)"
	gives := func(on any) map[string]any {
		return map[string]any{"id": "subnet-0a1", "map_public_ip_on_launch": false, "assign_ipv6_address_on_creation": on}
	}
	for _, c := range []struct {
		what   string
		prior  []res
		subnet *res // the subnet as planned; as it was where nil
		reach  bool
	}{
		{"a subnet that gives one", tier(gives(true), ssh6), nil, true},
		{"a subnet that gives none", tier(gives(false), ssh6), nil, false},
		{"a subnet whose setting is known only after apply", tier(gives(false), ssh6), &res{addr: "aws_subnet.web", actions: []string{"update"},
			values: map[string]any{"id": "subnet-0a1", "map_public_ip_on_launch": false}, unknown: map[string]any{"assign_ipv6_address_on_creation": true},
			refs: map[string][]string{"assign_ipv6_address_on_creation": {"var.ipv6"}}}, true},
		{"a subnet the plan does not describe", tier(nil, ssh6), nil, true},
	} {
		planned := with(c.prior, bastion)
		if c.subnet != nil {
			planned = replace(planned, *c.subnet)
		}
		if got := routes(verdict(t, planOf(t, c.prior, planned))); has(got, route) != c.reach {
			t.Errorf("%s: routes %v, want %q: %v", c.what, got, route, c.reach)
		}
	}

	// web-1 runs in the subnet with no IPv6 address: opening its group on IPv6 reaches nothing.
	running := exists("aws_instance.web", vals{"id": "i-0a1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"},
		"iam_instance_profile": "web", "private_ip": "10.0.1.10", "public_ip": "", "associate_public_ip_address": false,
		"ipv6_addresses": []any{}, "ipv6_address_count": 0, "tags": vals{"Name": "web-1"}})
	prior := with(tier(gives(true)), running)
	planned := changed(prior, "aws_security_group.web", map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ssh6}})
	if got := routes(verdict(t, planOf(t, prior, planned))); len(got) != 0 {
		t.Errorf("an instance running with no IPv6 address: %v", got)
	}
}

// A crown-jewel tag the provider adds to every resource (default_tags) marks the bucket as
// one set on it does: the plan holds it in tags_all. Read from tags alone, a public bucket
// tagged so passed. One real plan, its provider an alias.
func TestADefaultTagMarksACrownJewel(t *testing.T) {
	r := verdict(t, realPlan(t, "default-tags.json"))
	if !has(routes(r), "introduced: acme-exports") || r.Incomplete != "" {
		t.Errorf("a public bucket its provider tags restricted: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// The tags a provider adds, written from a value known only after apply - an attribute of a
// resource the same plan creates - are the provider's to know only on apply: it plans
// tags_all known only after apply whole, and merges them then. The plan writes them as
// their references alone, the constants beside them left out, so a crown-jewel tag among
// them cannot be read; read as none where the resource's own tags were all known, a public
// bucket the provider tags restricted passed. Its tags are noted, and so are those of a
// bucket whose provider is configured in a module, from the module's variable. A provider
// that writes them from the root module's variables knows them while planning, and merges
// any it adds there: an untagged bucket's tags_all known only after apply whole says it adds
// none. One real plan; Terraform applies it, each bucket created with its provider's tags.
func TestADefaultTagKnownOnlyOnApplyIsNoted(t *testing.T) {
	r := verdict(t, realPlan(t, "default-tags-unknown.json"))
	for _, want := range []string{"aws_s3_bucket.exports: its tags are known only after apply",
		"module.archive.aws_s3_bucket.this: its tags are known only after apply"} {
		if !strings.Contains(r.Incomplete, want) {
			t.Errorf("incomplete = %q, want %q", r.Incomplete, want)
		}
	}
	if len(r.Blocking) != 0 || strings.Contains(r.Incomplete, "aws_s3_bucket.reports") {
		t.Errorf("its provider's tags written from a variable that holds none: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// A bucket ACL that sets no canned ACL writes its grants in its access control policy: one
// that lets everyone (AllUsers) or any AWS account (AuthenticatedUsers) read opens the
// bucket as a public policy does, and so does the canned authenticated-read. Neither was
// read, and a plan opening a sensitive bucket so passed. Grants known only after apply are
// noted: written in a dynamic block, the plan leaves them out. Real plans.
func TestABucketACLGrantOpensTheBucket(t *testing.T) {
	r := verdict(t, realPlan(t, "acl-create.json"))
	for _, want := range []string{"introduced: acme-exports", "introduced: acme-reports"} {
		if !has(routes(r), want) {
			t.Errorf("grants to AllUsers, and the canned authenticated-read: missing %q in %v", want, routes(r))
		}
	}
	if r.Incomplete != "" {
		t.Errorf("incomplete = %q, want nothing: only what the provider fills in a grant is known only after apply", r.Incomplete)
	}
	r = verdict(t, realPlan(t, "acl-dynamic-update.json"))
	if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, "aws_s3_bucket_acl.exports: the grants it sets are known only after apply") {
		t.Errorf("grants written in a dynamic block whose for_each is known only after apply: routes %v, incomplete %q", routes(r), r.Incomplete)
	}

	bucket := res{addr: "aws_s3_bucket.exports", values: map[string]any{"bucket": "acme-exports", "arn": "arn:aws:s3:::acme-exports",
		"tags": map[string]any{"crown-jewel": "true"}}}
	acl := func(grantee map[string]any, permission any, unknown map[string]any, r map[string][]string) res {
		g := map[string]any{"grantee": []any{grantee}}
		if permission != nil {
			g["permission"] = permission
		}
		return res{addr: "aws_s3_bucket_acl.exports", actions: []string{"create"}, values: map[string]any{"bucket": "acme-exports", "acl": nil,
			"access_control_policy": []any{map[string]any{"grant": []any{g}, "owner": []any{map[string]any{"id": "0123"}}}}},
			unknown: unknown, refs: r}
	}
	everyone := map[string]any{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}
	for _, c := range []struct {
		what  string
		acl   res
		route bool
		note  string
	}{
		{"read by everyone", acl(everyone, "READ", map[string]any{"id": true}, nil), true, ""},
		{"read by any AWS account", acl(map[string]any{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}, "FULL_CONTROL",
			map[string]any{"id": true}, nil), true, ""},
		{"read by its owner", acl(map[string]any{"type": "CanonicalUser", "id": "0123"}, "FULL_CONTROL", map[string]any{"id": true}, nil), false, ""},
		{"to everyone, with a permission known only after apply", acl(everyone, nil,
			map[string]any{"id": true, "access_control_policy": []any{map[string]any{"grant": []any{map[string]any{"permission": true}}}}},
			map[string][]string{"access_control_policy": {"var.permission"}}), true, ""},
		{"to a grantee known only after apply", acl(map[string]any{"type": "Group"}, "READ",
			map[string]any{"id": true, "access_control_policy": []any{map[string]any{"grant": []any{map[string]any{"grantee": []any{map[string]any{"uri": true}}}}}}},
			map[string][]string{"access_control_policy": {"var.group"}}), false, "aws_s3_bucket_acl.exports: a grant it sets is known only after apply"},
	} {
		r := verdict(t, planOf(t, []res{bucket}, []res{bucket, c.acl}))
		if has(routes(r), "introduced: acme-exports") != c.route || !strings.Contains(r.Incomplete, c.note) || (c.note == "" && r.Incomplete != "") {
			t.Errorf("%s: routes %v, incomplete %q - want a route %v, noted %q", c.what, routes(r), r.Incomplete, c.route, c.note)
		}
	}
}

// A route table written with its routes as one expression: each route's target is the
// reference of the right type - the default route the internet gateway, the other the
// peering connection - not every reference the expression holds.
func TestEachRouteTakesTheTargetOfItsType(t *testing.T) {
	routeTable := res{addr: "aws_route_table.public", actions: []string{"create"},
		values: map[string]any{"route": []any{
			map[string]any{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "", "vpc_peering_connection_id": ""},
			map[string]any{"cidr_block": "10.9.0.0/16", "gateway_id": "", "nat_gateway_id": ""},
		}},
		unknown: map[string]any{"id": true, "route": []any{map[string]any{"gateway_id": true}, map[string]any{"vpc_peering_connection_id": true}}},
		refs:    map[string][]string{"route": {"aws_internet_gateway.gw.id", "aws_internet_gateway.gw", "aws_vpc_peering_connection.partner.id", "aws_vpc_peering_connection.partner"}},
	}
	planned := []res{
		{addr: "aws_internet_gateway.gw", actions: []string{"create"}, values: map[string]any{}, unknown: map[string]any{"id": true}},
		{addr: "aws_vpc_peering_connection.partner", actions: []string{"create"}, values: map[string]any{}, unknown: map[string]any{"id": true}},
		routeTable,
		{addr: "aws_route_table_association.web", values: map[string]any{"id": "a-1", "subnet_id": "subnet-0a1"},
			unknown: map[string]any{"route_table_id": true}, actions: []string{"create"},
			refs: map[string][]string{"route_table_id": {"aws_route_table.public.id", "aws_route_table.public"}}},
		{addr: "aws_subnet.web", values: map[string]any{"id": "subnet-0a1", "map_public_ip_on_launch": true}},
		{addr: "aws_security_group.web", values: map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}},
		{addr: "aws_instance.web", values: map[string]any{"id": "i-0a1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"},
			"iam_instance_profile": "web", "tags": map[string]any{"Name": "web-1"}},
			unknown: map[string]any{"public_ip": true, "private_ip": true}},
		{addr: "aws_iam_instance_profile.web", values: map[string]any{"name": "web", "role": "web"}},
		{addr: "aws_iam_role.web", values: map[string]any{"name": "web", "path": "/", "arn": "arn:aws:iam::" + account + ":role/web",
			"assume_role_policy": `{"Statement":[]}`}},
		{addr: "aws_iam_role_policy_attachment.admin", values: map[string]any{"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}},
	}
	if got := routes(verdict(t, planOf(t, nil, planned))); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("routes = %v: the default route goes to the internet gateway", got)
	}
}

// verdictOn runs the plan against an estate, as the server and a live local run do.
func verdictOn(t *testing.T, plan string, estate graph.Snapshot) impact.Result {
	t.Helper()
	ch, err := terraform.New().ParseChange(strings.NewReader(plan),
		ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", EstateKnown: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := impact.Evaluate(context.Background(), impact.Input{Base: estate, BaseChange: ch.Before, Change: ch.After,
		Unknown: ch.Unknown, Outside: ch.Outside, Slug: "acme/infra", SHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// An instance in a subnet the configuration does not describe: the plan cannot see its
// routing, and on its own judges it by its security groups - open, so exposed, erring
// toward reporting. The account knows better: the subnet has no route to an internet
// gateway. When the plan does not touch the instance's exposure, the estate's verdict
// stands, and a change behind it - an administrator policy on its role - opens nothing.
func TestTheEstateDecidesAnExposureThePlanDoesNotTouch(t *testing.T) {
	prior := []res{
		{addr: "aws_security_group.web", values: map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}},
		{addr: "aws_iam_role.web", values: map[string]any{"name": "web", "path": "/", "arn": "arn:aws:iam::" + account + ":role/web",
			"assume_role_policy": `{"Statement":[]}`}},
		{addr: "aws_iam_instance_profile.web", values: map[string]any{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}},
		{addr: "aws_instance.web", values: map[string]any{"id": "i-0a1", "subnet_id": "subnet-elsewhere", "vpc_security_group_ids": []any{"sg-0a1"},
			"iam_instance_profile": "web", "private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "tags": map[string]any{"Name": "web-1"}}},
	}
	planned := append(append([]res(nil), prior...), res{addr: "aws_iam_role_policy_attachment.admin", actions: []string{"create"},
		values: map[string]any{"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}})
	plan := planOf(t, prior, planned)

	// On its own the plan reports the route: an open group, and nothing said otherwise.
	if got := routes(verdict(t, plan)); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("plan alone: %v", got)
	}
	// Against the account, which read the instance as unreachable, it does not.
	vm := ontology.ScopedID(ontology.LabelVirtualMachine, account, "i-0a1")
	estate := graph.Snapshot{Nodes: []ontology.Node{{ID: vm, Label: ontology.LabelVirtualMachine, Name: "web-1",
		Properties: map[string]any{ontology.PropNetworkExposed: false, "net_reachability": "SG-open but in a private subnet (no internet-gateway route)"}}}}
	if got := routes(verdictOn(t, plan, estate)); len(got) != 0 {
		t.Errorf("against the estate: %v, want none - the account says the instance is unreachable", got)
	}

	// A plan that changes the instance's exposure is still judged on what it says.
	opened := changed(planned, "aws_security_group.web", map[string]any{"id": "sg-0a1", "name": "web",
		"ingress": []any{ingress(22, "0.0.0.0/0"), ingress(3389, "0.0.0.0/0")}})
	if got := routes(verdictOn(t, planOf(t, prior, opened), estate)); !has(got, "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("a plan that opens more ports: %v", got)
	}
}

// A function the configuration does not manage, which the plan only adds a permission to:
// its record holds only the plan's statement, so it can say the function is open, never
// that it is closed. The estate knows its URL answers anyone.
func TestAPartialRecordNeverClosesWhatTheEstateSaysIsOpen(t *testing.T) {
	fnARN := "arn:aws:lambda:eu-north-1:" + account + ":function:orders-api"
	role := res{addr: "aws_iam_role.fn", values: map[string]any{"name": "fn", "path": "/", "arn": "arn:aws:iam::" + account + ":role/fn",
		"assume_role_policy": `{"Statement":[]}`}}
	prior := []res{role}
	planned := []res{role,
		{addr: "aws_lambda_permission.events", actions: []string{"create"}, values: map[string]any{"function_name": "orders-api",
			"principal": "events.amazonaws.com", "action": "lambda:InvokeFunction", "statement_id": "events"}},
		{addr: "aws_iam_role_policy_attachment.admin", actions: []string{"create"},
			values: map[string]any{"role": "fn", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}},
	}
	fn := ontology.NewID(ontology.LabelFunction, fnARN)
	roleID := ontology.NewID(ontology.LabelIAMRole, "arn:aws:iam::"+account+":role/fn")
	estate := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: fn, Label: ontology.LabelFunction, Name: "orders-api", Properties: map[string]any{ontology.PropNetworkExposed: true,
				ontology.PropInternetExposed: true, "exposure": "function URL without authentication"}},
			{ID: roleID, Label: ontology.LabelIAMRole, Name: "fn", Properties: map[string]any{ontology.PropARN: "arn:aws:iam::" + account + ":role/fn"}},
		},
		Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: fn, To: roleID, ExploitProbability: 0.9}},
	}
	if got := routes(verdictOn(t, planOf(t, prior, planned), estate)); !has(got, "introduced: orders-api -> fn -> account-admin (effective)") {
		t.Errorf("routes = %v: the function stays open, as the estate says", got)
	}
}

// A list partly known - a group named by its id beside one the plan creates - keeps the
// one it has and gains the other.
func TestAPartlyKnownListKeepsWhatItHas(t *testing.T) {
	sg := res{addr: "aws_security_group.new", actions: []string{"create"}, values: map[string]any{"name": "new", "ingress": []any{ingress(22, "0.0.0.0/0")}},
		unknown: map[string]any{"id": true}}
	inst := res{addr: "aws_instance.web", values: map[string]any{"id": "i-0a1", "vpc_security_group_ids": []any{nil, "sg-existing"},
		"private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "tags": map[string]any{"Name": "web-1"}},
		unknown: map[string]any{"vpc_security_group_ids": []any{true, false}}, actions: []string{"update"},
		refs: map[string][]string{"vpc_security_group_ids": {"aws_security_group.new.id", "aws_security_group.new"}}}
	ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, nil, []res{sg, inst})), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var exposed bool
	for _, ev := range ch.After {
		for _, n := range ev.Nodes {
			if n.Name == "web-1" {
				exposed, _ = n.Properties[ontology.PropNetworkExposed].(bool)
			}
		}
	}
	if !exposed {
		t.Error("web-1 joins the new group, which is open: the known group must not hide it, nor it the known one")
	}
}

// A subnet with no route table of its own uses its VPC's main one. A VPC the plan creates
// gets AWS's, which routes only inside it: the instance with a public address and an open
// group in it is reached by nothing. The same plan adopting that main table and giving it
// a route to the internet gateway opens the instance, and the policy attached to its role
// - through aws_iam_policy_attachment, which names roles by the list - makes it a route to
// account administrator. Both are real plans.
func TestTheMainRouteTableDecidesAnUnassociatedSubnet(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := routes(verdict(t, read("mainrt-private.json"))); len(got) != 0 {
		t.Errorf("a new VPC's own main table routes nowhere: %v", got)
	}
	if got := routes(verdict(t, read("mainrt-igw.json"))); !has(got, "introduced: app-1 -> app -> account-admin (effective)") {
		t.Errorf("the adopted main table routes to the internet gateway: %v", got)
	}
}

// A role holds the inline policies the plan holds it to, whether the configuration shows
// them or not: written as they are, in a dynamic block - which the plan's configuration
// leaves out - or put on the role otherwise and reflected in the attribute. An empty block
// holds none, and a policy whose text is known only after apply is noted.
func TestARoleHoldsTheInlinePoliciesThePlanHolds(t *testing.T) {
	const route = "introduced: web-1 -> web -> account-admin (effective)"
	role := func(inline ...any) map[string]any {
		return map[string]any{"name": "web", "path": "/", "arn": "arn:aws:iam::" + account + ":role/web",
			"assume_role_policy": ec2Trust, "inline_policy": inline}
	}
	admin := map[string]any{"name": "admin", "policy": adminDoc}
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
	added := planOf(t, prior, changed(prior, "aws_iam_role.web", role(admin)))

	shown := newWorld(t, parsePlan(t, added))
	shown.config("aws_iam_role.web")["expressions"].(map[string]any)["inline_policy"] = []any{map[string]any{
		"name": map[string]any{"constant_value": "admin"}, "policy": map[string]any{"constant_value": adminDoc}}}
	for what, plan := range map[string]string{"written as it is": shown.plan(), "in a dynamic block": added} {
		if r := verdict(t, plan); !has(routes(r), route) || r.Incomplete != "" {
			t.Errorf("an admin inline policy added %s: routes %v, incomplete %q - want %q", what, routes(r), r.Incomplete, route)
		}
	}

	// Put on the role by hand, before: the plan opens the instance to it.
	closed := webTier([]any{ingress(22, "10.0.0.0/8")}, "igw-0a1", false)
	for i := range closed {
		if closed[i].addr == "aws_iam_role.web" {
			closed[i].values = role(admin)
		}
	}
	opened := changed(closed, "aws_security_group.web", map[string]any{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}})
	if r := verdict(t, planOf(t, closed, opened)); !has(routes(r), route) {
		t.Errorf("an admin inline policy put on the role by hand: routes %v - want %q", routes(r), route)
	}

	// inline_policy {}: none, and nothing to note.
	empty := map[string]any{"name": "", "policy": ""}
	if r := verdict(t, planOf(t, prior, changed(prior, "aws_iam_role.web", role(empty)))); len(r.Blocking) != 0 || strings.Contains(r.Incomplete, "inline") {
		t.Errorf("an empty inline policy block: routes %v, incomplete %q - want none, and no note", routes(r), r.Incomplete)
	}

	// In a dynamic block, its text known only after apply.
	later := changed(prior, "aws_iam_role.web", role(map[string]any{"name": "admin"}))
	for i := range later {
		if later[i].addr == "aws_iam_role.web" {
			later[i].unknown = map[string]any{"inline_policy": []any{map[string]any{"policy": true}}}
		}
	}
	r := verdict(t, planOf(t, prior, later))
	if !strings.Contains(r.Incomplete, "aws_iam_role.web: an inline policy is known only after apply") || (r.Analysed && len(r.Blocking) == 0 && r.Incomplete == "") {
		t.Errorf("an inline policy of a dynamic block, its text known only after apply: routes %v, incomplete %q - want it noted", routes(r), r.Incomplete)
	}
}

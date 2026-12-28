package terraform_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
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
// references, which the planned resources declare. What the planned state leaves out is
// destroyed, and the plan says so, as Terraform does.
func planOf(t *testing.T, prior, planned []res) string {
	t.Helper()
	var pr, pl, changes, cfg []any
	kept := map[string]bool{}
	for _, r := range planned {
		kept[r.addr] = true
	}
	for _, r := range prior {
		pr = append(pr, resourceJSON(r))
		if !kept[r.addr] && !strings.Contains("."+r.addr, ".data.") {
			changes = append(changes, map[string]any{"address": r.addr, "change": map[string]any{"actions": []string{"delete"}, "after_unknown": map[string]any{}}})
		}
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
	return judged(t, graph.Snapshot{}, ch)
}

// judged compares what the changes of a run say with the estate, as the server and the command
// do.
func judged(t *testing.T, estate graph.Snapshot, changes ...ingestion.Change) impact.Result {
	t.Helper()
	in := impact.Input{Base: estate, Slug: "acme/infra", SHA: "c0ffee"}
	in.Take(changes...)
	r, err := impact.Evaluate(context.Background(), in)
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

// A store that only its name makes sensitive blocks no plan where its owner's tags say no: the
// tags in the plan, or, for a store the plan opens and does not hold, the estate's record of
// them, which the plan does not take back.
func TestAGuessFromTheNameYieldsToTheOwnersTags(t *testing.T) {
	policy := creates("aws_s3_bucket_policy.logos", vals{"bucket": "customer-logos",
		"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::customer-logos/*"}]}`},
		vals{"id": true}, nil)
	for _, c := range []struct {
		tags  vals
		route bool
	}{
		{vals{}, true},
		{vals{"crown-jewel": "false"}, false},
		{vals{"data-classification": "public"}, false},
		{vals{"classification": "internal"}, true},
		{vals{"crown-jewel": "false", "data": "pii"}, true},
	} {
		bucket := creates("aws_s3_bucket.logos", vals{"bucket": "customer-logos", "tags": c.tags}, vals{"arn": true, "id": true}, nil)
		if r := verdict(t, planOf(t, nil, []res{bucket, policy})); (len(r.Blocking) != 0) != c.route || r.Incomplete != "" {
			t.Errorf("a public bucket tagged %v: routes %v, incomplete %q, want a route %v", c.tags, routes(r), r.Incomplete, c.route)
		}
	}

	ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, nil, []res{policy})), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []bool{false, true} {
		estate := graph.Snapshot{Nodes: []ontology.Node{{ID: ontology.NewID(ontology.LabelBucket, "customer-logos"), Label: ontology.LabelBucket, Name: "customer-logos",
			Properties: map[string]any{ontology.PropNetworkExposed: false, ontology.PropCrownJewel: true,
				ontology.PropCrownJewelBasis: "inferred:customer", ontology.PropTaggedNotSensitive: denied}}}}
		if r := judged(t, estate, ch); (len(r.Blocking) != 0) == denied {
			t.Errorf("a bucket of the estate its owner calls not sensitive (%v), opened to anyone: routes %v", denied, routes(r))
		}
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

	// The provider lets everyone through a URL it creates open to everyone, with both the
	// grants Lambda wants since October 2025: the URL opens the function by itself.
	r = verdict(t, planOf(t, prior, planned[:4]))
	if got := routes(r); !has(got, "introduced: orders-api -> fn -> account-admin (effective)") {
		t.Errorf("a new URL open to everyone, with no permission of the configuration: routes %v", got)
	}
	// One that asks for a signature opens nothing, whatever a permission says of a URL that
	// asks for none.
	url.values = map[string]any{"function_name": "orders-api", "authorization_type": "AWS_IAM"}
	r = verdict(t, planOf(t, prior, []res{role, grant, fn, url, perm("url", "lambda:InvokeFunctionUrl")}))
	if len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("a new URL that asks for a signature: routes %v, incomplete %q", routes(r), r.Incomplete)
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
// launched with one, and its open group alone decides.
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

// A security group added to a network interface apart from it, by an
// aws_network_interface_sg_attachment, is the interface's as one written on it is; and an
// IPv6 address of any interface attached to an instance gives the instance an address,
// reached through that interface's groups, as an Elastic IP bound to it does. Two real
// plans, every instance in a group that lets nothing in. In the first everything exists:
// web-1's and api-1's own interfaces, which an Elastic IP is bound to, gain a group open to
// SSH - api-1 in its VPC's default group, which the plan does not hold, and so notes - and so does
// app-1's second interface, which has an Elastic IP of its own; v6-1's second interface,
// which has an IPv6 address, joins a group open to SSH on IPv6. db-1's second interface
// gains the open group with no address the plan shows - one bound to it outside the plan
// would lead to db-1, and so notes - nov6-1's joins the IPv6 one with none, and ops-1's
// own interface had the open group already: none of them is reached anew. In the
// second the plan creates everything: web-1's, api-1's and app-1's second interfaces have
// an IPv6 address - asked for by a count, attached by an aws_network_interface_attachment
// or by the interface's own block, or given by its subnet on creation - and so does the one
// job-1 is launched with; dev-1, which has a public address, has the open group added to its
// own interface. db-1 is launched with an interface that has none, in a subnet that gives
// none, and ops-1's second interface has none.
func TestAnInstanceHasItsInterfacesGroupsAndIPv6Addresses(t *testing.T) {
	for _, c := range []struct {
		plan, incomplete string
		want             []string
	}{
		{"eni-sg-v6-existing.json", "outside the plan - aws_instance.api: its security group sg-0d0d0d0d0d0d0d0d0 has rules the configuration does not hold; " +
			"aws_network_interface.db_sec: it was there before the plan, which does not show an address bound to it outside the plan, such as an Elastic IP, so where such an address leads through aws_instance.db is not known",
			[]string{"web-1", "api-1", "app-1", "v6-1"}},
		{"eni-sg-v6-create.json", "", []string{"web-1", "api-1", "app-1", "job-1", "dev-1"}},
	} {
		r := verdict(t, realPlan(t, c.plan))
		for _, name := range c.want {
			if want := "introduced: " + name + " -> web -> account-admin (effective)"; !has(routes(r), want) {
				t.Errorf("%s: missing %q in %v", c.plan, want, routes(r))
			}
		}
		if len(r.Blocking) != len(c.want) || r.Incomplete != c.incomplete {
			t.Errorf("%s: routes %v, incomplete %q: want %v, and %q", c.plan, routes(r), r.Incomplete, c.want, c.incomplete)
		}
	}
}

// An interface the plan does not describe, which it attaches to an instance or adds a group
// to, holds what the plan cannot say: attached to web-1, the addresses it gives web-1 and
// the groups they are reached through; given a group and attached to nothing the plan
// holds, the instance whose it is. Each is noted. One real plan. Already in the account,
// which the plan leaves as it is, neither is noted, or every plan of the configuration
// would be.
func TestAnInterfaceOutsideThePlanAttachedOrGivenAGroupIsNoted(t *testing.T) {
	r := verdict(t, realPlan(t, "eni-sg-v6-outside.json"))
	for _, note := range []string{
		"aws_instance.web: its network interface eni-0ccccccccccccccc3 is outside the plan",
		"aws_network_interface_sg_attachment.spare: the network interface eni-0ddddddddddddddd4 it adds a security group to is outside the plan",
	} {
		if !strings.Contains(r.Incomplete, note) {
			t.Errorf("incomplete %q: want %q", r.Incomplete, note)
		}
	}
	if len(r.Blocking) != 0 {
		t.Errorf("routes %v: want none", routes(r))
	}

	prior := with(closedBase(), closedInstance(0, false),
		exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-0a1", "instance_id": "i-0w0", "network_interface_id": "eni-0zz0", "device_index": 1}),
		exists("aws_network_interface_sg_attachment.g", vals{"id": "sg-0a1_eni-0zz1", "security_group_id": "sg-0a1", "network_interface_id": "eni-0zz1"}))
	other := creates("aws_security_group.other", vals{"name": "other", "ingress": []any{}}, vals{"id": true, "arn": true}, nil)
	if r := verdict(t, planOf(t, prior, with(prior, other))); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("already in the account, left as it is: routes %v, incomplete %q: want neither", routes(r), r.Incomplete)
	}
}

// A group added to an interface that gives its instance no address opens nothing on the
// instance, which the internet reaches through the groups of the interface its address is
// on - where the plan can tell it gives none. One there before the plan may carry an address
// bound to it outside the plan, an Elastic IP, which the resource does not show and a data
// source read while planning does: without one, where such an address leads is not known
// (outside). And attached by an attachment the plan does not settle, such an interface is
// an instance's that cannot be told, which other instances reach through its groups.
func TestAGroupOnAnInterfaceWithNoAddressOpensNothing(t *testing.T) {
	interfaces := []res{eipInterfaceIn("c", "sg-0c1", 0, false, nil), eipInterfaceIn("c", "sg-0c1", 1, false, nil)}
	group := func(i int) res {
		return creates(fmt.Sprintf("aws_network_interface_sg_attachment.g[%d]", i),
			vals{"security_group_id": "sg-0a1", "network_interface_id": fmt.Sprintf("eni-0c%d", i)}, vals{"id": true}, nil)
	}
	shown := func(i int) res {
		return exists(fmt.Sprintf("data.aws_network_interface.c[%d]", i), vals{"id": fmt.Sprintf("eni-0c%d", i), "subnet_id": "subnet-0a1",
			"security_groups": []any{"sg-0c1"}, "association": []any{}})
	}
	byIndex := func(int) []string { return byCount("aws_instance.w") }
	byID := func(i int) []string { return refTo(fmt.Sprintf("aws_instance.w[%d]", i), "id") }
	for _, c := range []struct {
		name     string
		instance func(i int) []string
		read     bool
		want     string
	}{
		{"attached, read while planning", byID, true, ""},
		{"attached", byID, false, "aws_network_interface.c[0]: it was there before the plan, which does not show an address bound to it outside the plan, " +
			"such as an Elastic IP, so where such an address leads through aws_instance.w[0] is not known"},
		{"by count.index, read while planning", byIndex, true, "aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"},
	} {
		prior := with(closedBase(), interfaces...)
		if c.read {
			prior = with(prior, shown(0), shown(1))
		}
		planned := with(prior, closedInstance(0, true), closedInstance(1, true), group(0), group(1))
		for i := range 2 {
			planned = with(planned, creates(fmt.Sprintf("aws_network_interface_attachment.a[%d]", i), vals{"network_interface_id": fmt.Sprintf("eni-0c%d", i), "device_index": 1},
				vals{"id": true, "instance_id": true}, refs{"instance_id": c.instance(i)}))
		}
		r := verdict(t, planOf(t, prior, planned))
		if len(r.Blocking) != 0 || (c.want == "") != (r.Incomplete == "") || !strings.Contains(r.Incomplete, c.want) {
			t.Errorf("%s: routes %v, incomplete %q: want none, and %q", c.name, routes(r), r.Incomplete, c.want)
		}
	}
}

// An interface attached to an instance gives it the IPv6 addresses it has: one in the
// account that gains one, or one the plan creates asking for one, or asking for none in a
// subnet that gives them on creation - the provider then asks AWS for none, and AWS follows
// the subnet, as for an instance; where the subnet's setting is known only after apply, or
// the plan does not describe the subnet, it may. One whose count is known only after apply
// is noted. An instance launched with an interface has that interface's addresses, and no
// other: launched with a new one that asks for none, the one its subnet gives it, or none.
func TestAnInterfaceAttachedToAnInstanceGivesItItsIPv6Addresses(t *testing.T) {
	ssh6 := vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"},
		"security_groups": []any{}, "self": false}
	gives := func(on any) *res {
		return &res{addr: "aws_subnet.web", values: vals{"id": "subnet-0a1", "map_public_ip_on_launch": false, "assign_ipv6_address_on_creation": on}}
	}
	tier := func(subnet *res) []res {
		out := []res{
			exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": []any{vals{"cidr_block": "", "ipv6_cidr_block": "::/0", "gateway_id": "igw-0a1"}}}),
			exists("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1"}),
			exists("aws_security_group.closed", vals{"id": "sg-0c1", "name": "closed", "ingress": []any{}}),
			exists("aws_security_group.v6", vals{"id": "sg-0b1", "name": "v6", "ingress": []any{ssh6}}),
			roleRes("aws_iam_role.web", "web", ec2Trust),
			adminAttach("aws_iam_role_policy_attachment.admin", "web"),
			exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
			exists("aws_instance.w", vals{"id": "i-0w0", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0c1"},
				"iam_instance_profile": "web", "private_ip": "10.0.1.30", "public_ip": "", "associate_public_ip_address": false,
				"ipv6_addresses": []any{}, "ipv6_address_count": 0, "primary_network_interface_id": "eni-0w0", "tags": vals{"Name": "w-0"}}),
		}
		if subnet != nil {
			out = append(out, *subnet)
		}
		return out
	}
	// eni-0n0, in the group open on IPv6, in the account, attached to w-0.
	inAccount := func(change vals) vals {
		v := vals{"id": "eni-0n0", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0b1"}, "ipv6_address_count": 0,
			"ipv6_addresses": []any{}, "attachment": []any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0n0"}}}
		maps.Copy(v, change)
		return v
	}
	gains := func(unknown vals, r refs, change vals) res {
		v := inAccount(change)
		for attr := range unknown {
			delete(v, attr)
		}
		return updates("aws_network_interface.n", v, unknown, r)
	}
	created := []res{
		creates("aws_network_interface.n", vals{"subnet_id": "subnet-0a1", "security_groups": []any{"sg-0b1"}},
			vals{"id": true, "ipv6_addresses": true, "ipv6_address_count": true, "ipv6_address_list": true, "attachment": true}, nil),
		creates("aws_network_interface_attachment.a", vals{"instance_id": "i-0w0", "device_index": 1}, vals{"id": true, "network_interface_id": true},
			refs{"network_interface_id": refTo("aws_network_interface.n", "id")}),
	}
	unsettled := &res{addr: "aws_subnet.web", actions: []string{"update"}, values: vals{"id": "subnet-0a1", "map_public_ip_on_launch": false},
		unknown: vals{"assign_ipv6_address_on_creation": true}, refs: refs{"assign_ipv6_address_on_creation": {"var.ipv6"}}}
	const note = "aws_network_interface.n: whether it has an IPv6 address is known only after apply"
	for _, c := range []struct {
		what        string
		prior       []res
		subnet      *res  // the subnet as planned; as it was where nil
		add         []res // what the plan adds or changes
		route, note string
	}{
		{"one in the account that gains one", with(tier(gives(false)), exists("aws_network_interface.n", inAccount(nil))), nil,
			[]res{gains(vals{"ipv6_addresses": true, "ipv6_address_list": true}, nil, vals{"ipv6_address_count": 1})}, "w-0", ""},
		{"one in the account given one by its address", with(tier(gives(false)), exists("aws_network_interface.n", inAccount(nil))), nil,
			[]res{gains(vals{"ipv6_address_count": true, "ipv6_address_list": true}, nil, vals{"ipv6_addresses": []any{"2001:db8::10"}})}, "w-0", ""},
		{"one whose count is known only after apply", with(tier(gives(false)), exists("aws_network_interface.n", inAccount(nil))), nil,
			[]res{gains(vals{"ipv6_addresses": true, "ipv6_address_list": true, "ipv6_address_count": true}, refs{"ipv6_address_count": {"var.n"}}, nil)}, "", note},
		{"a new one in a subnet that gives them", tier(gives(true)), nil, created, "w-0", ""},
		{"a new one in a subnet that gives none", tier(gives(false)), nil, created, "", ""},
		{"a new one in a subnet whose setting is known only after apply", tier(gives(false)), unsettled, created, "w-0", ""},
		{"a new one in a subnet the plan does not describe", tier(nil), nil, created, "w-0", ""},
	} {
		planned := with(c.prior)
		if c.subnet != nil {
			planned = replace(planned, *c.subnet)
		}
		for _, a := range c.add { // in place of the resource at its address, or added
			found := false
			for i := range planned {
				if planned[i].addr == a.addr {
					planned[i], found = a, true
				}
			}
			if !found {
				planned = append(planned, a)
			}
		}
		r := verdict(t, planOf(t, c.prior, planned))
		want := []string{}
		if c.route != "" {
			want = []string{"introduced: " + c.route + " -> web -> account-admin (effective)"}
		}
		if got := routes(r); len(got) != len(want) || (len(want) == 1 && !has(got, want[0])) {
			t.Errorf("%s: routes %v, want %v", c.what, got, want)
		}
		if (c.note == "") != (r.Incomplete == "") || !strings.Contains(r.Incomplete, c.note) {
			t.Errorf("%s: incomplete %q, want %q", c.what, r.Incomplete, c.note)
		}
	}

	// w-1, launched with a new interface in the group open on IPv6 that asks for none: the
	// subnet gives that interface an address, or none, and w-1 has it, or none.
	for _, on := range []bool{false, true} {
		prior := tier(gives(on))
		planned := with(prior, created[0], creates("aws_instance.l", vals{"iam_instance_profile": "web", "tags": vals{"Name": "w-1"},
			"network_interface": []any{vals{"device_index": 0}}},
			vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
				"vpc_security_group_ids": true, "primary_network_interface_id": true, "ipv6_addresses": true, "ipv6_address_count": true,
				"network_interface": []any{vals{"network_interface_id": true}}}, nil))
		plan := configBlocks(t, planOf(t, prior, planned), "aws_instance.l", "network_interface",
			vals{"device_index": vals{"constant_value": 0}, "network_interface_id": vals{"references": asAny(refTo("aws_network_interface.n", "id"))}})
		r := verdict(t, plan)
		if has(routes(r), "introduced: w-1 -> web -> account-admin (effective)") != on || len(r.Blocking) > 1 || r.Incomplete != "" {
			t.Errorf("launched with a new interface, its subnet giving IPv6 addresses %v: routes %v, incomplete %q", on, routes(r), r.Incomplete)
		}
	}
}

// An instance's own interface is reached through its own subnet, whatever subnets its other
// interfaces are in: in one the plan does not say, its groups alone decide; and an Elastic IP
// on an interface in a subnet not routed to the internet reaches it through none.
func TestAnInstanceIsReachedThroughItsOwnSubnetBesideItsOtherInterfaces(t *testing.T) {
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
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	return judged(t, estate, ch)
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

// A policy of one statement can be written without the list, in jsonencode as in the console, and
// Terraform keeps it as it is: a trust policy and an inline one read that way too, so the plan has
// a verdict, and the one its list would have.
func TestAPolicyOfOneStatementOutsideAListIsJudged(t *testing.T) {
	alone := func(doc string) string {
		one := strings.NewReplacer(`"Statement":[{`, `"Statement":{`, `}]}`, `}}`).Replace(doc)
		if one == doc || strings.Contains(one, "[") {
			t.Fatalf("not a policy of one statement: %s", doc)
		}
		return one
	}
	const admin = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	const trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + account + `:root"},"Action":"sts:AssumeRole"}]}`
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
	plan := func(trust, policy string) string {
		return planOf(t, prior, changed(prior, "aws_iam_role.web", map[string]any{"name": "web", "path": "/",
			"arn": "arn:aws:iam::" + account + ":role/web", "assume_role_policy": trust,
			"inline_policy": []any{map[string]any{"name": "admin", "policy": policy}}}))
	}
	want := verdict(t, plan(trust, admin))
	if !has(routes(want), "introduced: web-1 -> web -> account-admin (effective)") {
		t.Fatalf("in a list: routes %v", routes(want))
	}
	got := verdict(t, plan(alone(trust), alone(admin)))
	if !slices.Equal(routes(got), routes(want)) || got.Incomplete != want.Incomplete || got.Analysed != want.Analysed {
		t.Errorf("alone: routes %v, incomplete %q - want %v, %q", routes(got), got.Incomplete, routes(want), want.Incomplete)
	}
}

// An instance naming no security group, and launched with no interface of its own, is in its
// VPC's default group, whose rules the plan does not hold: the groups of its other interfaces,
// and those added to its own, do not say what reaches it.
func TestAnInstanceInItsVPCsDefaultGroupIsNotedWhateverItsOtherGroups(t *testing.T) {
	const note = "aws_instance.w[0]: its security groups are known only after apply"
	instance := func(named bool) res {
		r := closedInstance(0, true)
		r.values["associate_public_ip_address"] = true
		delete(r.unknown, "associate_public_ip_address")
		if !named {
			delete(r.values, "vpc_security_group_ids")
			r.unknown["vpc_security_group_ids"] = true
		}
		return r
	}
	iface := func(v6 bool) res {
		r := eipInterfaceIn("c", "sg-0c1", 0, true, nil)
		if v6 {
			r.values["ipv6_address_count"] = 1
			r.unknown["ipv6_addresses"], r.unknown["ipv6_address_list"] = true, true
		}
		return r
	}
	attach := creates("aws_network_interface_attachment.a[0]", vals{"device_index": 1}, vals{"id": true, "instance_id": true, "network_interface_id": true},
		refs{"instance_id": refToIndex("aws_instance.w", 0, "id"), "network_interface_id": refToIndex("aws_network_interface.c", 0, "id")})
	eip := creates("aws_eip.e[0]", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "network_interface": true},
		refs{"network_interface": refToIndex("aws_network_interface.c", 0, "id")})
	group := creates("aws_network_interface_sg_attachment.g[0]", vals{"security_group_id": "sg-0c1"}, vals{"id": true, "network_interface_id": true},
		refs{"network_interface_id": refToIndex("aws_instance.w", 0, "primary_network_interface_id")})
	for _, c := range []struct {
		name string
		more []res
	}{
		{"an Elastic IP on another of its interfaces", []res{iface(false), attach, eip}},
		{"a group added to its own interface", []res{group}},
		{"an IPv6 address of another of its interfaces", []res{iface(true), attach}},
	} {
		for _, named := range []bool{false, true} {
			prior := v6Base()
			r := verdict(t, planOf(t, prior, with(prior, append([]res{instance(named)}, c.more...)...)))
			if got := strings.Contains(r.Incomplete, note); got == named || len(r.Blocking) != 0 {
				t.Errorf("%s, groups named %v: routes %v, incomplete %q: want the default group noted only where it names none", c.name, named, routes(r), r.Incomplete)
			}
		}
	}
}

// routedTable is the route table of web's subnet, routed to the internet or not.
func routedTable(internet bool) res {
	routes := []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}
	if internet {
		routes = append(routes, vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"})
	}
	return exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": routes})
}

// The provider reads back the interface an instance has as its primary into its
// primary_network_interface block, whether the configuration writes the block or not. One the
// plan does not describe is the instance's own, whose subnet the instance reads back: a plan
// that routes that subnet to the internet opens a route to it, read alone or laid over the
// account read live.
func TestAnInstancesOwnInterfaceReadBackKeepsItsSubnet(t *testing.T) {
	const route = "introduced: w-0 -> web -> account-admin (effective)"
	w := eipInstance(0, false)
	w.values["public_ip"], w.values["associate_public_ip_address"] = "198.51.100.10", true
	w.values["primary_network_interface"] = []any{vals{"network_interface_id": "eni-0w0", "delete_on_termination": true}}
	prior := with(replace(eipBase(), routedTable(false)), w)
	routed := routedTable(true)
	routed.actions = []string{"update"}
	plan := planOf(t, prior, replace(prior, routed))
	if r := verdict(t, plan); !has(routes(r), route) {
		t.Errorf("the plan alone: routes %v, incomplete %q: want w-0 reached once its subnet is routed", routes(r), r.Incomplete)
	}
	if r := verdictLive(t, plan, sharedWeb(t, nil, false)); !has(routes(r), route) {
		t.Errorf("against the account: routes %v, incomplete %q: want w-0 reached once its subnet is routed", routes(r), r.Incomplete)
	}
}

// Each interface attached to an instance is reached on its own, through its subnet and its
// groups. A plan that routes the instance's own subnet opens a route to it,
// whatever subnet its other interfaces are in; one that opens the groups of the interface an
// Elastic IP is bound to opens one, whatever the instance's own groups let in; and an Elastic
// IP on an interface whose groups let nothing in opens none, whatever they let in.
func TestEachInterfaceIsReachedThroughItsOwnSubnetAndGroups(t *testing.T) {
	const route = "introduced: w-0 -> web -> account-admin (effective)"
	side := []res{
		exists("aws_subnet.side", vals{"id": "subnet-0s1", "map_public_ip_on_launch": false}),
		exists("aws_route_table.side", vals{"id": "rtb-0s1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}}),
		exists("aws_route_table_association.side", vals{"id": "rtbassoc-2", "subnet_id": "subnet-0s1", "route_table_id": "rtb-0s1"}),
	}
	instance := func(public bool) res {
		r := eipInstance(0, false)
		if public {
			r.values["public_ip"], r.values["associate_public_ip_address"] = "198.51.100.10", true
		}
		return r
	}
	other := func(subnet string) []res {
		c := eipInterfaceIn("c", "sg-0c1", 0, false, nil)
		c.values["subnet_id"] = subnet
		return []res{c,
			exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-1", "instance_id": "i-0w0", "network_interface_id": "eni-0c0", "device_index": 1}),
			exists("aws_eip.e", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0c0"})}
	}
	opened := updates("aws_security_group.closed", vals{"id": "sg-0c1", "name": "closed", "ingress": []any{ingress(22, "0.0.0.0/0")}}, nil, nil)

	// Its own subnet routed, its other interface in a subnet apart.
	prior := slices.Concat(replace(closedBase(), routedTable(false)), side, []res{instance(true)}, other("subnet-0s1"))
	routed := routedTable(true)
	routed.actions = []string{"update"}
	if r := verdict(t, planOf(t, prior, replace(prior, routed))); !has(routes(r), route) {
		t.Errorf("its own subnet routed: routes %v, incomplete %q: want w-0 reached on its own address", routes(r), r.Incomplete)
	}
	// The groups of the interface its Elastic IP is bound to opened, its own already open.
	prior = slices.Concat(closedBase(), []res{instance(false)}, other("subnet-0a1"))
	if r := verdict(t, planOf(t, prior, replace(prior, opened))); !has(routes(r), route) {
		t.Errorf("the Elastic IP's interface opened: routes %v, incomplete %q: want w-0 reached on the Elastic IP", routes(r), r.Incomplete)
	}
	// An Elastic IP bound to an interface whose groups let nothing in.
	prior = slices.Concat(closedBase(), []res{instance(false)}, other("subnet-0a1")[:2])
	eip := creates("aws_eip.e", vals{"domain": "vpc", "network_interface": "eni-0c0"}, vals{"id": true, "public_ip": true}, nil)
	if r := verdict(t, planOf(t, prior, with(prior, eip))); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("an Elastic IP on a closed interface: routes %v, incomplete %q: want nothing reached", routes(r), r.Incomplete)
	}
}

// What the configuration binds an Elastic IP to is what AWS binds: the primary interface the
// provider reads back beside the instance goes with the instance, and a plan that replaces
// the instance moves the address to the new one, bound by the Elastic IP itself or by an
// association.
func TestAnElasticIPGoesWithTheInstanceItIsBoundTo(t *testing.T) {
	old, renewed := eipInstance(1, false), eipInstance(1, true)
	renewed.actions = []string{"create", "delete"}
	bound := vals{"id": "eipalloc-0e1", "domain": "vpc", "public_ip": "198.51.100.21", "instance": "i-0w1", "network_interface": "eni-0w1"}
	follows := vals{"id": "eipalloc-0e1", "domain": "vpc", "public_ip": "198.51.100.21", "network_interface": "eni-0w1"}
	assoc := vals{"id": "eipassoc-1", "allocation_id": "eipalloc-0e1", "instance_id": "i-0w1", "network_interface_id": "eni-0w1"}
	reassoc := res{addr: "aws_eip_association.a", actions: []string{"create", "delete"}, values: vals{"allocation_id": "eipalloc-0e1"},
		unknown: vals{"id": true, "instance_id": true, "network_interface_id": true},
		refs:    refs{"instance_id": refToIndex("aws_instance.w", 1, "id"), "allocation_id": refTo("aws_eip.e", "id")}}
	for _, c := range []struct {
		name           string
		prior, planned []res
	}{
		{"aws_eip instance", with(eipBase(), old, exists("aws_eip.e", bound)),
			with(eipBase(), renewed, updates("aws_eip.e", follows, vals{"instance": true}, refs{"instance": refToIndex("aws_instance.w", 1, "id")}))},
		{"aws_eip_association instance_id", with(eipBase(), old, exists("aws_eip.e", bound), exists("aws_eip_association.a", assoc)),
			with(eipBase(), renewed, exists("aws_eip.e", bound), reassoc)},
	} {
		if r := verdict(t, planOf(t, c.prior, c.planned)); len(r.Blocking) != 0 || r.Incomplete != "" {
			t.Errorf("%s: routes %v, incomplete %q: want the address to follow the instance", c.name, routes(r), r.Incomplete)
		}
	}
}

// A group attachment that changes the group it adds to an interface the plan does not
// describe adds that group to what is outside the plan.
func TestAGroupAttachmentChangingItsGroupOnAnInterfaceOutsideThePlanIsNoted(t *testing.T) {
	const note = "aws_network_interface_sg_attachment.g: the network interface eni-0123456789abcdef0 it adds a security group to is outside the plan"
	was := exists("aws_network_interface_sg_attachment.g", vals{"id": "sg-0c1_eni-0123456789abcdef0", "network_interface_id": "eni-0123456789abcdef0", "security_group_id": "sg-0c1"})
	now := res{addr: was.addr, actions: []string{"create", "delete"}, values: vals{"network_interface_id": "eni-0123456789abcdef0", "security_group_id": "sg-0a1"}, unknown: vals{"id": true}}
	prior := with(closedBase(), was)
	if r := verdict(t, planOf(t, prior, replace(prior, now))); !strings.Contains(r.Incomplete, note) {
		t.Errorf("its group changed: routes %v, incomplete %q: want it noted", routes(r), r.Incomplete)
	}
	if r := verdict(t, planOf(t, prior, prior)); r.Incomplete != "" {
		t.Errorf("unchanged: incomplete %q", r.Incomplete)
	}
}

// An interface outside the plan that an instance is reached through is noted where the plan
// changes what the instance is reached with through it: a group added to the interface, or
// a profile given to the instance.
func TestAnInterfaceOutsideThePlanIsNotedWhereWhatReachesThroughItChanges(t *testing.T) {
	attached := func(i int) res {
		return exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-1", "instance_id": []string{"i-0w0", "i-0w1"}[i],
			"network_interface_id": "eni-0123456789abcdef0", "device_index": 1})
	}
	group := creates("aws_network_interface_sg_attachment.g", vals{"network_interface_id": "eni-0123456789abcdef0", "security_group_id": "sg-0a1"}, vals{"id": true}, nil)
	given := closedInstance(1, false)
	given.values["iam_instance_profile"], given.actions = "web", []string{"update"}
	for _, c := range []struct {
		name, note     string
		prior, planned []res
	}{
		{"a group added to it", "aws_instance.w[0]: its network interface eni-0123456789abcdef0 is outside the plan",
			with(closedBase(), closedInstance(0, false), attached(0)), with(closedBase(), closedInstance(0, false), attached(0), group)},
		{"a profile given to the instance", "aws_instance.w[1]: its network interface eni-0123456789abcdef0 is outside the plan",
			with(closedBase(), closedInstance(1, false), attached(1)), with(closedBase(), given, attached(1))},
	} {
		if r := verdict(t, planOf(t, c.prior, c.planned)); !strings.Contains(r.Incomplete, c.note) {
			t.Errorf("%s: routes %v, incomplete %q: want it noted", c.name, routes(r), r.Incomplete)
		}
		if r := verdict(t, planOf(t, c.prior, c.prior)); r.Incomplete != "" {
			t.Errorf("%s, unchanged: incomplete %q", c.name, r.Incomplete)
		}
	}
}

// An interface attached to an instance outside the plan gives that instance what reaches it:
// an Elastic IP bound to it, a group added to it, an IPv6 address of its own. Where that
// leads is not the plan's to say. An instance the plan replaces is not outside it: an
// interface it reads back as attached to the old one is attached as it was.
func TestAnInterfaceAttachedToAnInstanceOutsideThePlanIsNoted(t *testing.T) {
	const outside = "is attached to the instance i-0123456789abcdef0, which is outside the plan"
	attach := creates("aws_network_interface_attachment.a[0]", vals{"instance_id": "i-0123456789abcdef0", "device_index": 1}, vals{"id": true, "network_interface_id": true},
		refs{"network_interface_id": refToIndex("aws_network_interface.n", 0, "id")})
	group := creates("aws_network_interface_sg_attachment.g[0]", vals{"security_group_id": "sg-0a1"}, vals{"id": true, "network_interface_id": true},
		refs{"network_interface_id": refToIndex("aws_network_interface.n", 0, "id")})
	for _, c := range []struct {
		name string
		more []res
	}{
		{"an Elastic IP bound to it", []res{eipInterface(0, true, nil), attach, eipOnInterface(0, nil)}},
		{"a group added to it", []res{eipInterface(0, true, nil), attach, group}},
		{"an IPv6 address of its own", []res{v6Interface(0, true, nil), attach}},
	} {
		prior := v6Base()
		if r := verdict(t, planOf(t, prior, with(prior, c.more...))); !strings.Contains(r.Incomplete, outside) {
			t.Errorf("%s: routes %v, incomplete %q: want it noted", c.name, routes(r), r.Incomplete)
		}
	}
	// One a data source shows with a public address, attached by the plan.
	x := exists("data.aws_network_interface.x", vals{"id": "eni-0x", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0a1"},
		"association": []any{vals{"public_ip": "198.51.100.30"}}, "attachment": []any{}})
	b := creates("aws_network_interface_attachment.b", vals{"instance_id": "i-0123456789abcdef0", "network_interface_id": "eni-0x", "device_index": 1}, vals{"id": true}, nil)
	if r := verdict(t, planOf(t, with(closedBase(), x), with(closedBase(), x, b))); !strings.Contains(r.Incomplete, "data.aws_network_interface.x: it has a public address and "+outside) {
		t.Errorf("a public address a data source shows: routes %v, incomplete %q: want it noted", routes(r), r.Incomplete)
	}
	// Already attached, with its address, and left as it is.
	held := eipInterface(0, false, []any{vals{"instance": "i-0123456789abcdef0", "device_index": 1, "attachment_id": "eni-attach-0"}})
	addressed := exists("aws_eip.e[0]", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0n0"})
	if r := verdict(t, planOf(t, with(closedBase(), held, addressed), with(closedBase(), held, addressed))); r.Incomplete != "" {
		t.Errorf("left as it is: incomplete %q", r.Incomplete)
	}
	// Read back as attached to an instance the plan replaces.
	n := eipInterface(0, false, []any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0"}})
	e := exists("aws_eip.e[0]", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0n0"})
	renewed := closedInstance(0, true)
	renewed.actions = []string{"create", "delete"}
	prior := with(closedBase(), closedInstance(0, false), n, e)
	if r := verdict(t, planOf(t, prior, with(closedBase(), renewed, n, e))); strings.Contains(r.Incomplete, "outside the plan") {
		t.Errorf("an instance the plan replaces: incomplete %q", r.Incomplete)
	}
	// Read back as attached to an instance the plan destroys, given an Elastic IP.
	destroyed := with(closedBase(), closedInstance(0, false), n)
	if r := verdict(t, planOf(t, destroyed, with(closedBase(), n, eipOnInterface(0, "eni-0n0")))); strings.Contains(r.Incomplete, "outside the plan") {
		t.Errorf("an instance the plan destroys: incomplete %q", r.Incomplete)
	}
}

// An attachment the plan does not settle, of an interface the plan does not describe, may
// attach it to any of the instances it names: the addresses it gives, and the groups they are
// reached through, are then those of an instance that cannot be told.
func TestALooseAttachmentOfAnInterfaceOutsideThePlanIsNoted(t *testing.T) {
	const note = "aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"
	loose := creates("aws_network_interface_attachment.a[0]", vals{"network_interface_id": "eni-0123456789abcdef0", "device_index": 1}, vals{"id": true, "instance_id": true},
		refs{"instance_id": byCount("aws_instance.w")})
	prior := closedBase()
	if r := verdict(t, planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), loose))); !strings.Contains(r.Incomplete, note) {
		t.Errorf("routes %v, incomplete %q: want it noted", routes(r), r.Incomplete)
	}
}

// The public address a data source shows of an interface attached to an instance is that
// instance's, reached through the interface's groups: a group the plan adds to the interface
// opens what it lets in.
func TestTheAddressADataSourceShowsOfAnInterfaceIsReachedThroughItsGroups(t *testing.T) {
	x := res{addr: "data.aws_network_interface.x", values: vals{"id": "eni-0x", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0c1"},
		"association": []any{vals{"public_ip": "198.51.100.30"}}, "attachment": []any{vals{"instance_id": "i-0w0", "device_index": 1}}}}
	group := creates("aws_network_interface_sg_attachment.g", vals{"network_interface_id": "eni-0x", "security_group_id": "sg-0a1"}, vals{"id": true}, nil)
	prior := with(closedBase(), closedInstance(0, false), x)
	if r := verdict(t, planOf(t, prior, with(prior, group))); !has(routes(r), "introduced: w-0 -> web -> account-admin (effective)") {
		t.Errorf("routes %v, incomplete %q: want w-0 reached on the address the interface has", routes(r), r.Incomplete)
	}
}

// An attachment the plan does not settle, of an interface the provider reads back as attached
// to the instance it was attached to before - the plan replacing those - may attach it to any
// of them: the Elastic IP bound to it, or its IPv6 address, is then an address of an instance
// that cannot be told.
func TestAStaleAttachmentReadBackDoesNotHideALooseOne(t *testing.T) {
	const note = "aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"
	for _, v6 := range []bool{false, true} {
		var prior, planned []res
		base := closedBase()
		if v6 {
			base = v6Base()
		}
		prior, planned = base, base
		for i := range 2 {
			readBack := []any{vals{"instance": []string{"i-0w0", "i-0w1"}[i], "device_index": 1, "attachment_id": []string{"eni-attach-0", "eni-attach-1"}[i]}}
			n := eipInterface(i, false, readBack)
			if v6 {
				n = v6Interface(i, false, readBack)
			}
			was := exists([]string{"aws_network_interface_attachment.a[0]", "aws_network_interface_attachment.a[1]"}[i],
				vals{"id": []string{"eni-attach-0", "eni-attach-1"}[i], "instance_id": []string{"i-0w0", "i-0w1"}[i], "network_interface_id": n.values["id"], "device_index": 1})
			now := res{addr: was.addr, actions: []string{"create", "delete"}, values: vals{"network_interface_id": n.values["id"], "device_index": 1},
				unknown: vals{"id": true, "instance_id": true}, refs: refs{"instance_id": byCount("aws_instance.w")}}
			renewed := closedInstance(i, true)
			renewed.actions = []string{"create", "delete"}
			prior, planned = with(prior, closedInstance(i, false), n, was), with(planned, renewed, n, now)
			if !v6 {
				e := exists([]string{"aws_eip.e[0]", "aws_eip.e[1]"}[i], vals{"id": []string{"eipalloc-0e0", "eipalloc-0e1"}[i], "domain": "vpc", "public_ip": "198.51.100.2" + []string{"0", "1"}[i], "network_interface": n.values["id"]})
				prior, planned = with(prior, e), with(planned, e)
			}
		}
		if r := verdict(t, planOf(t, prior, planned)); !strings.Contains(r.Incomplete, note) {
			t.Errorf("IPv6 %v: routes %v, incomplete %q: want the loose attachment noted", v6, routes(r), r.Incomplete)
		}
	}
}

// The groups of an interface an instance is reached through on its own are held to their
// rules as the instance's are: one whose rules the plan does not hold is noted where what
// reaches the instance changes - an interface attached, or its subnet routed.
func TestTheGroupsOfAnInterfaceReachedOnItsOwnAreHeldToTheirRules(t *testing.T) {
	const note = "aws_instance.w[0]: its security group sg-0ff has rules the configuration does not hold"
	iface := func(subnet string) res {
		c := eipInterfaceIn("c", "sg-0ff", 0, false, nil)
		c.values["subnet_id"] = subnet
		return c
	}
	attach := exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-1", "instance_id": "i-0w0", "network_interface_id": "eni-0c0", "device_index": 1})
	eip := exists("aws_eip.e", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0c0"})
	// Attached by the plan.
	prior := with(closedBase(), closedInstance(0, false), iface("subnet-0a1"), eip)
	added := attach
	added.actions, added.unknown = []string{"create"}, vals{"id": true}
	if r := verdict(t, planOf(t, prior, with(prior, added))); !strings.Contains(r.Incomplete, note) {
		t.Errorf("attached: routes %v, incomplete %q: want it noted", routes(r), r.Incomplete)
	}
	// Its subnet routed, the instance's own as it was.
	side := []res{
		exists("aws_subnet.side", vals{"id": "subnet-0s1", "map_public_ip_on_launch": false}),
		exists("aws_route_table.side", vals{"id": "rtb-0s1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}}),
		exists("aws_route_table_association.side", vals{"id": "rtbassoc-2", "subnet_id": "subnet-0s1", "route_table_id": "rtb-0s1"}),
	}
	prior = slices.Concat(closedBase(), side, []res{closedInstance(0, false), iface("subnet-0s1"), attach, eip})
	routed := exists("aws_route_table.side", vals{"id": "rtb-0s1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"},
		vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}})
	routed.actions = []string{"update"}
	if r := verdict(t, planOf(t, prior, replace(prior, routed))); !strings.Contains(r.Incomplete, note) {
		t.Errorf("its subnet routed: routes %v, incomplete %q: want it noted", routes(r), r.Incomplete)
	}
}

// An Elastic IP whose configuration writes both the instance and the interface is bound to
// both, as the configuration says: the instance has the address.
func TestAnElasticIPWrittenToAnInstanceAndAnInterfaceAddressesIt(t *testing.T) {
	prior := with(eipBase(), eipInstance(0, false))
	e := creates("aws_eip.e", vals{"domain": "vpc", "instance": "i-0w0", "network_interface": "eni-0w0"}, vals{"id": true, "public_ip": true},
		refs{"instance": refToIndex("aws_instance.w", 0, "id"), "network_interface": refToIndex("aws_instance.w", 0, "primary_network_interface_id")})
	if r := verdict(t, planOf(t, prior, with(prior, e))); !has(routes(r), "introduced: w-0 -> web -> account-admin (effective)") {
		t.Errorf("routes %v, incomplete %q: want w-0 reached on the Elastic IP", routes(r), r.Incomplete)
	}
}

// A security group added to an interface an instance is launched with is the instance's, as
// the interface's own groups are.
func TestAGroupAddedToAnInterfaceAnInstanceIsLaunchedWithIsTheInstances(t *testing.T) {
	const route = "introduced: w-0 -> web -> account-admin (effective)"
	e := exists("aws_eip.e", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0c0"})
	w := creates("aws_instance.w[0]", vals{"iam_instance_profile": "web", "tags": vals{"Name": "w-0"},
		"network_interface": []any{vals{"network_interface_id": "eni-0c0", "device_index": 0}}},
		vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
			"vpc_security_group_ids": true, "primary_network_interface_id": true}, nil)
	g := creates("aws_network_interface_sg_attachment.g", vals{"network_interface_id": "eni-0c0", "security_group_id": "sg-0a1"}, vals{"id": true}, nil)
	prior := with(closedBase(), eipInterfaceIn("c", "sg-0c1", 0, false, nil), e)
	for _, added := range []bool{false, true} {
		planned := with(prior, w)
		if added {
			planned = with(planned, g)
		}
		if r := verdict(t, planOf(t, prior, planned)); has(routes(r), route) != added || r.Incomplete != "" {
			t.Errorf("the open group added %v: routes %v, incomplete %q", added, routes(r), r.Incomplete)
		}
	}
}

// A network interface the plan creates in no security group is in its VPC's default one,
// whose rules the plan does not hold, and one with a group the plan does not settle, beside
// those it does, may be in any: an instance launched with it beside one whose groups are
// known, or reached through an Elastic IP bound to it, notes it.
func TestAnInterfaceInNoGroupOrInGroupsNotSettledIsNoted(t *testing.T) {
	const note = "aws_network_interface.n: its security groups are known only after apply"
	iface := func(settled bool) res {
		if settled {
			return creates("aws_network_interface.n", vals{"subnet_id": "subnet-0a1"}, vals{"id": true, "security_groups": true}, nil)
		}
		return creates("aws_network_interface.n", vals{"subnet_id": "subnet-0a1", "security_groups": []any{"sg-0c1", nil}},
			vals{"id": true, "security_groups": []any{false, true}}, refs{"security_groups": refTo("terraform_data.groups", "output")})
	}
	launched := func(t *testing.T, settled bool) string {
		w := creates("aws_instance.w[0]", vals{"iam_instance_profile": "web", "tags": vals{"Name": "w-0"},
			"network_interface": []any{vals{"network_interface_id": "eni-0c0", "device_index": 0}, vals{"device_index": 1}}},
			vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
				"vpc_security_group_ids": true, "primary_network_interface_id": true, "network_interface": []any{vals{}, vals{"network_interface_id": true}}}, nil)
		prior := with(closedBase(), eipInterfaceIn("c", "sg-0c1", 0, false, nil))
		plan := planOf(t, prior, with(prior, iface(settled), w))
		return configBlocks(t, plan, "aws_instance.w", "network_interface",
			vals{"device_index": vals{"constant_value": 0}, "network_interface_id": vals{"constant_value": "eni-0c0"}},
			vals{"device_index": vals{"constant_value": 1}, "network_interface_id": vals{"references": []any{"aws_network_interface.n.id", "aws_network_interface.n"}}})
	}
	attached := func(t *testing.T, settled bool) string {
		a := creates("aws_network_interface_attachment.a", vals{"instance_id": "i-0w0", "device_index": 1}, vals{"id": true, "network_interface_id": true},
			refs{"network_interface_id": refTo("aws_network_interface.n", "id")})
		e := creates("aws_eip.e", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "network_interface": true},
			refs{"network_interface": refTo("aws_network_interface.n", "id")})
		prior := with(closedBase(), closedInstance(0, false))
		return planOf(t, prior, with(prior, iface(settled), a, e))
	}
	for _, c := range []struct {
		name string
		plan func(*testing.T, bool) string
	}{{"launched with it", launched}, {"reached through an Elastic IP bound to it", attached}} {
		for _, settled := range []bool{true, false} {
			if r := verdict(t, c.plan(t, settled)); !strings.Contains(r.Incomplete, note) {
				t.Errorf("%s, its groups settled %v: routes %v, incomplete %q: want it noted", c.name, settled, routes(r), r.Incomplete)
			}
		}
	}
}

// edited applies edit to a plan's JSON: what planOf does not write.
func edited(t *testing.T, plan string, edit func(doc map[string]any)) string {
	t.Helper()
	doc := parsePlan(t, plan)
	edit(doc)
	return string(marshal(t, doc))
}

// writtenAs writes attr, in the configuration of the resource at address, as a constant.
func writtenAs(t *testing.T, plan, address, attr string, value any) string {
	return edited(t, plan, func(doc map[string]any) {
		for _, r := range doc["configuration"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any) {
			if m := r.(map[string]any); m["address"] == address {
				m["expressions"].(map[string]any)[attr] = map[string]any{"constant_value": value}
			}
		}
	})
}

// forgets has the plan forget the resource at address, which it destroys, as a removed block
// that keeps it does: it stays in the prior state, out of the planned values.
func forgets(t *testing.T, plan, address string) string {
	return edited(t, plan, func(doc map[string]any) {
		for _, c := range doc["resource_changes"].([]any) {
			if c := c.(map[string]any); c["address"] == address {
				c["change"].(map[string]any)["actions"] = []any{"forget"}
				return
			}
		}
		t.Fatalf("the plan destroys no %s", address)
	})
}

// An instance launched with an interface of its own that the plan describes, and that is
// running already, is reached through that interface as the plan leaves it: through the
// groups the plan gives it, and by the IPv6 address it asks for. Groups known only after
// apply, or none - the VPC's default group, which the plan does not say - are noted.
func TestTheInterfaceARunningInstanceWasLaunchedWithIsReadAsThePlanLeavesIt(t *testing.T) {
	ssh6 := vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"},
		"security_groups": []any{}, "self": false}
	base := with(replace(closedBase(), exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": []any{
		vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}, vals{"cidr_block": "", "ipv6_cidr_block": "::/0", "gateway_id": "igw-0a1"}}})),
		exists("aws_security_group.v6", vals{"id": "sg-0b1", "name": "v6", "ingress": []any{ssh6}}))
	iface := func(group string) vals {
		return vals{"id": "eni-0p0", "subnet_id": "subnet-0a1", "security_groups": []any{group}, "ipv6_address_count": 0,
			"ipv6_addresses": []any{}, "attachment": []any{vals{"instance": "i-0w0", "device_index": 0, "attachment_id": "eni-attach-0p0"}}}
	}
	running := func(block, group string) res {
		launch := vals{"network_interface_id": "eni-0p0"}
		if block == "network_interface" {
			launch["device_index"] = 0
		}
		return exists("aws_instance.w", vals{"id": "i-0w0", "iam_instance_profile": "web", "tags": vals{"Name": "w-0"},
			block: []any{launch}, "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{group}, "private_ip": "10.0.1.30",
			"public_ip": "203.0.113.30", "associate_public_ip_address": false, "ipv6_addresses": []any{}, "ipv6_address_count": 0,
			"primary_network_interface_id": "eni-0p0"})
	}
	changed := func(group string, change, unknown vals, r refs) res {
		v := iface(group)
		maps.Copy(v, change)
		for attr, u := range unknown {
			if u == true { // a list known in part keeps the part it knows
				delete(v, attr)
			}
		}
		return updates("aws_network_interface.p", v, unknown, r)
	}
	const note = "aws_network_interface.p: whether it has an IPv6 address is known only after apply"
	const groups = "aws_network_interface.p: its security groups are known only after apply"
	for _, block := range []string{"network_interface", "primary_network_interface"} {
		for _, c := range []struct {
			what  string
			group string // its group, before the plan
			p     res
			route bool
			note  string
		}{
			{"its groups opened", "sg-0c1", changed("sg-0c1", vals{"security_groups": []any{"sg-0a1"}}, nil, nil), true, ""},
			{"given an IPv6 address", "sg-0b1", changed("sg-0b1", vals{"ipv6_address_count": 1}, vals{"ipv6_addresses": true, "ipv6_address_list": true}, nil), true, ""},
			{"given IPv6 addresses known only after apply", "sg-0b1", changed("sg-0b1", nil, vals{"ipv6_address_count": true, "ipv6_addresses": true, "ipv6_address_list": true}, refs{"ipv6_address_count": {"var.n"}}), false, note},
			{"given groups known only after apply", "sg-0c1", changed("sg-0c1", vals{"security_groups": []any{"sg-0c1", nil}}, vals{"security_groups": []any{false, true}},
				refs{"security_groups": refTo("terraform_data.groups", "output")}), false, groups},
			{"left in no group", "sg-0c1", changed("sg-0c1", vals{"security_groups": []any{}}, nil, nil), false, groups},
			{"left as it is", "sg-0c1", exists("aws_network_interface.p", iface("sg-0c1")), false, ""},
		} {
			prior := with(base, exists("aws_network_interface.p", iface(c.group)), running(block, c.group))
			r := verdict(t, planOf(t, prior, replace(prior, c.p)))
			if len(r.Blocking) != 0 != c.route || (c.note == "") != (r.Incomplete == "") || !strings.Contains(r.Incomplete, c.note) {
				t.Errorf("launched by %s, the interface %s: routes %v, incomplete %q: want a route %v, %q", block, c.what, routes(r), r.Incomplete, c.route, c.note)
			}
		}
	}
}

// An Elastic IP bound to an interface the plan does not describe addresses the instance the
// provider reads back beside it, through that instance's own groups; bound to one the plan
// describes, it addresses the instance through that interface alone.
func TestAnElasticIPOnAnInterfaceOutsideThePlanAddressesTheInstanceReadBackBesideIt(t *testing.T) {
	own := func(open bool) res {
		if open {
			return updates("aws_security_group.own", vals{"id": "sg-0o1", "name": "own", "ingress": []any{ingress(22, "0.0.0.0/0")}}, nil, nil)
		}
		return exists("aws_security_group.own", vals{"id": "sg-0o1", "name": "own", "ingress": []any{}})
	}
	w := eipInstance(0, false)
	w.values["vpc_security_group_ids"] = []any{"sg-0o1"}
	c := eipInterfaceIn("c", "sg-0c1", 0, false, []any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0c0"}})
	eip := func(iface string) res {
		return exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9", "network_interface": iface, "instance": "i-0w0"})
	}
	for _, tc := range []struct {
		what, address, attr string
		bound               res
		route               bool
	}{
		{"an Elastic IP on an interface outside the plan", "aws_eip.e", "network_interface", eip("eni-0yy"), true},
		{"an association with an interface outside the plan", "aws_eip_association.a", "network_interface_id",
			exists("aws_eip_association.a", vals{"id": "eipassoc-0a", "allocation_id": "eipalloc-0e", "network_interface_id": "eni-0yy", "instance_id": "i-0w0"}), true},
		{"an Elastic IP on an interface the plan describes", "aws_eip.e", "network_interface", eip("eni-0c0"), false},
	} {
		prior := with(closedBase(), w, c, own(false), tc.bound)
		plan := writtenAs(t, planOf(t, prior, replace(prior, own(true))), tc.address, tc.attr, tc.bound.values[tc.attr])
		if r := verdict(t, plan); len(r.Blocking) != 0 != tc.route {
			t.Errorf("%s, the instance's own group opened: routes %v, incomplete %q: want a route %v", tc.what, routes(r), r.Incomplete, tc.route)
		}
	}
}

// An Elastic IP the plan binds to an interface outside it that an instance is launched with
// is noted, as one bound to any of the instance's interfaces outside the plan is.
func TestAnElasticIPOnAnInterfaceOutsideThePlanThatAnInstanceIsLaunchedWithIsNoted(t *testing.T) {
	ifaces := []any{vals{"device_index": 0, "network_interface_id": "eni-0c0"}, vals{"device_index": 1, "network_interface_id": "eni-0zz0"}}
	running := exists("aws_instance.w", vals{"id": "i-0w0", "iam_instance_profile": "web", "tags": vals{"Name": "w-0"}, "network_interface": ifaces,
		"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0c1"}, "private_ip": "10.0.1.30", "public_ip": "",
		"associate_public_ip_address": false, "primary_network_interface_id": "eni-0c0"})
	launch := creates("aws_instance.w", vals{"iam_instance_profile": "web", "tags": vals{"Name": "w-0"}, "network_interface": ifaces},
		vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
			"vpc_security_group_ids": true, "primary_network_interface_id": true}, nil)
	eip := creates("aws_eip.e", vals{"domain": "vpc", "network_interface": "eni-0zz0"}, vals{"id": true, "public_ip": true, "instance": true}, nil)
	assoc := creates("aws_eip_association.a", vals{"allocation_id": "eipalloc-0e", "network_interface_id": "eni-0zz0"}, vals{"id": true, "instance_id": true}, nil)
	c := eipInterfaceIn("c", "sg-0c1", 0, false, nil)
	const note = "aws_instance.w: its network interface eni-0zz0, which an Elastic IP is bound to, is outside the plan"
	for _, tc := range []struct {
		what  string
		prior []res
		inst  res
		bind  res
	}{
		{"an Elastic IP, the instance running", with(closedBase(), c, running), running, eip},
		{"an association, the instance running", with(closedBase(), c, running), running, assoc},
		{"an Elastic IP, the instance launched", with(closedBase(), c), launch, eip},
	} {
		if r := verdict(t, planOf(t, tc.prior, with(closedBase(), c, tc.inst, tc.bind))); !strings.Contains(r.Incomplete, note) {
			t.Errorf("%s: routes %v, incomplete %q: want %q", tc.what, routes(r), r.Incomplete, note)
		}
	}
	prior := with(closedBase(), c, running, exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9",
		"network_interface": "eni-0zz0", "instance": "i-0w0"}))
	if r := verdict(t, planOf(t, prior, prior)); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("bound before the plan, and left as it is: routes %v, incomplete %q: want neither", routes(r), r.Incomplete)
	}
}

// An interface's groups let in what they admit from other instances whether or not it gives
// its instance an address: a group the plan adds to an interface of an instance with no
// public address lets in an instance in a group that one admits, and a group added to an
// interface of an instance lets it into one whose group admits that group.
func TestAGroupOnAnInterfaceLetsInTheInstancesItAdmitsWhateverItsAddresses(t *testing.T) {
	pg := func(from string) vals {
		return vals{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{},
			"security_groups": []any{from}, "self": false}
	}
	web := exists("aws_instance.web", vals{"id": "i-0we", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"},
		"private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "associate_public_ip_address": true, "primary_network_interface_id": "eni-0we",
		"tags": vals{"Name": "web"}})
	db := func(group string) res {
		return exists("aws_instance.db", vals{"id": "i-0db", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{group},
			"private_ip": "10.0.1.20", "public_ip": "", "associate_public_ip_address": false, "primary_network_interface_id": "eni-0db",
			"tags": vals{"Name": "db", "crown-jewel": "true"}})
	}
	second := func(name, inst string, groups ...any) vals {
		return vals{"id": "eni-0" + name + "0", "subnet_id": "subnet-0a1", "security_groups": groups,
			"attachment": []any{vals{"instance": inst, "device_index": 1, "attachment_id": "eni-attach-0" + name + "0"}}}
	}
	internal := exists("aws_security_group.internal", vals{"id": "sg-0in", "name": "internal", "ingress": []any{pg("sg-0a1")}})
	prior := with(closedBase(), web, db("sg-0c1"), internal, exists("aws_network_interface.y", second("y", "i-0db", "sg-0c1")))
	toDB := with(closedBase(), web, db("sg-0db"), exists("aws_network_interface.x", second("x", "i-0we", "sg-0c1")),
		exists("aws_security_group.db", vals{"id": "sg-0db", "name": "db", "ingress": []any{pg("sg-0src")}}))
	const want = "introduced: web -> db"
	for _, c := range []struct {
		what           string
		prior, planned []res
	}{
		{"a group an aws_network_interface_sg_attachment adds to the interface of the one let in", prior, with(prior,
			creates("aws_network_interface_sg_attachment.g", vals{"network_interface_id": "eni-0y0", "security_group_id": "sg-0in"}, vals{"id": true}, nil))},
		{"a group given to the interface of the one let in", prior, replace(prior, updates("aws_network_interface.y", second("y", "i-0db", "sg-0c1", "sg-0in"), nil, nil))},
		{"a group an aws_network_interface_sg_attachment adds to the interface of the one let into another", toDB, with(toDB,
			creates("aws_network_interface_sg_attachment.s", vals{"network_interface_id": "eni-0x0", "security_group_id": "sg-0src"}, vals{"id": true}, nil))},
	} {
		if r := verdict(t, planOf(t, c.prior, c.planned)); !has(routes(r), want) {
			t.Errorf("%s: routes %v, incomplete %q: want %q", c.what, routes(r), r.Incomplete, want)
		}
	}
}

// An interface outside the plan that it attaches to an instance is reached through the groups
// added to it, and by the Elastic IP bound to it: a plan that opens such a group opens a
// route through it, and, with no Elastic IP to say what address it has, is noted, whether
// the account is read live or not. One it attaches to nothing, or that is attached to an
// instance outside it, is noted where it opens a group added to it.
func TestAGroupAddedToAnInterfaceOutsideThePlanIsReadWhereThePlanOpensIt(t *testing.T) {
	x := func(open bool) res {
		if open {
			return updates("aws_security_group.x", vals{"id": "sg-0x1", "name": "x", "ingress": []any{ingress(22, "0.0.0.0/0")}}, nil, nil)
		}
		return exists("aws_security_group.x", vals{"id": "sg-0x1", "name": "x", "ingress": []any{}})
	}
	setup := with(closedBase(), closedInstance(0, false), x(false),
		exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-0a", "network_interface_id": "eni-0yy", "instance_id": "i-0w0", "device_index": 1}),
		exists("aws_network_interface_sg_attachment.g", vals{"id": "sg-0x1_eni-0yy", "network_interface_id": "eni-0yy", "security_group_id": "sg-0x1"}))
	prior := with(setup, exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9", "network_interface": "eni-0yy", "instance": "i-0w0"}))
	if r := verdict(t, planOf(t, prior, replace(prior, x(true)))); len(r.Blocking) == 0 {
		t.Errorf("with an Elastic IP bound to it: routes %v, incomplete %q: want a route", routes(r), r.Incomplete)
	}
	const note = "aws_instance.w[0]: its network interface eni-0yy is outside the plan"
	plan := planOf(t, setup, replace(setup, x(true)))
	for name, r := range map[string]impact.Result{"the plan alone": verdict(t, plan), "laid over the account": verdictLive(t, plan, sharedWeb(t, nil, false))} {
		if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, note) {
			t.Errorf("with no Elastic IP, %s: routes %v, incomplete %q: want %q", name, routes(r), r.Incomplete, note)
		}
	}
	if r := verdict(t, planOf(t, setup, setup)); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("left as it is: routes %v, incomplete %q: want neither", routes(r), r.Incomplete)
	}
	added := exists("aws_network_interface_sg_attachment.g", vals{"id": "sg-0x1_eni-0n0", "network_interface_id": "eni-0n0", "security_group_id": "sg-0x1"})
	attached := exists("aws_network_interface.n", vals{"id": "eni-0n0", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0c1"},
		"attachment": []any{vals{"instance": "i-0out", "device_index": 1, "attachment_id": "eni-attach-0n0"}}})
	for _, c := range []struct {
		what, note string
		more       []res
	}{
		{"to an interface outside the plan, attached to nothing it says", "aws_network_interface_sg_attachment.g: the network interface eni-0n0 it adds a security group to is outside the plan", nil},
		{"to an interface attached to an instance outside the plan", "aws_network_interface_sg_attachment.g: the network interface eni-0n0 it adds a security group to is attached to the instance i-0out, which is outside the plan", []res{attached}},
	} {
		prior := with(closedBase(), with(c.more, x(false), added)...)
		if r := verdict(t, planOf(t, prior, replace(prior, x(true)))); !strings.Contains(r.Incomplete, c.note) {
			t.Errorf("a group the plan opens, added %s: routes %v, incomplete %q: want %q", c.what, routes(r), r.Incomplete, c.note)
		}
		if r := verdict(t, planOf(t, prior, prior)); r.Incomplete != "" {
			t.Errorf("a group added %s, left as it is: incomplete %q: want nothing", c.what, r.Incomplete)
		}
	}
}

// An Elastic IP whose association the plan removes is bound to nothing after apply: what it
// still reads back of that binding binds it to nothing.
func TestAnElasticIPWhoseAssociationThePlanRemovesIsBoundToNothing(t *testing.T) {
	n := exists("aws_network_interface.n", vals{"id": "eni-0n0", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0a1"},
		"attachment": []any{vals{"instance": "i-0out", "device_index": 1, "attachment_id": "eni-attach-0n0"}}})
	for _, c := range []struct {
		what, iface string
		more        []res
	}{
		{"an interface attached to an instance outside the plan", "eni-0n0", []res{n}},
		{"an interface outside the plan", "eni-0zz", nil},
	} {
		planned := with(eipBase(), with(c.more, exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9",
			"network_interface": c.iface, "instance": "i-0out"}))...)
		prior := with(planned, exists("aws_eip_association.a", vals{"id": "eipassoc-0a", "allocation_id": "eipalloc-0e",
			"network_interface_id": c.iface, "instance_id": "i-0out"}))
		if r := verdict(t, planOf(t, prior, planned)); len(r.Blocking) != 0 || r.Incomplete != "" {
			t.Errorf("%s: routes %v, incomplete %q: want neither", c.what, routes(r), r.Incomplete)
		}
	}
}

// An attachment the plan adds between an interface and an instance, neither of which it
// describes, is noted: what reaches that instance through it is not the plan's to say.
func TestAnAttachmentOfAnInterfaceOutsideThePlanToAnInstanceOutsideItIsNoted(t *testing.T) {
	const note = "aws_network_interface_attachment.a: it attaches the network interface eni-0un, which is outside the plan, to the instance i-0out, which is outside it too"
	attach := func(r refs) res {
		return creates("aws_network_interface_attachment.a", vals{"network_interface_id": "eni-0un", "instance_id": "i-0out", "device_index": 1}, vals{"id": true}, r)
	}
	read := exists("data.aws_instance.x", vals{"id": "i-0out", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}})
	for _, c := range []struct {
		what  string
		prior []res
		att   res
	}{
		{"by its identifier", eipBase(), attach(nil)},
		{"read as a data source", with(eipBase(), read), attach(refs{"instance_id": refTo("data.aws_instance.x", "id")})},
	} {
		if r := verdict(t, planOf(t, c.prior, with(c.prior, c.att))); !strings.Contains(r.Incomplete, note) {
			t.Errorf("the instance %s: routes %v, incomplete %q: want %q", c.what, routes(r), r.Incomplete, note)
		}
	}
	prior := with(eipBase(), exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-0a", "network_interface_id": "eni-0un",
		"instance_id": "i-0out", "device_index": 1}))
	if r := verdict(t, planOf(t, prior, prior)); r.Incomplete != "" {
		t.Errorf("attached before the plan, and left as it is: incomplete %q: want nothing", r.Incomplete)
	}
	ours := with(eipBase(), eipInstance(0, false))
	att := creates("aws_network_interface_attachment.a", vals{"network_interface_id": "eni-0un", "instance_id": "i-0w0", "device_index": 1}, vals{"id": true}, nil)
	if r := verdict(t, planOf(t, ours, with(ours, att))); strings.Contains(r.Incomplete, "outside it too") {
		t.Errorf("to an instance of the plan: incomplete %q: want no note on the instance", r.Incomplete)
	}
}

// An instance the plan forgets keeps running, as the plan's prior state describes it: an
// Elastic IP the plan binds to an interface attached to it opens it. One the plan destroys
// is gone.
func TestAnInstanceThePlanForgetsKeepsRunning(t *testing.T) {
	n := eipInterfaceIn("n", "sg-0a1", 0, false, []any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0n0"}})
	prior := with(eipBase(), eipInstance(0, false), n)
	plan := planOf(t, prior, with(eipBase(), n, eipOnInterface(0, "eni-0n0")))
	const route = "introduced: w-0 -> web -> account-admin (effective)"
	if r := verdict(t, forgets(t, plan, "aws_instance.w[0]")); !has(routes(r), route) {
		t.Errorf("forgotten: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, route)
	}
	if r := verdict(t, plan); len(r.Blocking) != 0 || strings.Contains(r.Incomplete, "i-0w0") {
		t.Errorf("destroyed: routes %v, incomplete %q: want none, and no note on it", routes(r), r.Incomplete)
	}
}

// An association that names an instance and one of its network interfaces binds the address
// to that interface, reached through its subnet and groups.
func TestAnAssociationNamingAnInstanceAndItsInterfaceBindsTheInterface(t *testing.T) {
	prior := with(closedBase(), closedInstance(0, false), eipInterfaceIn("n", "sg-0a1", 0, false,
		[]any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0n0"}}),
		exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9"}))
	assoc := creates("aws_eip_association.a", vals{"allocation_id": "eipalloc-0e", "instance_id": "i-0w0", "network_interface_id": "eni-0n0"}, vals{"id": true}, nil)
	plan := writtenAs(t, planOf(t, prior, with(prior, assoc)), "aws_eip_association.a", "instance_id", "i-0w0")
	plan = writtenAs(t, plan, "aws_eip_association.a", "network_interface_id", "eni-0n0")
	const route = "introduced: w-0 -> web -> account-admin (effective)"
	if r := verdict(t, plan); !has(routes(r), route) {
		t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, route)
	}
}

// An Elastic IP bound to the interface AWS creates with an instance the plan launches
// addresses that instance, and the instance it reads back, known only after apply, is that
// one.
func TestAnElasticIPOnTheInterfaceOfANewInstanceAddressesIt(t *testing.T) {
	prior := eipBase()
	e := creates("aws_eip.e", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "instance": true, "network_interface": true},
		refs{"network_interface": refToIndex("aws_instance.w", 0, "primary_network_interface_id")})
	r := verdict(t, planOf(t, prior, with(prior, eipInstance(0, true), e)))
	if !has(routes(r), "introduced: w-0 -> web -> account-admin (effective)") || r.Incomplete != "" {
		t.Errorf("routes %v, incomplete %q: want w-0 reached on the Elastic IP, and nothing known only after apply", routes(r), r.Incomplete)
	}
}

// An Elastic IP the plan moves to the interface AWS creates with a new instance leaves the
// instance it was bound to, whatever that one still reads back: a group of the old one the
// plan opens opens no route to it.
func TestAnElasticIPMovedToANewInstancesInterfaceLeavesTheOldOne(t *testing.T) {
	prior := with(closedBase(), closedInstance(0, false), exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc",
		"public_ip": "203.0.113.9", "network_interface": "eni-0w0", "instance": "i-0w0"}))
	opened := updates("aws_security_group.closed", vals{"id": "sg-0c1", "name": "closed", "ingress": []any{ingress(22, "0.0.0.0/0")}}, nil, nil)
	moved := updates("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9", "instance": "i-0w0"},
		vals{"network_interface": true}, refs{"network_interface": refToIndex("aws_instance.w", 1, "primary_network_interface_id")})
	r := verdict(t, planOf(t, prior, with(replace(replace(prior, opened), moved), eipInstance(1, true))))
	if has(routes(r), "introduced: w-0 -> web -> account-admin (effective)") {
		t.Errorf("routes %v, incomplete %q: want no route to w-0, which the Elastic IP leaves", routes(r), r.Incomplete)
	}
}

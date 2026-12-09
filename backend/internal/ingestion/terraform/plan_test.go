package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

func readFixture(t *testing.T, name string) *Plan {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := Read(f, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The fixtures are real: `terraform show -json` of plans made with the AWS provider,
// offline, so every attribute AWS assigns on apply is unknown in them - the case a pull
// request that adds infrastructure always is.

// An identifier known only after apply is what the configuration builds it from: an
// instance's subnet and group, created by the same plan, are those resources' placeholders,
// with the prefix AWS will give them; a route's internet gateway likewise, through a block
// the configuration writes as one expression.
func TestUnknownIdentifiersFollowTheConfiguration(t *testing.T) {
	p := readFixture(t, "web-create.json")
	web := p.byAddr[Planned]["aws_instance.web"]
	if got, settled := p.Single(Planned, web, "subnet_id"); got != "subnet-planned:aws_subnet.public" || !settled {
		t.Errorf("subnet_id = %q (settled %v)", got, settled)
	}
	if got, settled := p.All(Planned, web, "vpc_security_group_ids"); len(got) != 1 || got[0] != "sg-planned:aws_security_group.web" || !settled {
		t.Errorf("vpc_security_group_ids = %v (settled %v)", got, settled)
	}
	rt := p.byAddr[Planned]["aws_route_table.public"]
	if got, settled := p.routeOf(Planned, rt, "route", 0); got.GatewayID != "igw-planned:aws_internet_gateway.gw" || !settled {
		t.Errorf("route gateway = %q (settled %v), want the internet gateway's placeholder: a route to igw-… is what makes a subnet public", got.GatewayID, settled)
	}
	// An IAM role's ARN is built from its name, as AWS builds it.
	role := p.byAddr[Planned]["aws_iam_role.web"]
	if got := p.arnOf(Planned, role); got != "arn:aws:iam::planned:role/web-role" {
		t.Errorf("role ARN = %q", got)
	}
}

// A reference by count.index to a resource the plan creates is written as the resource
// alone - aws_iam_role.r[count.index].arn becomes aws_iam_role.r and count.index - and
// read as the attribute the field holds: the role's ARN for a function's role, the main
// table for a route added through its VPC, the id where that is what the field holds.
func TestAReferenceWithoutItsAttributeReadsTheOneTheFieldHolds(t *testing.T) {
	for _, c := range []struct{ reader, attr, target, holds string }{
		{"aws_api_gateway_integration", "uri", "aws_lambda_function", "invoke_arn"},
		{"aws_apigatewayv2_integration", "integration_uri", "aws_lambda_function", "invoke_arn"},
		{"aws_apigatewayv2_api", "target", "aws_lambda_function", "arn"},
		{"aws_lb_target_group_attachment", "target_id", "aws_lambda_function", "arn"},
		{"aws_ecs_task_definition", "task_role_arn", "aws_iam_role", "arn"},
		{"aws_eks_pod_identity_association", "role_arn", "aws_iam_role", "arn"},
		{"aws_eks_access_entry", "principal_arn", "aws_iam_role", "arn"},
		{"aws_eks_access_entry", "principal_arn", "aws_iam_user", "arn"},
		{"aws_lambda_function", "role", "aws_iam_role", "arn"},
		{"aws_api_gateway_method", "resource_id", "aws_api_gateway_rest_api", "root_resource_id"},
		{"aws_api_gateway_resource", "parent_id", "aws_api_gateway_rest_api", "root_resource_id"},
		{"aws_route", "route_table_id", "aws_vpc", "main_route_table_id"},
		{"aws_default_route_table", "default_route_table_id", "aws_vpc", "default_route_table_id"},
		{"aws_network_acl_rule", "network_acl_id", "aws_vpc", "default_network_acl_id"},
		{"aws_default_network_acl", "default_network_acl_id", "aws_vpc", "default_network_acl_id"},
		{"aws_lb", "security_groups", "aws_vpc", "default_security_group_id"},
		{"aws_instance", "vpc_security_group_ids", "aws_vpc", "default_security_group_id"},
		{"aws_security_group_rule", "security_group_id", "aws_vpc", "default_security_group_id"},
		{"aws_security_group_rule", "source_security_group_id", "aws_vpc", "default_security_group_id"},
		{"aws_vpc_security_group_ingress_rule", "referenced_security_group_id", "aws_vpc", "default_security_group_id"},
		// Where the field holds the id: a profile's role is the role's name, its id.
		{"aws_iam_instance_profile", "role", "aws_iam_role", "id"},
		{"aws_instance", "subnet_id", "aws_subnet", "id"},
		{"aws_route", "route_table_id", "aws_route_table", "id"},
		{"aws_api_gateway_method", "resource_id", "aws_api_gateway_resource", "id"},
	} {
		var root planParts
		root.add("", c.target, "t", 0, map[string]any{"id": "id-of-t", "arn": "arn-of-t", c.holds: c.holds + "-of-t"}, nil)
		root.add("", c.reader, "r", 0, map[string]any{}, map[string]any{c.attr: true})
		root.declare(c.reader, "r", map[string]any{c.attr: map[string]any{"references": []any{c.target + ".t", "count.index"}}})
		p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := p.Single(Planned, p.byAddr[Planned][c.reader+".r[0]"], c.attr); got != c.holds+"-of-t" {
			t.Errorf("%s.%s, a reference to %s by count.index = %q, want %q", c.reader, c.attr, c.target, got, c.holds+"-of-t")
		}
	}
}

// A document built from a resource not created yet - a bucket policy naming the bucket's
// own ARN - is unknown, and stays unknown: its references are what it is built FROM, not
// what it is, and reading the bucket's ARN as the policy would invent a document.
func TestADocumentIsNeverTakenForWhatItReferences(t *testing.T) {
	p := readFixture(t, "web-create.json")
	pol := p.byAddr[Planned]["aws_s3_bucket_policy.exports"]
	if got, settled := p.Single(Planned, pol, "policy"); got != "" || settled {
		t.Errorf("policy = %q (settled %v), want unknown", got, settled)
	}
	if p.Known(Planned, pol, "policy") {
		t.Error("the policy must read as unknown")
	}
	if got, _ := p.Single(Planned, pol, "bucket"); got != "pg-tf-exports" {
		t.Errorf("bucket = %q: an identifier attribute does follow its reference", got)
	}
	_, notes := p.s3(Planned)
	if len(notes) != 1 || !strings.Contains(notes[0], "pg-tf-exports") {
		t.Errorf("notes = %v, want the bucket's policy noted as known only after apply", notes)
	}
}

// Through a module: an input variable resolves in the calling module, an output in the
// called one, and a for_each instance keeps its key.
func TestReferencesCrossModules(t *testing.T) {
	p := readFixture(t, "mod-create.json")
	a := p.byAddr[Planned][`module.app.aws_instance.this["a"]`]
	if a == nil {
		t.Fatal("the for_each instance is missing")
	}
	if got, _ := p.Single(Planned, a, "subnet_id"); got != "subnet-planned:aws_subnet.a" {
		t.Errorf("subnet through var.subnet_id = %q", got)
	}
	if got, settled := p.All(Planned, a, "vpc_security_group_ids"); len(got) != 1 || got[0] != "sg-planned:module.app.aws_security_group.this" || !settled {
		t.Errorf("group inside the module = %v (settled %v)", got, settled)
	}
	rule := p.byAddr[Planned]["aws_security_group_rule.from_app"]
	if got, _ := p.Single(Planned, rule, "source_security_group_id"); got != "sg-planned:module.app.aws_security_group.this" {
		t.Errorf("group through module.app.sg_id = %q", got)
	}
	if got, _ := p.Single(Planned, rule, "security_group_id"); got != "sg-planned:aws_vpc.main.default" {
		t.Errorf("the VPC's default group = %q", got)
	}
	prof := p.byAddr[Planned]["module.app.aws_iam_instance_profile.this"]
	role, _ := p.Single(Planned, prof, "role")
	if got := p.roleARN(Planned, role); got != "arn:aws:iam::planned:role/team/app-role" {
		t.Errorf("profile role = %q, want the role's ARN with its path", got)
	}
}

// An instance's public address: asked for, bound by an Elastic IP, or handed out by its
// subnet. When none of that can be told, none is recorded and the security groups alone
// decide - erring toward reporting.
func TestPlannedAddresses(t *testing.T) {
	p := readFixture(t, "web-create.json")
	b, _ := p.network(Planned)
	got := map[string]instRecord{}
	for _, i := range b.Instances {
		got[i.InstanceID] = i
	}
	if web := got["i-planned:aws_instance.web"]; web.PublicIPAddress == "" || web.PrivateIPAddress == "" {
		t.Errorf("web has an Elastic IP and a public subnet: %+v", web)
	}
	if db := got["i-planned:aws_instance.db[0]"]; db.PublicIPAddress != "" || db.PrivateIPAddress == "" {
		t.Errorf("db sits in a subnet that hands out no public address: %+v", db)
	}
	m := readFixture(t, "mod-create.json")
	mb, _ := m.network(Planned)
	for _, i := range mb.Instances {
		if i.PublicIPAddress == "" {
			t.Errorf("%s asks for a public address: %+v", i.InstanceID, i)
		}
	}
}

func TestAccountAndRegionFromThePlan(t *testing.T) {
	p := readFixture(t, "web-create.json")
	if p.Region != "eu-north-1" {
		t.Errorf("region = %q, from the provider block", p.Region)
	}
	if p.Account != "" {
		t.Errorf("account = %q: a plan of new resources names none", p.Account)
	}
	f, _ := os.Open("testdata/web-create.json")
	defer f.Close()
	q, err := Read(f, "111122223333", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := q.arnOf(Planned, q.byAddr[Planned]["aws_iam_role.web"]); got != "arn:aws:iam::111122223333:role/web-role" {
		t.Errorf("with the account given, role ARN = %q", got)
	}
}

func TestNotAPlan(t *testing.T) {
	if _, err := Read(strings.NewReader(`{"format_version":"1.0","values":{}}`), "", ""); err == nil {
		t.Error("a state file, not a plan, must be refused")
	}
	if _, err := Read(strings.NewReader(`{`), "", ""); err == nil {
		t.Error("broken JSON must be refused")
	}
}

// A plan is input, and the pull request's author writes the configuration behind it. One
// written by hand can make two attributes refer to each other; following that has to stop
// rather than recurse until the process dies.
func TestReferencesThatLoopBackEnd(t *testing.T) {
	plan := `{
	 "planned_values": {"root_module": {"resources": [
	  {"address": "aws_instance.a", "mode": "managed", "type": "aws_instance", "name": "a", "values": {}},
	  {"address": "aws_subnet.b", "mode": "managed", "type": "aws_subnet", "name": "b", "values": {}}
	 ]}},
	 "resource_changes": [
	  {"address": "aws_instance.a", "change": {"actions": ["create"], "after_unknown": {"subnet_id": true, "id": true}}},
	  {"address": "aws_subnet.b", "change": {"actions": ["create"], "after_unknown": {"id": true}}}
	 ],
	 "configuration": {"root_module": {"resources": [
	  {"address": "aws_instance.a", "mode": "managed", "type": "aws_instance", "name": "a",
	   "expressions": {"subnet_id": {"references": ["aws_subnet.b.id"]}}},
	  {"address": "aws_subnet.b", "mode": "managed", "type": "aws_subnet", "name": "b",
	   "expressions": {"id": {"references": ["aws_instance.a.subnet_id"]}}}
	 ]}}
	}`
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := New().ParseChange(strings.NewReader(plan), ingestion.Options{}); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("following references that loop back never ended")
	}
}

// A plan's size is its author's to choose, up to the gate's 32 MiB. Reading it has to grow
// with its size, not with the square of it: looking up each instance profile's role among
// all the roles, and each instance's groups among all the groups, once took 3.8 s for a 7 MiB
// plan and would have taken a minute and a half at the limit.
//
// What reading costs is counted, not timed: a clock measures the machine as much as the
// code. A 5 s deadline failed correct code under load and passed either lookup put back on a
// fast machine; the ratio of two sizes' fastest reads that replaced it failed correct code
// at 8.4, against a bound of 8, inside the full coverage run, where the load slowed the
// large read three times and the small one 1.6.
//
// Two counts take the clock's place, and the load moves neither. One is the resources the
// parts of the reader are handed (walked): exact, and multiplied by a lookup that walks all
// of a type again for each name it resolves - the roles, once. The other is the heap bytes
// reading allocates: steady to a few percent whatever the garbage collector does, and
// multiplied by an index built again for each resource - all the groups, once, for each
// instance. Four times the resources make four times either count when reading is linear,
// and sixteen when it is quadratic. Correct code counts exactly 4 times the resources and
// 4.0 to 4.4 times the bytes - on macOS and linux/amd64, idle, with every core busy twice
// over and alongside the whole suite - and the lookups put back count 15.9 times the
// resources (the roles) and 13.9 times the bytes (the groups): 8 fails the regression and
// nothing else.
//
// A walk that bypasses Resources and allocates nothing is seen by neither count; the two
// tried, a scan of the roles and a walk of the groups' map for each instance, stayed under
// the clock's bound as well, at 6 and 7 times. Outside plan.go, the reader gets its
// resources from Resources. The bytes are the whole process's, so the test does not run in
// parallel.
func TestReadingAPlanGrowsWithItsSize(t *testing.T) {
	small, large := hostilePlan(t, 750), hostilePlan(t, 3000)
	read := func(raw []byte) (walked, allocated float64) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		// ParseChange, in its two steps, so that the plan's count can be read after.
		p, err := Read(bytes.NewReader(raw), "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.change(ingestion.Options{EstateKnown: true}); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return float64(p.walked), float64(after.TotalAlloc - before.TotalAlloc)
	}
	walkedSmall, bytesSmall := read(small)
	walkedLarge, bytesLarge := read(large)
	for _, c := range []struct {
		count        string
		small, large float64
	}{
		{"resources walked", walkedSmall, walkedLarge},
		{"bytes allocated", bytesSmall, bytesLarge},
	} {
		if c.small == 0 {
			t.Fatalf("no %s counted: the count no longer measures reading", c.count)
		}
		ratio := c.large / c.small
		if ratio > 8 {
			t.Errorf("a plan four times the size made %.1f times the %s (%.0f against %.0f, %d KiB against %d KiB): "+
				"reading grows faster than the plan", ratio, c.count, c.large, c.small, len(large)/1024, len(small)/1024)
		}
		t.Logf("%s: %.0f reading %d KiB, %.0f reading %d KiB: %.1f times", c.count, c.small, len(small)/1024, c.large, len(large)/1024, ratio)
	}
}

// hostilePlan is a plan with n of each resource, every one naming others the reader has to
// look up.
func hostilePlan(t *testing.T, n int) []byte {
	t.Helper()
	var res []any
	add := func(typ, name string, v map[string]any) {
		res = append(res, map[string]any{"address": typ + "." + name, "mode": "managed", "type": typ, "name": name, "values": v})
	}
	for i := 0; i < n; i++ {
		s := fmt.Sprint(i)
		add("aws_security_group", "g"+s, map[string]any{"id": "sg-" + s, "name": "g" + s, "ingress": []any{}})
		add("aws_security_group_rule", "r"+s, map[string]any{"type": "ingress", "security_group_id": "sg-" + s, "from_port": 22, "to_port": 22,
			"protocol": "tcp", "source_security_group_id": fmt.Sprint("sg-", (i+1)%n)})
		add("aws_subnet", "s"+s, map[string]any{"id": "subnet-" + s})
		add("aws_route_table_association", "a"+s, map[string]any{"subnet_id": "subnet-" + s, "route_table_id": "rtb-" + s})
		add("aws_route_table", "t"+s, map[string]any{"id": "rtb-" + s, "route": []any{}})
		add("aws_iam_role", "role"+s, map[string]any{"name": "role" + s, "path": "/", "assume_role_policy": `{"Statement":[]}`})
		add("aws_iam_instance_profile", "p"+s, map[string]any{"name": "p" + s, "role": "role" + s})
		add("aws_iam_role_policy", "rp"+s, map[string]any{"name": "rp" + s, "role": "role" + s,
			"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`})
		add("aws_instance", "i"+s, map[string]any{"id": "i-" + s, "subnet_id": "subnet-" + s, "vpc_security_group_ids": []any{"sg-" + s},
			"iam_instance_profile": "p" + s, "private_ip": "10.0.0.1", "public_ip": ""})
		// Everything a hostile plan could pile onto one load balancer, one API, one ACL and
		// one cluster.
		add("aws_lb_target_group", "tg"+s, map[string]any{"arn": "arn:aws:elasticloadbalancing:eu-north-1:111122223333:targetgroup/tg" + s + "/x", "name": "tg" + s})
		add("aws_lb_listener", "l"+s, map[string]any{"load_balancer_arn": "arn:aws:elasticloadbalancing:eu-north-1:111122223333:loadbalancer/app/edge/x",
			"port": 80, "default_action": []any{map[string]any{"type": "forward",
				"target_group_arn": "arn:aws:elasticloadbalancing:eu-north-1:111122223333:targetgroup/tg" + s + "/x"}}})
		add("aws_api_gateway_method", "m"+s, map[string]any{"rest_api_id": "api0", "resource_id": "r" + s, "http_method": "GET", "authorization": "NONE"})
		add("aws_api_gateway_stage", "st"+s, map[string]any{"rest_api_id": "api0", "stage_name": "s" + s})
		add("aws_network_acl_rule", "acl"+s, map[string]any{"network_acl_id": "acl-0", "rule_number": i, "protocol": "tcp",
			"rule_action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 22, "to_port": 22})
		add("aws_eks_access_policy_association", "e"+s, map[string]any{"cluster_name": "prod",
			"principal_arn": "arn:aws:iam::111122223333:role/role" + s, "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"})
	}
	values := map[string]any{"root_module": map[string]any{"resources": res}}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "planned_values": values,
		"prior_state": map[string]any{"values": values}, "configuration": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

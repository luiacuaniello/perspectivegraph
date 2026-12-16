package terraform_test

// A list a reader reads members from - the groups an instance is in, the subnets a load
// balancer or a service is in, the subnets a network ACL applies to, the policies a role
// holds, the roles a policy is attached to - is known only after apply when the plan creates
// one of its members, and the reader builds it from the references the configuration
// writes. A reference the reader cannot follow to all it stands for leaves members out: a
// local value, which the plan does not hold; each.value; a module's instance picked by an
// expression, which the plan writes as the whole module; a data source read only at apply;
// a data source or resource of a type the list does not hold. Read without them, a list
// that lets in can hide a route, and so can one that restricts. Each case below is one
// configuration planned twice: with every member named by something the reader follows,
// where the route is found, and with one of them behind something it cannot, where the
// gate must not call the plan clean.
//
// What the plan does hold is read: the root module's variables, with the values the plan
// was made with; a constant a module call passes, or the variable's default; a module output
// written as a constant; a data source of the list's type read while planning; every
// instance a reference by count.index can name; a group named by the name AWS generates.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
)

// planWith is planOf's plan with the root module's variables, as the plan holds their
// values, those the configuration marks sensitive, and the module calls of its
// configuration.
func planWith(t *testing.T, plan string, variables, calls map[string]any, sensitive ...string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(plan), &doc); err != nil {
		t.Fatal(err)
	}
	if variables != nil {
		vs := map[string]any{}
		for name, value := range variables {
			vs[name] = map[string]any{"value": value}
		}
		doc["variables"] = vs
	}
	root := doc["configuration"].(map[string]any)["root_module"].(map[string]any)
	if calls != nil {
		root["module_calls"] = calls
	}
	if sensitive != nil {
		declared := map[string]any{}
		for _, name := range sensitive {
			declared[name] = map[string]any{"sensitive": true}
		}
		root["variables"] = declared
	}
	return string(marshal(t, doc))
}

// blockRefs writes, in planOf's plan, the references of a block a resource writes as nested
// blocks - network_configuration { security_groups = ... } - as Terraform does: a list of
// blocks, each with the expressions of its attributes.
func blockRefs(t *testing.T, plan, address, block string, attrs refs) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(plan), &doc); err != nil {
		t.Fatal(err)
	}
	exprs := map[string]any{}
	for attr, r := range attrs {
		exprs[attr] = map[string]any{"references": r}
	}
	for _, r := range doc["configuration"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any) {
		if m := r.(map[string]any); m["address"] == address {
			m["expressions"].(map[string]any)[block] = []any{exprs}
		}
	}
	return string(marshal(t, doc))
}

// configBlocks writes, in planOf's plan, the expressions of the blocks a resource writes as
// nested blocks, block by block, as Terraform does.
func configBlocks(t *testing.T, plan, address, block string, blocks ...vals) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(plan), &doc); err != nil {
		t.Fatal(err)
	}
	var l []any
	for _, b := range blocks {
		l = append(l, map[string]any(b))
	}
	for _, r := range doc["configuration"].(map[string]any)["root_module"].(map[string]any)["resources"].([]any) {
		if m := r.(map[string]any); m["address"] == address {
			m["expressions"].(map[string]any)[block] = l
		}
	}
	return string(marshal(t, doc))
}

func asAny(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// sshGroup is a group of the account that opens SSH to the internet.
func sshGroup() res {
	return exists("aws_security_group.ssh", vals{"id": "sg-0ssh", "name": "ssh", "ingress": []any{ingress(22, "0.0.0.0/0")}})
}

// closedGroup is a group the plan creates that lets nothing in.
func closedGroup() res {
	return creates("aws_security_group.closed", vals{"name": "closed", "ingress": []any{}}, vals{"id": true, "arn": true}, nil)
}

// groupsCase is what web-1's groups are built from, past the group the plan creates for it.
type groupsCase struct {
	more      []string       // the references
	variables map[string]any // the root module's, with their values
	calls     map[string]any // module calls
	data      []res          // data sources read while planning
	created   []res          // more the plan creates
	sensitive []string       // the root module's variables the configuration marks sensitive
}

// webGroups is web-1, administrator in a public subnet, put by the plan in a group it
// creates, which lets nothing in, and in what else the list is built from: the account's
// group that opens SSH, where the reader follows it there. The plan creates a group that
// opens SSH as well, which a list built from what the reader cannot follow may hold.
func webGroups(t *testing.T, c groupsCase) string {
	t.Helper()
	base := with(webTier([]any{}, "igw-0a1", true), sshGroup())
	planned := replace(base, updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": nil}), vals{"vpc_security_group_ids": true},
		refs{"vpc_security_group_ids": append(refTo("aws_security_group.closed", "id"), c.more...)}))
	planned = with(with(planned, closedGroup(),
		creates("aws_security_group.open", vals{"name": "open", "ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true, "arn": true}, nil)),
		c.created...)
	return planWith(t, planOf(t, with(base, c.data...), planned), c.variables, c.calls, c.sensitive...)
}

// groupsModule is a module call groups whose output ids is written as given, with what the
// call passes (expressions) and the module's variables.
func groupsModule(output map[string]any, expressions, variables map[string]any) map[string]any {
	module := map[string]any{"outputs": map[string]any{"ids": map[string]any{"expression": output}}}
	if variables != nil {
		module["variables"] = variables
	}
	call := map[string]any{"module": module}
	if expressions != nil {
		call["expressions"] = expressions
	}
	return map[string]any{"groups": call}
}

// byName is web-1 naming its groups by name, as an instance outside a VPC does: two groups
// the plan creates, closed and open, their names configured or generated (name_prefix),
// and the list built from what is given.
func byName(generated bool, names []string, variables map[string]any) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := webTier([]any{}, "igw-0a1", true)
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": []any{}, "security_groups": nil}),
			vals{"security_groups": true}, refs{"security_groups": names}))
		for _, g := range []struct {
			name  string
			rules []any
		}{{"closed", []any{}}, {"open", []any{ingress(22, "0.0.0.0/0")}}} {
			name := g.name
			v, u := vals{"name": name, "vpc_id": "vpc-0a1", "ingress": g.rules, "egress": []any{}}, vals{"id": true, "arn": true, "owner_id": true}
			if generated {
				delete(v, "name")
				v["name_prefix"], u["name"] = name+"-", true
			}
			planned = with(planned, creates("aws_security_group."+name, v, u, nil))
		}
		return planWith(t, planOf(t, prior, planned), variables, nil)
	}
}

// privateSubnet is a subnet the plan creates, with a route table that leads nowhere outside
// the VPC.
func privateSubnet() []res {
	return []res{
		creates("aws_subnet.private", vals{"map_public_ip_on_launch": false}, vals{"id": true}, nil),
		creates("aws_route_table.private", vals{"route": []any{}}, vals{"id": true}, nil),
		creates("aws_route_table_association.private", vals{}, vals{"id": true, "subnet_id": true, "route_table_id": true},
			refs{"subnet_id": refTo("aws_subnet.private", "id"), "route_table_id": refTo("aws_route_table.private", "id")}),
	}
}

// behindEdge is the function orders-0, which holds the role web, behind the load balancer edge,
// which the plan puts in the groups and subnets given: the ones it is in now where nil.
func behindEdge(sgs, subnets []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := with(lbEdge(), exists("aws_lb_target_group.fn", vals{"arn": tgARN0, "id": tgARN0, "name": "tg-0", "target_type": "lambda"}))
		lb := vals{"arn": edgeLB, "id": edgeLB, "name": "edge", "internal": false, "load_balancer_type": "application",
			"security_groups": []any{"sg-0lb"}, "subnets": []any{"subnet-0a1"}}
		unknown, r := vals{}, refs{}
		if sgs != nil {
			lb["security_groups"], unknown["security_groups"], r["security_groups"] = nil, true, sgs
		}
		if subnets != nil {
			lb["subnets"], unknown["subnets"], r["subnets"] = nil, true, subnets
		}
		planned := with(replace(prior, updates("aws_lb.edge", lb, unknown, r)), privateSubnet()...)
		planned = with(planned, closedGroup(),
			creates("aws_lambda_function.f", vals{"function_name": "orders-0", "role": webRoleARN}, vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil),
			listenerTo("aws_lb_listener.l", 80, tgARN0, nil),
			creates("aws_lb_target_group_attachment.a", vals{"target_group_arn": tgARN0}, vals{"id": true, "target_id": true},
				refs{"target_id": refTo("aws_lambda_function.f", "arn")}))
		return planOf(t, prior, planned)
	}
}

// mappedEdge is the function orders-0, which holds the role web, behind the load balancer
// edge, which maps the private subnet subnet-0p1, its group open on 80. The plan maps the
// subnets given, the subnets the provider derives from the mapping known only after apply,
// or leaves the load balancer as it is (nil); it changes the load balancer in place, or
// with the actions given.
func mappedEdge(t *testing.T, mapping []string, actions ...string) string {
	fn := "arn:aws:lambda:eu-north-1:" + account + ":function:orders-0"
	lb := func(mapping ...string) vals {
		m := []any{}
		for _, sn := range mapping {
			m = append(m, vals{"subnet_id": sn})
		}
		return vals{"arn": edgeLB, "id": edgeLB, "name": "edge", "internal": false, "load_balancer_type": "application",
			"security_groups": []any{"sg-0lb"}, "subnet_mapping": m}
	}
	was := lb("subnet-0p1")
	was["subnets"] = []any{"subnet-0p1"}
	prior := with(webTier([]any{ingress(8080, "10.0.0.0/8")}, "igw-0a1", true),
		exists("aws_security_group.lb", vals{"id": "sg-0lb", "name": "edge", "ingress": []any{ingress(80, "0.0.0.0/0")}}),
		exists("aws_subnet.private", vals{"id": "subnet-0p1", "map_public_ip_on_launch": false}),
		exists("aws_route_table.private", vals{"id": "rtb-0p1", "route": []any{}}),
		exists("aws_route_table_association.private", vals{"id": "rtbassoc-p", "subnet_id": "subnet-0p1", "route_table_id": "rtb-0p1"}),
		exists("aws_lb.edge", was),
		exists("aws_lb_target_group.fn", vals{"arn": tgARN0, "id": tgARN0, "name": "tg-0", "target_type": "lambda"}),
		exists("aws_lambda_function.f", vals{"function_name": "orders-0", "role": webRoleARN, "arn": fn}),
		exists("aws_lb_listener.l", vals{"load_balancer_arn": edgeLB, "port": 80, "protocol": "HTTP",
			"default_action": []any{vals{"type": "forward", "target_group_arn": tgARN0}}}),
		exists("aws_lb_target_group_attachment.a", vals{"id": "a", "target_group_arn": tgARN0, "target_id": fn}))
	if mapping == nil {
		return planOf(t, prior, prior)
	}
	planned := updates("aws_lb.edge", lb(mapping...), vals{"subnets": true}, nil)
	if len(actions) > 0 {
		planned.actions = actions
	}
	return planOf(t, prior, replace(prior, planned))
}

// A load balancer's subnet_mapping written in a dynamic block whose for_each is known only
// after apply is planned, where the load balancer is changed in place, as the mapping it
// has: the provider keeps a set of blocks it cannot plan as it was, and marks only the
// subnets it derives from it known only after apply. Read as planned, the load balancer
// stayed in its private subnet, and a plan moving it into a public one passed. The mapping
// it had, beside subnets known only after apply, is noted; one the plan changes is read as
// planned, and a load balancer left as it is, or replaced - planned as one created, from no
// mapping - is not noted. One real plan: an application load balancer mapped to the subnets
// a data source finds on apply.
func TestALoadBalancerMappedAsItWasIsNotWhereItWillBe(t *testing.T) {
	r := verdict(t, realPlan(t, "lb-mapping-update.json"))
	if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, "aws_lb.web: the subnets it is in are known only after apply") {
		t.Errorf("a real plan: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	const (
		note  = "aws_lb.edge: the subnets it is in are known only after apply"
		route = "introduced: edge -> orders-0 -> web -> account-admin (effective)"
	)
	for _, c := range []struct {
		what    string
		mapping []string
		actions []string
		route   bool
		noted   bool
	}{
		{"the mapping it had, its subnets known only after apply", []string{"subnet-0p1"}, nil, false, true},
		{"moved into the public subnet", []string{"subnet-0a1"}, nil, true, false},
		{"moved into the public subnet as well", []string{"subnet-0p1", "subnet-0a1"}, nil, true, false},
		{"left as it is", nil, nil, false, false},
		{"replaced, with the mapping it had", []string{"subnet-0p1"}, []string{"delete", "create"}, false, false},
	} {
		r := verdict(t, mappedEdge(t, c.mapping, c.actions...))
		if has(routes(r), route) != c.route || strings.Contains(r.Incomplete, note) != c.noted {
			t.Errorf("%s: routes %v, incomplete %q - want the route %v, noted %v", c.what, routes(r), r.Incomplete, c.route, c.noted)
		}
	}
}

// apiService is the service api, whose tasks hold the role web, with a public address, put
// by the plan in the groups and subnets given: in the account's group that opens SSH, in
// web-1's public subnet, where nil.
func apiService(sgs, subnets []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := with(webTier([]any{}, "igw-0a1", true), sshGroup())
		nc := vals{"subnets": []any{"subnet-0a1"}, "security_groups": []any{"sg-0ssh"}, "assign_public_ip": true}
		unknown, exprs := vals{}, refs{}
		if sgs != nil {
			nc["security_groups"], unknown["security_groups"], exprs["security_groups"] = nil, true, sgs
		}
		if subnets != nil {
			nc["subnets"], unknown["subnets"], exprs["subnets"] = nil, true, subnets
		}
		svc := creates("aws_ecs_service.s", vals{"name": "api", "cluster": "arn:aws:ecs:eu-north-1:" + account + ":cluster/main",
			"task_definition": "app", "network_configuration": []any{nc}}, vals{"id": true, "network_configuration": []any{unknown}}, nil)
		planned := with(with(prior, privateSubnet()...), closedGroup(), taskDef("aws_ecs_task_definition.app", "app", webRoleARN, nil), svc)
		return blockRefs(t, planOf(t, prior, planned), "aws_ecs_service.s", "network_configuration", exprs)
	}
}

// appRule is app-1, administrator, in the group app, to which the plan writes an inline
// rule that lets in SSH from the groups given; web-1, open to the internet, is in web.
func appRule(sources []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := appTier()
		rule := vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{},
			"security_groups": nil, "self": false}
		planned := replace(prior, updates("aws_security_group.app", vals{"id": "sg-0app", "name": "app", "ingress": []any{rule}},
			vals{"ingress": []any{vals{"security_groups": true}}}, nil))
		return blockRefs(t, planOf(t, prior, with(planned, closedGroup())), "aws_security_group.app", "ingress", refs{"security_groups": sources})
	}
}

// openACL is a network ACL the plan creates that lets everything in, on IPv4 and IPv6,
// over the subnets given: web-1's, as a data source reads it, and one the plan creates.
// Laid over the account, whose ACL on web-1's subnet lets in only 443.
func openACL(subnets []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		letAllIn := []any{
			vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""},
			vals{"rule_no": 101, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "", "ipv6_cidr_block": "::/0"},
		}
		prior := with(adminRole(), exists("data.aws_subnet.web", vals{"id": "subnet-0live"}))
		planned := with(adminRole(), creates("aws_subnet.extra", vals{}, vals{"id": true}, nil),
			creates("aws_network_acl.open", vals{"ingress": letAllIn, "egress": []any{}}, vals{"id": true, "subnet_ids": true}, refs{"subnet_ids": subnets}))
		return planOf(t, prior, planned)
	}
}

const readDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`

// opsPolicies is web-1, open to the internet, holding the role ops, whose managed policies
// are the ones given: of those the plan creates, one that reads objects, and one that is
// administrator.
func opsPolicies(policies []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
		planned = with(planned,
			creates("aws_iam_policy.read", vals{"name": "read", "path": "/", "policy": readDoc}, vals{"arn": true, "id": true, "policy_id": true}, nil),
			creates("aws_iam_policy.admin", vals{"name": "admin", "path": "/", "policy": adminDoc}, vals{"arn": true, "id": true, "policy_id": true}, nil),
			creates("aws_iam_role.ops", vals{"name": "ops-0", "path": "/", "assume_role_policy": ec2Trust},
				vals{"arn": true, "id": true, "unique_id": true, "managed_policy_arns": true}, refs{"managed_policy_arns": policies}),
			creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/", "role": "ops-0"}, vals{"arn": true, "id": true, "unique_id": true}, nil))
		return planOf(t, prior, planned)
	}
}

// adminFor is web-1, open to the internet, holding the role ops, whose name AWS generates;
// the plan creates a role batch as well, and attaches an administrator policy to the roles
// given.
func adminFor(roles []string) func(t *testing.T) string {
	return func(t *testing.T) string {
		prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
		planned = with(planned,
			creates("aws_iam_role.ops", vals{"name_prefix": "ops-", "path": "/", "assume_role_policy": ec2Trust},
				vals{"arn": true, "id": true, "unique_id": true, "name": true}, nil),
			creates("aws_iam_role.batch", vals{"name": "batch", "path": "/", "assume_role_policy": ec2Trust}, vals{"arn": true, "id": true, "unique_id": true}, nil),
			creates("aws_iam_policy_attachment.admin", vals{"name": "admin", "policy_arn": adminARN}, vals{"id": true, "roles": true}, refs{"roles": roles}),
			creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/"}, vals{"arn": true, "id": true, "role": true, "unique_id": true},
				refs{"role": refTo("aws_iam_role.ops", "name")}))
		return planOf(t, prior, planned)
	}
}

func TestAListFollowedOnlyInPartLeavesTheVerdictUnknown(t *testing.T) {
	for _, c := range listCases() {
		t.Run(c.name, func(t *testing.T) {
			judge := func(plan string) impact.Result {
				if c.live != nil {
					return verdictLive(t, plan, c.live(t))
				}
				return verdict(t, plan)
			}
			// Followed whole, nothing is known only after apply; a rule between groups is
			// still noted for what outside the plan may use them.
			if r := judge(c.known(t)); !has(routes(r), c.route) || strings.Contains(r.Incomplete, "known only after apply") {
				t.Errorf("followed whole: routes = %v, incomplete %q; want %q, nothing known only after apply", routes(r), r.Incomplete, c.route)
			}
			if r := judge(c.ambiguous(t)); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, c.note) {
				t.Errorf("followed in part: routes = %v, incomplete %q; want no route and %q", routes(r), r.Incomplete, c.note)
			}
		})
	}
}

// listCases are the lists a reader reads members from: each a plan that follows them whole,
// which has a route, and one that follows them in part. TestAValueMadeUnknownNeverPasses
// starts from the whole ones.
func listCases() []settledCase {
	const web = "introduced: web-1 -> web -> account-admin (effective)"
	const groupsNote = "aws_instance.web: its security groups are known only after apply"
	ssh := refTo("aws_security_group.ssh", "id")
	followed := func(t *testing.T) string { return webGroups(t, groupsCase{more: ssh}) }
	inPart := func(c groupsCase) func(t *testing.T) string {
		return func(t *testing.T) string { return webGroups(t, c) }
	}
	return []settledCase{
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a local value", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"local.groups"}})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a module's instance picked by an expression", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"module.groups"}})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, each.value", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"each.value"}})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a data source read at apply", known: followed,
			ambiguous: inPart(groupsCase{more: refTo("data.aws_security_group.late", "id")})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a data source of another type", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"data.aws_security_groups.ssh.ids", "data.aws_security_groups.ssh"},
				data: []res{exists("data.aws_security_groups.ssh", vals{"id": "eu-north-1", "ids": []any{"sg-0ssh"}})}})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a module output built from a local value", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"module.groups.ids", "module.groups"},
				calls: groupsModule(map[string]any{"references": []any{"local.ids"}}, nil, nil)})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a module variable passed a local value", known: followed,
			ambiguous: inPart(groupsCase{more: []string{"module.groups.ids", "module.groups"},
				calls: groupsModule(map[string]any{"references": []any{"var.ids"}},
					map[string]any{"ids": map[string]any{"references": []any{"local.ids"}}}, map[string]any{"ids": map[string]any{}})})}, web, groupsNote},
		{ambiguity{name: "aws_instance: vpc_security_group_ids, a root variable marked sensitive",
			known: inPart(groupsCase{more: []string{"var.groups"}, variables: map[string]any{"groups": []any{"sg-0ssh"}}}),
			ambiguous: inPart(groupsCase{more: []string{"var.groups"}, variables: map[string]any{"groups": []any{"sg-0ssh"}},
				sensitive: []string{"groups"}})}, web, groupsNote},
		{ambiguity{name: "aws_instance: security_groups, a name no group of the plan has",
			known:     byName(true, append(refTo("aws_security_group.closed", "name"), refTo("aws_security_group.open", "name")...), nil),
			ambiguous: byName(true, append(refTo("aws_security_group.closed", "name"), "var.legacy"), map[string]any{"legacy": []any{"legacy-ssh"}})},
			web, groupsNote},
		{ambiguity{name: "aws_security_group: an inline rule's security_groups",
			known:     appRule(append(refTo("aws_security_group.web", "id"), refTo("aws_security_group.closed", "id")...)),
			ambiguous: appRule(append(refTo("aws_security_group.closed", "id"), "local.sources"))},
			"introduced: web-1 -> app-1 -> app -> account-admin (effective)", "aws_security_group.app: its ingress rules are known only after apply"},
		{ambiguity{name: "aws_lb: security_groups",
			known:     behindEdge(append(refTo("aws_security_group.closed", "id"), refTo("aws_security_group.lb", "id")...), nil),
			ambiguous: behindEdge(append(refTo("aws_security_group.closed", "id"), "local.edge_groups"), nil)},
			"introduced: edge -> orders-0 -> web -> account-admin (effective)", "aws_lb.edge: its security groups are known only after apply"},
		{ambiguity{name: "aws_lb: subnets",
			known:     behindEdge(nil, append(refTo("aws_subnet.private", "id"), refTo("aws_subnet.web", "id")...)),
			ambiguous: behindEdge(nil, append(refTo("aws_subnet.private", "id"), "local.public_subnets"))},
			"introduced: edge -> orders-0 -> web -> account-admin (effective)", "aws_lb.edge: the subnets it is in are known only after apply"},
		{ambiguity{name: "aws_ecs_service: security_groups",
			known:     apiService(append(refTo("aws_security_group.closed", "id"), ssh...), nil),
			ambiguous: apiService(append(refTo("aws_security_group.closed", "id"), "local.api_groups"), nil)},
			"introduced: api -> web -> account-admin (effective)", "aws_ecs_service.s: its security groups are known only after apply"},
		{ambiguity{name: "aws_ecs_service: subnets",
			known:     apiService(nil, append(refTo("aws_subnet.private", "id"), refTo("aws_subnet.web", "id")...)),
			ambiguous: apiService(nil, append(refTo("aws_subnet.private", "id"), "local.public_subnets"))},
			"introduced: api -> web -> account-admin (effective)", "aws_ecs_service.s: the subnets it is in are known only after apply"},
		{ambiguity{name: "aws_network_acl: subnet_ids (laid over the account)",
			known:     openACL(append(refTo("data.aws_subnet.web", "id"), refTo("aws_subnet.extra", "id")...)),
			ambiguous: openACL(append(refTo("aws_subnet.extra", "id"), "local.web_subnets")),
			live:      func(t *testing.T) []byte { return sharedWeb(t, []any{perm(22, "0.0.0.0/0")}, true, 443) }},
			web, "aws_network_acl.open: the subnets it applies to are known only after apply"},
		{ambiguity{name: "aws_iam_role: managed_policy_arns",
			known:     opsPolicies(append(refTo("aws_iam_policy.read", "arn"), refTo("aws_iam_policy.admin", "arn")...)),
			ambiguous: opsPolicies(append(refTo("aws_iam_policy.read", "arn"), "local.extra_policies"))},
			"introduced: web-1 -> ops-0 -> account-admin (effective)", "aws_iam_role.ops: its managed policies are known only after apply"},
		{ambiguity{name: "aws_iam_policy_attachment: roles",
			known:     adminFor(append(refTo("aws_iam_role.batch", "name"), refTo("aws_iam_role.ops", "name")...)),
			ambiguous: adminFor(append(refTo("aws_iam_role.batch", "name"), "local.admin_roles"))},
			"introduced: web-1 -> planned:aws_iam_role.ops -> account-admin (effective)",
			"aws_iam_policy_attachment.admin: the roles or users it attaches to are known only after apply"},
	}
}

func TestAListBuiltFromWhatThePlanHoldsIsReadWhole(t *testing.T) {
	const web = "introduced: web-1 -> web -> account-admin (effective)"
	sshIDs := []any{"sg-0ssh"}
	outputOfVar := map[string]any{"references": []any{"var.ids"}}
	for _, c := range []struct {
		name string
		plan func(t *testing.T) string
	}{
		{"a root variable", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"var.groups"}, variables: map[string]any{"groups": sshIDs}})
		}},
		{"a field of a root variable", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"var.network.groups", "var.network"},
				variables: map[string]any{"network": map[string]any{"groups": sshIDs, "tier": "web"}}})
		}},
		{"a root variable's map, by a key the plan does not keep", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"var.by_tier", "each.key"},
				variables: map[string]any{"by_tier": map[string]any{"web": sshIDs, "db": []any{"sg-0a1"}}}})
		}},
		{"a module output written as a constant", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"module.groups.ids", "module.groups"},
				calls: groupsModule(map[string]any{"constant_value": sshIDs}, nil, nil)})
		}},
		{"a constant a module call passes", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"module.groups.ids", "module.groups"},
				calls: groupsModule(outputOfVar, map[string]any{"ids": map[string]any{"constant_value": sshIDs}}, map[string]any{"ids": map[string]any{}})})
		}},
		{"a module variable's default", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: []string{"module.groups.ids", "module.groups"},
				calls: groupsModule(outputOfVar, nil, map[string]any{"ids": map[string]any{"default": sshIDs}})})
		}},
		{"a data source of the list's type, read while planning", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: refTo("data.aws_security_group.ssh", "id"),
				data: []res{exists("data.aws_security_group.ssh", vals{"id": "sg-0ssh", "name": "ssh"})}})
		}},
		{"every instance a reference by count.index names", func(t *testing.T) string {
			return webGroups(t, groupsCase{more: byCount("aws_security_group.tier"), created: []res{
				creates("aws_security_group.tier[0]", vals{"name": "tier-0", "ingress": []any{}}, vals{"id": true, "arn": true}, nil),
				creates("aws_security_group.tier[1]", vals{"name": "tier-1", "ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true, "arn": true}, nil),
			}})
		}},
		{"a group named as configured", byName(false, append(refTo("aws_security_group.closed", "name"), refTo("aws_security_group.open", "name")...), nil)},
		{"a group named by the name AWS generates", byName(true, append(refTo("aws_security_group.closed", "name"), refTo("aws_security_group.open", "name")...), nil)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if r := verdict(t, c.plan(t)); !has(routes(r), web) || r.Incomplete != "" {
				t.Errorf("routes = %v, incomplete %q; want %q, nothing unknown", routes(r), r.Incomplete, web)
			}
		})
	}
}

// What a variable the configuration marks sensitive holds is not read, nor written anywhere
// the reading leads: not in the change, not in what the verdict says. A list built from it
// is noted, as one built from what the reader cannot follow is.
func TestASensitiveVariableIsNotRead(t *testing.T) {
	const secret = "sg-0do-not-print"
	plan := webGroups(t, groupsCase{more: []string{"var.groups"}, variables: map[string]any{"groups": []any{secret}}, sensitive: []string{"groups"}})
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	if read := string(marshal(t, ch)); strings.Contains(read, secret) {
		t.Errorf("the change holds the sensitive value: %s", read)
	}
	r := verdict(t, plan)
	if said := string(marshal(t, r)); strings.Contains(said, secret) {
		t.Errorf("the verdict holds the sensitive value: %s", said)
	}
	if !strings.Contains(r.Incomplete, "aws_instance.web: its security groups are known only after apply") {
		t.Errorf("incomplete %q: the list built from the variable is not noted", r.Incomplete)
	}
}

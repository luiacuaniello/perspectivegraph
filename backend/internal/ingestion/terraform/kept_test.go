package terraform_test

// The AWS provider plans with the legacy plugin SDK. A set or list the configuration
// writes, but the provider fills where it does not - an instance's groups, a group's rules,
// a route table's routes, a network ACL's entries and subnets, a role's managed policies, a
// load balancer's subnets and groups - is taken, when the whole of its value is known only
// after apply, for one the configuration leaves out: a resource the plan changes in place is
// planned with the list it has, unmarked. Terraform, which lets that SDK plan so, plans the
// resource again on apply, with the value known, and stops on it where the list would change
// ("Provider produced inconsistent final plan"): the list changes when the apply is run
// again, from a new plan. Read as planned, the list stayed as it was, and the gate passed the
// plan that led to that change. What makes the whole of a value known only after apply is how
// it is written: a for expression over a list that is, concat with one, a conditional whose
// results differ in length, a data source read at apply; a conditional whose results are as
// long as each other the provider plans as unknown.

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
)

// notes are all a plan leaves unknown until it is applied: a verdict names the first few.
func notes(t *testing.T, plan string) []string {
	t.Helper()
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	return ch.Unknown
}

// keptCase is web-1, administrator in a public subnet, in a group that lets nothing in,
// beside the account's group that opens SSH; the plan changes it in place - a tag - with
// the groups given, written from the references given.
type keptCase struct {
	what      string
	groups    []any    // as planned
	from      []string // the references they are written from
	actions   []string // the plan's, where it does not change web-1 in place
	estate    []res    // more the account holds, which the plan leaves as it is...
	changes   []res    // ...or changes, or creates
	data      []res    // data sources read while planning
	variables map[string]any
	calls     map[string]any
	edit      func(doc map[string]any) // what else the plan says
	route     bool
	noted     bool
}

func keptWeb(t *testing.T, c keptCase) string {
	t.Helper()
	prior := with(with(webTier([]any{}, "igw-0a1", true), sshGroup()), c.estate...)
	web := updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": c.groups, "tags": vals{"Name": "web-1", "Tier": "web"}}),
		nil, refs{"vpc_security_group_ids": c.from})
	if c.actions != nil {
		web.actions = c.actions
	}
	planned := replace(prior, web)
	for _, ch := range c.changes {
		if slices.ContainsFunc(prior, func(r res) bool { return r.addr == ch.addr }) {
			planned = replace(planned, ch)
		} else {
			planned = with(planned, ch)
		}
	}
	doc := parsePlan(t, planWith(t, planOf(t, with(prior, c.data...), planned), c.variables, c.calls))
	if c.edit != nil {
		c.edit(doc)
	}
	return string(marshal(t, doc))
}

// madeBy says the plan was written by the Terraform version given, which says, from 1.2 on,
// what its changes are built from (relevant), and leaves that out where it is nothing.
func madeBy(version string, relevant ...any) func(doc map[string]any) {
	return func(doc map[string]any) {
		doc["terraform_version"] = version
		if relevant != nil {
			doc["relevant_attributes"] = relevant
		}
	}
}

func relevant(resource string, attribute ...any) map[string]any {
	return map[string]any{"resource": resource, "attribute": attribute}
}

// webChange is web-1's change in the plan.
func webChange(doc map[string]any) map[string]any {
	for _, rc := range listAt(doc, "resource_changes") {
		if rc := rc.(map[string]any); rc["address"] == "aws_instance.web" {
			return rc["change"].(map[string]any)
		}
	}
	return nil
}

// eachFrom writes web-1 with for_each, from the references given.
func eachFrom(from ...any) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, cr := range listAt(doc, "configuration", "root_module", "resources") {
			if cr := cr.(map[string]any); cr["address"] == "aws_instance.web" {
				cr["for_each_expression"] = map[string]any{"references": from}
			}
		}
	}
}

// A list planned as it was, written from a value known only after apply, is read as known
// only after apply: noted, as one Terraform marks so. One real plan, by Terraform 1.15.8 and
// the AWS provider 6.68.0: two data sources it reads on apply, since they depend on a group
// the plan retags, and each list of a web tier written from them - with the values they find
// written instead, the same configuration puts the instance in the group open to SSH, routes
// its subnet to the internet, lets SSH through its ACL and makes its role administrator.
//
// Only a list the plan changes in place is planned so: one it leaves as it is is not applied,
// and keeps what it has; one it creates or replaces is planned from nothing, as known only
// after apply. One the plan changes is read as planned. Whether a value is known only after
// apply is followed through what the plan holds - resources, data sources, variables, module
// calls and outputs, for_each - and a local value, which it does not hold, is known when the
// plan says each value its changes are built from is: relevant_attributes, which Terraform
// writes from 1.2 on, and leaves out when there is none.
func TestAListPlannedAsItWasIsKnownOnlyAfterApply(t *testing.T) {
	plan := realPlan(t, "kept-update.json")
	if r := verdict(t, plan); len(r.Blocking) != 0 || r.Incomplete == "" {
		t.Errorf("a real plan: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	got := notes(t, plan)
	for _, want := range []string{
		"aws_instance.web: its security groups are known only after apply",
		"aws_security_group.web: its ingress rules are known only after apply",
		"aws_route_table.app: its routes are known only after apply",
		"aws_network_acl.app: its ingress entries are known only after apply",
		"aws_iam_role.web: its managed policies are known only after apply",
		"aws_lb.web: its security groups are known only after apply",
		"aws_lb.web: the subnets it is in are known only after apply",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("a real plan: no note %q in %q", want, got)
		}
	}

	const (
		route = "introduced: web-1 -> web -> account-admin (effective)"
		note  = "aws_instance.web: its security groups are known only after apply"
	)
	was, will := []any{"sg-0a1"}, []any{"sg-0a1", "sg-0ssh"}
	later := []string{"data.aws_security_groups.web.ids", "data.aws_security_groups.web"}
	local := []string{"local.groups"}
	// picked by whether web-1's subnet is public: known, and not a group, so a reader cannot
	// follow the list to all it holds, and one read as known only after apply is noted
	picked := func(from ...string) []string {
		return append(from, refTo("aws_subnet.web", "map_public_ip_on_launch")...)
	}
	bastion := exists("aws_instance.bastion", vals{"id": "i-0b1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": was,
		"private_ip": "10.0.1.11", "tags": vals{"Name": "bastion"}})
	bastionKept := updates("aws_instance.bastion", vals{"id": "i-0b1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": was,
		"private_ip": "10.0.1.11", "tags": vals{"Name": "bastion", "Tier": "web"}}, nil, refs{"vpc_security_group_ids": later})
	asBastion := refTo("aws_instance.bastion", "vpc_security_group_ids")
	newGroup := creates("aws_security_group.new", vals{"name": "new", "ingress": []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp"}}},
		vals{"id": true, "arn": true, "ingress": []any{vals{"cidr_blocks": true}}}, nil)
	extra := exists("aws_security_group.extra", vals{"id": "sg-0x1", "name": "extra", "ingress": []any{ingress(22, "0.0.0.0/0")},
		"tags": vals{"Tier": "bastion"}})
	extraRetagged := updates("aws_security_group.extra", vals{"id": "sg-0x1", "name": "extra", "ingress": []any{ingress(22, "0.0.0.0/0")},
		"tags": vals{"Tier": "web"}}, vals{"tags_all": true}, nil)
	extraKept := updates("aws_security_group.extra", vals{"id": "sg-0x1", "name": "extra", "ingress": []any{ingress(22, "0.0.0.0/0")},
		"tags": vals{"Tier": "web"}}, nil, refs{"ingress": later})
	for _, c := range []keptCase{
		{what: "as it was, from a data source read at apply", groups: was, from: later, noted: true},
		{what: "as it was, from a data source read at apply, nothing marked known only after apply", groups: was, from: later,
			edit: func(doc map[string]any) { webChange(doc)["after_unknown"] = nil }, noted: true},
		{what: "as it was, the plan holding no configuration of it", groups: was, from: later, edit: func(doc map[string]any) {
			root := doc["configuration"].(map[string]any)["root_module"].(map[string]any)
			root["resources"] = slices.DeleteFunc(asList(root["resources"]), func(cr any) bool { return cr.(map[string]any)["address"] == "aws_instance.web" })
		}},
		{what: "the groups it will be in", groups: will, from: append(refTo("aws_security_group.web", "id"), refTo("aws_security_group.ssh", "id")...), route: true},
		{what: "left as it is", groups: was, from: later, actions: []string{"no-op"}},
		{what: "replaced, as it was, from a local value", groups: was, from: local, actions: []string{"delete", "create"}},
		{what: "changed by the plan, from a local value", groups: will, from: local, route: true},
		{what: "as it was, from a data source read while planning", groups: was, from: later,
			data: []res{exists("data.aws_security_groups.web", vals{"id": "eu-north-1", "ids": was})}},
		{what: "as it was, from a local value, by Terraform 1.1", groups: was, from: local, edit: madeBy("1.1.9"), noted: true},
		{what: "as it was, from a local value, built from nothing, by Terraform 1.2", groups: was, from: local, edit: madeBy("1.2.0")},
		{what: "as it was, from a local value, built from nothing, by Terraform 2", groups: was, from: local, edit: madeBy("2.0.0")},
		{what: "as it was, from a local value, built from what is known", groups: was, from: local,
			edit: madeBy("1.15.8", relevant("aws_security_group.web", "id"))},
		{what: "as it was, from a local value, built from a data source read at apply", groups: was, from: local,
			edit: madeBy("1.15.8", relevant("aws_security_group.web", "id"), relevant("data.aws_security_groups.web", "ids")), noted: true},
		{what: "as it was, from a local value, built from a group the plan creates", groups: was, from: local, changes: []res{newGroup},
			edit: madeBy("1.15.8", relevant("aws_security_group.new", "id")), noted: true},
		{what: "as it was, from a local value, built from a rule of a group the plan creates", groups: was, from: local, changes: []res{newGroup},
			edit: madeBy("1.15.8", relevant("aws_security_group.new", "ingress", 0, "cidr_blocks")), noted: true},
		{what: "as it was, from a local value, built from a rule of a group the plan creates that it knows", groups: was, from: local, changes: []res{newGroup},
			edit: madeBy("1.15.8", relevant("aws_security_group.new", "ingress", 0, "from_port"))},
		{what: "as it was, from a root variable", groups: was, from: []string{"var.groups"}, variables: map[string]any{"groups": was}},
		{what: "as it was, from each.value, for_each from a data source read at apply", groups: was, from: []string{"each.value"},
			edit: eachFrom("data.aws_security_groups.web.ids", "data.aws_security_groups.web"), noted: true},
		{what: "as it was, from each.value, for_each from a root variable", groups: was, from: []string{"each.value"},
			edit: eachFrom("var.groups"), variables: map[string]any{"groups": map[string]any{"web": was}}},
		{what: "as it was, from each.value, with no for_each the plan holds", groups: was, from: []string{"each.value"}, noted: true},
		{what: "as it was, from each.key, for_each from a data source read at apply", groups: was, from: []string{"each.key"},
			edit: eachFrom("data.aws_security_groups.web.ids", "data.aws_security_groups.web")},
		{what: "as it was, from a module output built from a data source read at apply", groups: was, from: []string{"module.groups.ids", "module.groups"},
			calls: groupsModule(map[string]any{"references": []any{"data.aws_security_groups.web.ids", "data.aws_security_groups.web"}}, nil, nil), noted: true},
		{what: "as it was, from a module variable passed a data source read at apply", groups: was, from: []string{"module.groups.ids", "module.groups"},
			calls: groupsModule(map[string]any{"references": []any{"var.ids"}},
				map[string]any{"ids": map[string]any{"references": []any{"data.aws_security_groups.web.ids", "data.aws_security_groups.web"}}}, nil), noted: true},
		{what: "as it was, from a module variable passed a constant, picked by whether its subnet is public", groups: was,
			from:  picked("module.groups.ids", "module.groups"),
			calls: groupsModule(map[string]any{"references": []any{"var.ids"}}, map[string]any{"ids": map[string]any{"constant_value": was}}, nil)},
		{what: "as it was, from a module output written as a constant, picked by whether its subnet is public", groups: was,
			from: picked("module.groups.ids", "module.groups"), calls: groupsModule(map[string]any{"constant_value": was}, nil, nil)},
		{what: "as it was, from a module variable passed a data source read while planning, picked by whether its subnet is public", groups: was,
			from: picked("module.groups.ids", "module.groups"),
			calls: groupsModule(map[string]any{"references": []any{"var.ids"}},
				map[string]any{"ids": map[string]any{"references": []any{"data.aws_security_groups.web.ids", "data.aws_security_groups.web"}}}, nil),
			data: []res{exists("data.aws_security_groups.web", vals{"id": "eu-north-1", "ids": was})}},
		{what: "as it was, from a module the plan holds no configuration of", groups: was, from: []string{"module.other.ids", "module.other"},
			calls: groupsModule(map[string]any{"constant_value": was}, nil, nil), noted: true},
		{what: "as it was, from an output the module does not have", groups: was, from: []string{"module.groups.other", "module.groups"},
			calls: groupsModule(map[string]any{"constant_value": was}, nil, nil), noted: true},
		{what: "as it was, from another instance's groups, planned as they were", groups: was, from: asBastion,
			estate: []res{bastion}, changes: []res{bastionKept}, noted: true},
		{what: "as it was, from another instance's groups, known", groups: was, from: asBastion, estate: []res{bastion}},
		{what: "as it was, from a for expression over a group, by what is known only after apply", groups: was, from: []string{"aws_security_group.extra"},
			estate: []res{extra}, changes: []res{extraRetagged}, route: true},
		{what: "as it was, from a for expression over a group whose rules are planned as they were, picked by whether its subnet is public", groups: was,
			from: picked("aws_security_group.extra"), estate: []res{extra}, changes: []res{extraKept}, noted: true},
		{what: "as it was, from a for expression over a group that is known, picked by whether its subnet is public", groups: was,
			from: picked("aws_security_group.extra"), estate: []res{extra}, changes: []res{
				updates("aws_security_group.extra", vals{"id": "sg-0x1", "name": "extra", "ingress": []any{ingress(22, "0.0.0.0/0")}, "tags": vals{"Tier": "web"}}, nil, nil)}},
		{what: "as it was, from a data source read while planning, by count.index", groups: was, from: append(later, "count.index"),
			data: []res{exists("data.aws_security_groups.web", vals{"id": "eu-north-1", "ids": was})}},
		{what: "as it was, from a conditional on the tags of a group the plan retags, and a data source read while planning", groups: was,
			from: append(refTo("aws_security_group.extra", "tags"), later...), estate: []res{extra}, changes: []res{extraRetagged},
			data: []res{exists("data.aws_security_groups.web", vals{"id": "eu-north-1", "ids": was})}},
		{what: "as it was, from a resource counted to none", groups: was, from: refTo("aws_security_group.none", "id")},
		{what: "as it was, from a list a resource the plan creates fills", groups: was, from: refTo("aws_network_interface.new", "security_groups"),
			changes: []res{creates("aws_network_interface.new", vals{"subnet_id": "subnet-0a1"}, vals{"id": true, "security_groups": true}, nil)}, noted: true},
	} {
		r := verdict(t, keptWeb(t, c))
		if has(routes(r), route) != c.route || strings.Contains(r.Incomplete, note) != c.noted {
			t.Errorf("%s: routes %v, incomplete %q - want the route %v, noted %v", c.what, routes(r), r.Incomplete, c.route, c.noted)
		}
	}
}

// A network ACL that lets nothing in, written to cover the subnets a data source finds on
// apply, is planned, changed in place, as covering the subnets it covers. A subnet the plan
// takes out of it is covered on apply by its VPC's default ACL, which lets everything in;
// read as planned, the ACL kept the internet out of it still, and a plan opening SSH to an
// administrator's instance passed. Read as covering the fewest subnets it could, it covers
// none, and the route is found. One real plan: the plan takes the Locked tag off a public
// subnet, and the ACL covers the subnets tagged so.
func TestAnACLPlannedOnTheSubnetsItHadMayCoverNone(t *testing.T) {
	r := verdict(t, realPlan(t, "kept-acl-subnets.json"))
	if !has(routes(r), "introduced: web-1 -> web -> account-admin (effective)") {
		t.Errorf("a real plan: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// A VPC's default ACL holds only the entries its configuration writes: the provider removes
// the others. Entries written in a dynamic block whose for_each is known only after apply
// are planned as known only after apply, and the configuration the plan holds leaves the
// block out. Read as the entries the configuration writes, none, the ACL let nothing in, and
// a plan letting SSH in to a public subnet passed. They are noted; entries written one by one
// are read, and an ACL the plan adopts with none written lets nothing in. One real plan: the
// default ACL lets SSH in for each subnet a data source finds on apply.
func TestADefaultACLsEntriesInADynamicBlockAreNoted(t *testing.T) {
	const note = "aws_default_network_acl.main: its ingress entries are known only after apply"
	if r := verdict(t, realPlan(t, "default-acl-dynamic.json")); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, note) {
		t.Errorf("a real plan: routes %v, incomplete %q", routes(r), r.Incomplete)
	}

	const route = "introduced: web-1 -> web -> account-admin (effective)"
	ssh := vals{"rule_no": 100, "action": "allow", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}
	acl := func(entries any) vals {
		return vals{"id": "acl-0d1", "default_network_acl_id": "acl-0d1", "vpc_id": "vpc-0a1", "subnet_ids": []any{"subnet-0a1"},
			"ingress": entries, "egress": []any{}}
	}
	prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", true),
		exists("aws_default_network_acl.main", acl([]any{})))
	for _, c := range []struct {
		what   string
		acl    res
		blocks bool // the entries written one by one
		route  bool
		noted  bool
	}{
		{"its entries in a dynamic block", updates("aws_default_network_acl.main", acl(nil), vals{"ingress": true}, nil), false, false, true},
		{"its entries written one by one", updates("aws_default_network_acl.main", acl([]any{ssh}), nil, nil), true, true, false},
		{"adopted, none written", creates("aws_default_network_acl.main", acl([]any{}), vals{"id": true}, nil), false, false, false},
	} {
		plan := planOf(t, prior, replace(prior, c.acl))
		if c.blocks {
			plan = blockRefs(t, plan, "aws_default_network_acl.main", "ingress", refs{})
		}
		r := verdict(t, plan)
		if has(routes(r), route) != c.route || strings.Contains(r.Incomplete, note) != c.noted {
			t.Errorf("%s: routes %v, incomplete %q - want the route %v, noted %v", c.what, routes(r), r.Incomplete, c.route, c.noted)
		}
	}
}

// A list the plan changes, planned instead as the one its resource has - the way the
// provider plans one written from a value known only after apply - can take a route away,
// but never the verdict: the gate answers UNKNOWN, and never PASS. As
// TestAValueMadeUnknownNeverPasses holds every reader to a value made unknown, this holds
// them to a list planned as it was: each list each settled case changes in place - to one
// it knows, or to one known only after apply that the reader follows - one at a time,
// written as well from a data source read at apply, as concat writes it. A list of blocks
// written one by one is as long as written, and the provider plans it.
func TestAListPlannedAsItWasNeverPasses(t *testing.T) {
	lists, plans := 0, 0
	for _, c := range append(referenceCases(), listCases()...) {
		t.Run(c.name, func(t *testing.T) {
			if c.seedUsers {
				iam.SetSeedIAMUsers(true)
				t.Cleanup(func() { iam.SetSeedIAMUsers(false) })
			}
			judge := func(plan string) impact.Result {
				if c.live != nil {
					return verdictLive(t, plan, c.live(t))
				}
				return verdict(t, plan)
			}
			base := c.known(t)
			if r := judge(base); len(r.Blocking) == 0 {
				t.Fatalf("the settled plan has no route: %v", routes(r))
			} else if r.Incomplete != "" {
				t.Skipf("the settled plan is incomplete already (%q): nothing planned in it can pass", r.Incomplete)
			}
			plans++
			var passed []string
			for _, m := range keptLists(t, base) {
				lists++
				if r := judge(m.plan); r.Analysed && r.Incomplete == "" && len(r.Blocking) == 0 {
					passed = append(passed, m.what)
				}
			}
			if len(passed) > 0 {
				t.Errorf("planned as it was, each of these turns the verdict into PASS:\n  %s", strings.Join(passed, "\n  "))
			}
		})
	}
	if lists < 10 {
		t.Errorf("only %d lists planned as they were, from %d settled plans; the test needs more to stand on", lists, plans)
	}
	t.Logf("%d lists planned as they were, from %d settled plans", lists, plans)
}

// keptLists plans each list a plan's root-module resources change in place as the one the
// resource has, one at a time: one the plan changes to another it knows, and one it marks
// known only after apply.
func keptLists(t *testing.T, plan string) []mutation {
	t.Helper()
	doc := parsePlan(t, plan)
	had := map[string]map[string]any{}
	for _, r := range listAt(doc, "prior_state", "values", "root_module", "resources") {
		if r, ok := r.(map[string]any); ok {
			addr, _ := r["address"].(string)
			had[addr], _ = r["values"].(map[string]any)
		}
	}
	var out []mutation
	for _, res := range resourcesOf(doc) {
		addr, _ := res["address"].(string)
		was, existed := had[addr]
		if res["mode"] == "data" || !existed {
			continue
		}
		values, _ := res["values"].(map[string]any)
		unknown := afterUnknown(doc, addr)
		for _, attr := range slices.Sorted(maps.Keys(was)) {
			old, listed := was[attr].([]any)
			list, isList := values[attr].([]any)
			if !listed || (isList && reflect.DeepEqual(list, old)) || (!isList && unknown[attr] != true) {
				continue
			}
			if _, blocks := exprsOf(doc, baseOf(addr))[attr].([]any); blocks {
				continue
			}
			w := newWorld(t, doc)
			if w.kept(addr, attr, old) {
				out = append(out, mutation{addr + "." + attr, w.plan()})
			}
		}
	}
	return out
}

// afterUnknown is what the plan marks known only after apply in the instance at addr.
func afterUnknown(doc map[string]any, addr string) map[string]any {
	for _, rc := range listAt(doc, "resource_changes") {
		if rc := rc.(map[string]any); rc["address"] == addr {
			change, _ := rc["change"].(map[string]any)
			au, _ := change["after_unknown"].(map[string]any)
			return au
		}
	}
	return nil
}

// kept plans the list at attr of the instance at addr as the one it has, written from what
// it was written from and a data source read at apply, and the instance changed in place.
// One the plan creates or replaces the provider plans from nothing: kept reports false.
func (w *world) kept(addr, attr string, had []any) bool {
	w.t.Helper()
	var change map[string]any
	for _, rc := range listAt(w.doc, "resource_changes") {
		if rc := rc.(map[string]any); rc["address"] == addr {
			change, _ = rc["change"].(map[string]any)
		}
	}
	cr := w.config(baseOf(addr))
	if change == nil || cr == nil {
		return false
	}
	if acts := asList(change["actions"]); slices.Contains(acts, any("create")) || slices.Contains(acts, any("delete")) {
		return false
	}
	for _, r := range resourcesOf(w.doc) {
		if r["address"] == addr {
			r["values"].(map[string]any)[attr] = deepCopy(had)
		}
	}
	if after, ok := change["after"].(map[string]any); ok {
		after[attr] = deepCopy(had)
	}
	if au, ok := change["after_unknown"].(map[string]any); ok {
		delete(au, attr)
	}
	change["actions"] = []any{"update"}
	exprs := cr["expressions"].(map[string]any)
	written, _ := exprs[attr].(map[string]any)
	exprs[attr] = map[string]any{"references": append(asList(written["references"]), laterRefs...)}
	return true
}

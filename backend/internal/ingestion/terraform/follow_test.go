package terraform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// Following references has to grow with the plan as well, whatever shape its author gives
// it: the reader once took 73 s for one instance whose subnet was built from 40,000 subnets
// (an 818 KiB plan), comparing each reference with every other; 9 s for one group with
// 2,000 inline rules, parsing all of them again for each rule read; and 43 s for a 21 KiB
// plan of twelve layers, each resource built from the four of the layer below, following
// each way of reaching a resource again: four times as long for each layer, hours at the
// sixteen where maxDepth stops it.
//
// Each shape below is read at two sizes, four times apart, and the heap bytes reading
// allocates are compared, as TestReadingAPlanGrowsWithItsSize compares them (see there for
// why bytes and not a clock): four times the bytes when reading is linear, sixteen when it
// is quadratic, and any growth past 8 fails. The names are long on purpose: a
// concatenation under 32 bytes is built on the stack and allocates nothing, and the
// reference compared with every other, or the module looked for among every resource,
// would not show. Each shape must also be read, not refused: the densest of them, as many
// groups for each instance as AWS allows deep in a module, takes a step for every ten
// bytes of the plan, under the budget of one for every two (followBudget), and is read
// large enough, 1.9 MB, for its bytes and not stepFloor to make most of that budget.
//
// What allocates nothing is not seen: a search of the module's configuration for each
// resource (configOf) costs the square of a module's blocks in time only, and the shape
// that would show it - a block for each instance - is here to say it grows linearly in
// bytes, no more. What the budget counts is seen even when it allocates nothing: a reading
// that takes more steps than its budget is refused, and the test fails.
//
// The last four are plans Terraform writes. One that creates many resources and refers to
// them by count.index or each.key lists each such reference as the whole resource - the
// index is an expression, and the plan does not keep it - so every instance of the block
// that refers follows it to every instance referred to. Worked out for each instance, a
// thousand security groups with a rule each between two of them, two thousand IAM policies
// each attached by its key, or as many instances registered as targets by count.index, cost
// the square of the plan and were refused (resolvedFor). And a reference that names its
// instance by key, aws_instance.web[7], looked for it among every instance of the resource:
// n of them cost n² as well (byKey).
func TestFollowingReferencesGrowsWithThePlan(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int
		plan func(*testing.T, int) []byte
	}{
		{"one expression's references", 1000, manyReferences},
		{"a group's inline rules", 250, manyRules},
		{"a block for each instance", 1000, blockPerInstance},
		{"a module's outputs", 1000, moduleOutputs},
		{"a list partly known", 500, partlyKnown},
		{"layers of references", 8, layersOfReferences},
		{"the instances of one block", 500, instancesOfOneBlock},
		{"the routes of one block", 500, routesOfOneBlock},
		{"sixteen groups for each instance, in a module", 1000, sixteenGroupsInAModule},
		{"rules between groups by count.index", 500, rulesBetweenGroupsByIndex},
		{"policies attached by each.key", 500, attachmentsByKey},
		{"targets registered by count.index", 500, targetsByIndex},
		{"targets registered by a literal key", 500, targetsByLiteralKey},
		{"lists planned as they were", 500, listsPlannedAsTheyWere},
	} {
		t.Run(c.name, func(t *testing.T) {
			small, large := c.plan(t, c.n), c.plan(t, 4*c.n)
			bytesSmall, bytesLarge := allocatedReading(t, small), allocatedReading(t, large)
			ratio := bytesLarge / bytesSmall
			if ratio > 8 {
				t.Errorf("a plan four times the size made %.1f times the bytes (%d KiB against %d KiB of plan): following its references grows faster than it",
					ratio, len(large)/1024, len(small)/1024)
			}
			t.Logf("%.0f KiB reading %d KiB, %.0f KiB reading %d KiB: %.1f times", bytesSmall/1024, len(small)/1024, bytesLarge/1024, len(large)/1024, ratio)
		})
	}
}

// allocatedReading reads a plan as ParseChange does and returns the heap bytes it allocated.
// The plan must be read, not refused.
func allocatedReading(t *testing.T, raw []byte) float64 {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p, err := Read(bytes.NewReader(raw), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.change(ingestion.Options{}); err != nil {
		t.Fatalf("%v (%d steps against a budget of %d)", err, p.cost, p.budget)
	}
	runtime.ReadMemStats(&after)
	return float64(after.TotalAlloc - before.TotalAlloc)
}

// A plan can make what references lead to the square of its size, and no index helps: a
// thousand instances, each in the same thousand groups, are a 500 KiB plan and a million
// values, and took the reader nearly four minutes and 195 GiB of allocations. It is refused,
// and before it costs more than reading a plan of its size may: the reading stops at the
// budget, so refusing it allocates what reading the densest plan of its size does (about
// 40 MiB for either), not what its references would lead to. So is a plan of a thousand
// routes, each to the same thousand integrations - 689 KiB, which took the reader nearly
// three minutes and 418 GiB - as long as what a route's target names is worked out once for
// the block (targetRefs): worked out for each route, it comes before anything is followed,
// where the budget can stop nothing. And so is a plan written by hand whose one reference
// collects, from each of a thousand instances, the same list of a thousand values - 704 KiB,
// which allocated 135 MiB before it was refused, and 2.4 GiB at four times the size - as
// long as each list collected is paid for as it is (handOn): worked out once for its block
// (resolvedFor), it is handed on for nothing otherwise, and a million values are collected
// before the first is paid for.
func TestAPlanWhoseReferencesCostTheSquareIsRefused(t *testing.T) {
	dense := sixteenGroupsInAModule(t, 1000)
	reading := allocatedReading(t, dense)
	for _, c := range []struct {
		name string
		plan []byte
	}{
		{"instances each in the same groups", groupsForEveryInstance(t, 1000)},
		{"routes each to the same integrations", routesToEveryIntegration(t, 1000)},
		{"one list collected from every instance", aListFollowedFromEveryInstance(t, 1000)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := New().ParseChange(bytes.NewReader(c.plan), ingestion.Options{})
			runtime.ReadMemStats(&after)
			if !errors.Is(err, errTooCostly) {
				t.Fatalf("a plan whose references lead to a million values was read: %v", err)
			}
			// Under the race detector the two readings allocate in proportions of its own;
			// the refusal is still checked, the allocations are not.
			if refusing := float64(after.TotalAlloc - before.TotalAlloc); !raceEnabled && refusing > 2*reading {
				t.Errorf("refusing a %d KiB plan allocated %.0f MiB, reading a %d KiB one %.0f MiB: the reading went on past its budget",
					len(c.plan)/1024, refusing/(1<<20), len(dense)/1024, reading/(1<<20))
			}
		})
	}
}

// The square Terraform writes, each instance in its own group of a block by count.index, is
// followed once: followed again for each thing that asks what a group is used by, a plan of
// a third the size the manual gives was refused.
func TestAListWrittenByIndexIsFollowedOnce(t *testing.T) {
	const n = 400
	var root planParts
	for i := 0; i < n; i++ {
		root.add("", "aws_security_group", "tier", i, map[string]any{"name": fmt.Sprintf("tier-%d", i), "vpc_id": "vpc-0a1", "ingress": []any{}}, map[string]any{"id": true})
		root.add("", "aws_instance", "web", i, map[string]any{"vpc_security_group_ids": []any{nil}}, map[string]any{"id": true, "vpc_security_group_ids": []any{true}})
	}
	root.declare("aws_security_group", "tier", map[string]any{})
	root.declare("aws_instance", "web", map[string]any{"vpc_security_group_ids": byIndex("aws_security_group.tier", "count.index")})
	p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.change(ingestion.Options{}); err != nil {
		t.Fatal(err)
	}
	if p.cost < n*n || p.cost > n*n*5/4 {
		t.Errorf("%d instances, each in its own group: %d steps, where naming every group for each takes %d", n, p.cost, n*n)
	}
}

// Laid over the account's network, the plan is read again - which network ACL rules it
// deletes (droppedACLEntries) - and what that reading follows was followed reading the plan
// alone (resolvedFor): it costs not a step more, so a plan read within its budget alone is
// read within it laid over. Reading it again once cost the steps again, and a plan within
// its budget alone could go past it laid over; the budget is still checked once the reading
// laid over is done (change), for a reader that would follow there what the plan's own
// reading did not: such a reader makes this test fail, and needs one that goes past the
// budget there to be refused.
func TestLaidOverTheAccountNothingIsFollowedAgain(t *testing.T) {
	// A rule moved to a network ACL the plan creates: whether the account still has it
	// is read again, laid over, following the rule's reference to its new ACL.
	plan := `{
	 "prior_state": {"values": {"root_module": {"resources": [
	  {"address": "aws_network_acl_rule.ssh", "mode": "managed", "type": "aws_network_acl_rule", "name": "ssh",
	   "values": {"network_acl_id": "acl-0old", "rule_number": 100, "egress": false}}
	 ]}}},
	 "planned_values": {"root_module": {"resources": [
	  {"address": "aws_network_acl.main", "mode": "managed", "type": "aws_network_acl", "name": "main", "values": {}},
	  {"address": "aws_network_acl_rule.ssh", "mode": "managed", "type": "aws_network_acl_rule", "name": "ssh",
	   "values": {"rule_number": 100, "egress": false}}
	 ]}},
	 "resource_changes": [
	  {"address": "aws_network_acl.main", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
	  {"address": "aws_network_acl_rule.ssh", "change": {"actions": ["delete", "create"], "after_unknown": {"network_acl_id": true}}}
	 ],
	 "configuration": {"root_module": {"resources": [
	  {"address": "aws_network_acl.main", "mode": "managed", "type": "aws_network_acl", "name": "main", "expressions": {}},
	  {"address": "aws_network_acl_rule.ssh", "mode": "managed", "type": "aws_network_acl_rule", "name": "ssh",
	   "expressions": {"network_acl_id": {"references": ["aws_network_acl.main.id", "aws_network_acl.main"]}}}
	 ]}}
	}`
	alone, err := Read(strings.NewReader(plan), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alone.change(ingestion.Options{}); err != nil {
		t.Fatal(err)
	}
	p, err := Read(strings.NewReader(plan), "", "")
	if err != nil {
		t.Fatal(err)
	}
	p.budget = alone.cost // what reading the plan alone costs, and not a step more
	live := map[string][]byte{"cloudnet": []byte(`{"provider": "aws"}`)}
	if _, err := p.change(ingestion.Options{LiveFeeds: live}); err != nil {
		t.Fatalf("within its budget alone, the plan was not read laid over the account: %v (%d steps against a budget of %d)", err, p.cost, p.budget)
	}
	if p.cost != alone.cost {
		t.Errorf("laid over the account, reading the plan cost %d steps, alone %d: what it read again was followed again", p.cost, alone.cost)
	}
}

// A listener's ARN is built from its load balancer's, a service's from its cluster's, and
// a hand-written plan can build the load balancer's ARN, and the cluster's, back from them.
// Read from the start each time it was reached, the loop went round until the goroutine's
// stack ran out, which ends the whole process, not the request. The budget would stop it
// as well, but late: an 8 MiB plan has a budget of four million steps, and the loop ran
// the stack out first. It has to end where maxDepth stops it, in a few steps.
func TestReferencesThatLoopThroughAPlaceholderEnd(t *testing.T) {
	plan := `{
	 "planned_values": {"root_module": {"resources": [
	  {"address": "aws_lb.edge", "mode": "managed", "type": "aws_lb", "name": "edge", "values": {"name": "edge"}},
	  {"address": "aws_lb_listener.https", "mode": "managed", "type": "aws_lb_listener", "name": "https", "values": {"port": 443}},
	  {"address": "aws_ecs_cluster.main", "mode": "managed", "type": "aws_ecs_cluster", "name": "main", "values": {"name": "main"}},
	  {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "values": {"name": "api"}}
	 ]}},
	 "resource_changes": [
	  {"address": "aws_lb.edge", "change": {"actions": ["create"], "after_unknown": {"arn": true, "id": true}}},
	  {"address": "aws_lb_listener.https", "change": {"actions": ["create"], "after_unknown": {"arn": true, "id": true, "load_balancer_arn": true}}},
	  {"address": "aws_ecs_cluster.main", "change": {"actions": ["create"], "after_unknown": {"arn": true, "id": true}}},
	  {"address": "aws_ecs_service.api", "change": {"actions": ["create"], "after_unknown": {"arn": true, "id": true, "cluster": true}}}
	 ],
	 "configuration": {"root_module": {"resources": [
	  {"address": "aws_lb.edge", "mode": "managed", "type": "aws_lb", "name": "edge",
	   "expressions": {"arn": {"references": ["aws_lb_listener.https.arn", "aws_lb_listener.https"]}}},
	  {"address": "aws_lb_listener.https", "mode": "managed", "type": "aws_lb_listener", "name": "https",
	   "expressions": {"load_balancer_arn": {"references": ["aws_lb.edge.arn", "aws_lb.edge"]}}},
	  {"address": "aws_ecs_cluster.main", "mode": "managed", "type": "aws_ecs_cluster", "name": "main",
	   "expressions": {"arn": {"references": ["aws_ecs_service.api.arn", "aws_ecs_service.api"]}}},
	  {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api",
	   "expressions": {"cluster": {"references": ["aws_ecs_cluster.main.arn", "aws_ecs_cluster.main"]}}}
	 ]}}
	}`
	p, err := Read(strings.NewReader(plan), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.change(ingestion.Options{}); err != nil {
		t.Fatal(err)
	}
	// What the loops make the ARNs is the plan's own riddle - the load balancer's is the
	// listener's - and not the point: that following them ends. A service's ARN is not
	// built by any reader, so each is followed here.
	for _, r := range []string{"aws_lb_listener.https", "aws_ecs_service.api"} {
		p.arnOf(Planned, p.byAddr[Planned][r])
	}
	if p.overBudget() {
		t.Errorf("the loops went round until the budget stopped them, %d steps of %d, not where maxDepth does", p.cost, p.budget)
	}
}

// planParts is one module of a test plan: its resources as planned, what they leave
// unknown, and the blocks and outputs of its configuration.
type planParts struct {
	resources, changes, blocks []any
	outputs                    map[string]any
}

// add puts a resource in the module (at its path, "" for the root), with what it leaves
// unknown when unknown is set.
func (m *planParts) add(module, typ, name string, index any, values, unknown map[string]any) {
	addr := typ + "." + name
	if module != "" {
		addr = module + "." + addr
	}
	r := map[string]any{"address": addr, "mode": "managed", "type": typ, "name": name, "values": values}
	switch k := index.(type) {
	case nil:
	case string: // a for_each key, quoted as Terraform writes it: aws_iam_policy.team["a"]
		r["address"], r["index"] = addr+"["+strconv.Quote(k)+"]", k
	default:
		r["address"], r["index"] = fmt.Sprintf("%s[%v]", addr, k), k
	}
	m.resources = append(m.resources, r)
	if unknown != nil {
		m.changes = append(m.changes, map[string]any{"address": r["address"], "change": map[string]any{"actions": []any{"create"}, "after_unknown": unknown}})
	}
}

func (m *planParts) declare(typ, name string, exprs map[string]any) {
	m.blocks = append(m.blocks, map[string]any{"address": typ + "." + name, "mode": "managed", "type": typ, "name": name, "expressions": exprs})
}

// testPlanJSON writes a plan of the root module and, when call is set, of the module it
// calls by that name.
func testPlanJSON(t *testing.T, root planParts, call string, child planParts) []byte {
	t.Helper()
	values := map[string]any{"resources": root.resources}
	config := map[string]any{"resources": root.blocks}
	changes := root.changes
	if call != "" {
		values["child_modules"] = []any{map[string]any{"address": "module." + call, "resources": child.resources}}
		config["module_calls"] = map[string]any{call: map[string]any{"module": map[string]any{"resources": child.blocks, "outputs": child.outputs}}}
		changes = append(changes, child.changes...)
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "planned_values": map[string]any{"root_module": values},
		"resource_changes": changes, "configuration": map[string]any{"root_module": config}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// refsTo is a reference as Terraform lists it: to the attribute, and to the resource.
func refsTo(typ, name string) []any { return []any{typ + "." + name + ".id", typ + "." + name} }

// manyReferences: one instance whose subnet, known only after apply, is built from n subnets.
func manyReferences(t *testing.T, n int) []byte {
	var root planParts
	var refs []any
	for i := 0; i < n; i++ {
		s := fmt.Sprintf("subnet_for_the_workloads_of_team_%06d", i)
		root.add("", "aws_subnet", s, nil, map[string]any{"id": fmt.Sprint("subnet-", i)}, nil)
		refs = append(refs, refsTo("aws_subnet", s)...)
	}
	root.add("", "aws_instance", "wide", nil, map[string]any{"subnet_id": nil}, map[string]any{"subnet_id": true})
	root.declare("aws_instance", "wide", map[string]any{"subnet_id": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// manyRules: one group with n inline rules, each from a group the plan creates.
func manyRules(t *testing.T, n int) []byte {
	var root planParts
	root.add("", "aws_security_group", "source", nil, map[string]any{"name": "source", "ingress": []any{}}, map[string]any{"id": true})
	root.declare("aws_security_group", "source", map[string]any{})
	var rules, unknown, exprs []any
	for i := 0; i < n; i++ {
		rules = append(rules, map[string]any{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "security_groups": []any{nil}})
		unknown = append(unknown, map[string]any{"security_groups": []any{true}})
		exprs = append(exprs, map[string]any{"from_port": map[string]any{"constant_value": 22}, "to_port": map[string]any{"constant_value": 22},
			"protocol": map[string]any{"constant_value": "tcp"}, "security_groups": map[string]any{"references": refsTo("aws_security_group", "source")}})
	}
	root.add("", "aws_security_group", "big", nil, map[string]any{"id": "sg-big", "name": "big", "ingress": rules}, map[string]any{"ingress": unknown})
	root.declare("aws_security_group", "big", map[string]any{"ingress": exprs})
	return testPlanJSON(t, root, "", planParts{})
}

// blockPerInstance: n instances, each declared by its own block, each in its own subnet.
func blockPerInstance(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		s, in := fmt.Sprintf("subnet_for_workload_%06d", i), fmt.Sprintf("workload_%06d", i)
		root.add("", "aws_subnet", s, nil, map[string]any{"id": fmt.Sprint("subnet-", i)}, nil)
		root.declare("aws_subnet", s, map[string]any{})
		root.add("", "aws_instance", in, nil, map[string]any{"subnet_id": nil}, map[string]any{"subnet_id": true})
		root.declare("aws_instance", in, map[string]any{"subnet_id": map[string]any{"references": refsTo("aws_subnet", s)}})
	}
	return testPlanJSON(t, root, "", planParts{})
}

// moduleOutputs: n instances, each in a group a module creates and hands out as an output of
// its own.
func moduleOutputs(t *testing.T, n int) []byte {
	const call = "application_network_foundation"
	var root, child planParts
	child.outputs = map[string]any{}
	for i := 0; i < n; i++ {
		g, in := fmt.Sprintf("group_%06d", i), fmt.Sprintf("workload_%06d", i)
		child.add("module."+call, "aws_security_group", g, nil, map[string]any{"name": g, "ingress": []any{}}, map[string]any{"id": true})
		child.declare("aws_security_group", g, map[string]any{})
		child.outputs[g] = map[string]any{"expression": map[string]any{"references": refsTo("aws_security_group", g)}}
		root.add("", "aws_instance", in, nil, map[string]any{"vpc_security_group_ids": []any{nil}}, map[string]any{"vpc_security_group_ids": []any{true}})
		root.declare("aws_instance", in, map[string]any{"vpc_security_group_ids": map[string]any{"references": []any{"module." + call + "." + g, "module." + call}}})
	}
	return testPlanJSON(t, root, call, child)
}

// partlyKnown: one instance in n groups named by their ids and one the plan creates, built
// from n groups.
func partlyKnown(t *testing.T, n int) []byte {
	var root planParts
	var known, unknown, refs []any
	for i := 0; i < n; i++ {
		g := fmt.Sprintf("workload_group_%06d", i)
		root.add("", "aws_security_group", g, nil, map[string]any{"id": "sg-" + g, "name": g, "ingress": []any{}}, nil)
		known, unknown = append(known, fmt.Sprintf("sg-named-by-its-id-%06d", i)), append(unknown, false)
		refs = append(refs, refsTo("aws_security_group", g)...)
	}
	known, unknown = append(known, nil), append(unknown, true)
	root.add("", "aws_instance", "wide", nil, map[string]any{"vpc_security_group_ids": known}, map[string]any{"vpc_security_group_ids": unknown})
	root.declare("aws_instance", "wide", map[string]any{"vpc_security_group_ids": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// listsPlannedAsTheyWere: n instances of one block and n groups of another, the plan
// changing each in place - a tag - and planning, as the provider does, a list written from
// a data source read on apply as the one it has (markKept): each group's rules, and those
// of one more group, which each instance's groups are written from as a whole and which
// comes after them in the plan.
func listsPlannedAsTheyWere(t *testing.T, n int) []byte {
	var prior, planned, changes []any
	add := func(typ, name string, index any, was, now map[string]any) {
		addr := typ + "." + name
		if index != nil {
			addr = fmt.Sprintf("%s[%v]", addr, index)
		}
		for _, side := range []struct {
			l      *[]any
			values map[string]any
		}{{&prior, was}, {&planned, now}} {
			r := map[string]any{"address": addr, "mode": "managed", "type": typ, "name": name, "values": side.values}
			if index != nil {
				r["index"] = index
			}
			*side.l = append(*side.l, r)
		}
		changes = append(changes, map[string]any{"address": addr, "change": map[string]any{"actions": []any{"update"}, "after_unknown": map[string]any{}}})
	}
	group := func(id, tier string) map[string]any {
		return map[string]any{"id": id, "name": id, "tags": map[string]any{"Tier": tier},
			"ingress": []any{map[string]any{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": []any{"10.0.0.0/8"}}}}
	}
	instance := func(i int, tier string) map[string]any {
		return map[string]any{"id": fmt.Sprint("i-", i), "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-edge"},
			"tags": map[string]any{"Tier": tier}}
	}
	for i := 0; i < n; i++ {
		add("aws_instance", "web", i, instance(i, "old"), instance(i, "new"))
		add("aws_security_group", "tier", i, group(fmt.Sprint("sg-", i), "old"), group(fmt.Sprint("sg-", i), "new"))
	}
	add("aws_security_group", "edge", nil, group("sg-edge", "old"), group("sg-edge", "new"))
	fromData := map[string]any{"references": []any{"data.aws_security_groups.edge.ids", "data.aws_security_groups.edge"}}
	block := func(typ, name string, exprs map[string]any) map[string]any {
		return map[string]any{"address": typ + "." + name, "mode": "managed", "type": typ, "name": name, "expressions": exprs}
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.15.8",
		"relevant_attributes": []any{map[string]any{"resource": "data.aws_security_groups.edge", "attribute": []any{"ids"}}},
		"prior_state":         map[string]any{"values": map[string]any{"root_module": map[string]any{"resources": prior}}},
		"planned_values":      map[string]any{"root_module": map[string]any{"resources": planned}},
		"resource_changes":    changes,
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{
			block("aws_instance", "web", map[string]any{"vpc_security_group_ids": map[string]any{"references": []any{"aws_security_group.edge"}}}),
			block("aws_security_group", "tier", map[string]any{"ingress": fromData}),
			block("aws_security_group", "edge", map[string]any{"ingress": fromData}),
		}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// layersOfReferences: an instance whose subnet is built from two subnets, each of whose ids
// is built from the two of the next layer, n layers deep.
func layersOfReferences(t *testing.T, n int) []byte {
	var root planParts
	layer := func(i int) []any {
		return append(refsTo("aws_subnet", fmt.Sprintf("layer_%03d_a", i)), refsTo("aws_subnet", fmt.Sprintf("layer_%03d_b", i))...)
	}
	for i := 0; i < n; i++ {
		for _, side := range []string{"a", "b"} {
			s := fmt.Sprintf("layer_%03d_%s", i, side)
			if i == n-1 {
				root.add("", "aws_subnet", s, nil, map[string]any{"id": "subnet-" + s}, nil)
				root.declare("aws_subnet", s, map[string]any{})
				continue
			}
			root.add("", "aws_subnet", s, nil, map[string]any{}, map[string]any{"id": true})
			root.declare("aws_subnet", s, map[string]any{"id": map[string]any{"references": layer(i + 1)}})
		}
	}
	root.add("", "aws_instance", "top", nil, map[string]any{"subnet_id": nil}, map[string]any{"subnet_id": true})
	root.declare("aws_instance", "top", map[string]any{"subnet_id": map[string]any{"references": layer(0)}})
	return testPlanJSON(t, root, "", planParts{})
}

// instancesOfOneBlock: n instances of one block, whose subnet is written with n other
// references, none of which a subnet can be.
func instancesOfOneBlock(t *testing.T, n int) []byte {
	var root planParts
	refs := refsTo("aws_subnet", "shared")
	for i := 0; i < n; i++ {
		refs = append(refs, fmt.Sprintf("aws_vpc.peered_network_%06d.id", i))
	}
	root.add("", "aws_subnet", "shared", nil, map[string]any{"cidr_block": "10.0.0.0/24"}, map[string]any{"id": true})
	root.declare("aws_subnet", "shared", map[string]any{})
	for i := 0; i < n; i++ {
		root.add("", "aws_instance", "web", i, map[string]any{"subnet_id": nil}, map[string]any{"subnet_id": true, "id": true})
	}
	root.declare("aws_instance", "web", map[string]any{"subnet_id": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// sixteenGroupsInAModule: n instances of one block, each in the same sixteen groups - as many
// as AWS allows - all of them in a module called by one called for each region, and nothing
// else: the plan whose references cost the most for its size of those written for the tests,
// a step for every ten bytes, as every placeholder it hands on carries the long address of
// the module.
func sixteenGroupsInAModule(t *testing.T, n int) []byte {
	const outer = `module.regional_network_foundation["eu-west-1"]`
	const inner = outer + ".module.workload_security_layer"
	var m planParts
	var refs []any
	for i := 0; i < 16; i++ {
		g := fmt.Sprintf("workload_security_group_%06d", i)
		m.add(inner, "aws_security_group", g, nil, map[string]any{"name": g, "ingress": []any{}}, map[string]any{"id": true})
		m.declare("aws_security_group", g, map[string]any{})
		refs = append(refs, refsTo("aws_security_group", g)...)
	}
	for i := 0; i < n; i++ {
		m.add(inner, "aws_instance", "application_server", i, map[string]any{"vpc_security_group_ids": []any{nil}},
			map[string]any{"vpc_security_group_ids": []any{true}, "id": true})
	}
	m.declare("aws_instance", "application_server", map[string]any{"vpc_security_group_ids": map[string]any{"references": refs}})
	raw, err := json.Marshal(map[string]any{"format_version": "1.2",
		"planned_values": map[string]any{"root_module": map[string]any{"child_modules": []any{
			map[string]any{"address": outer, "child_modules": []any{map[string]any{"address": inner, "resources": m.resources}}}}}},
		"resource_changes": m.changes,
		"configuration": map[string]any{"root_module": map[string]any{"module_calls": map[string]any{
			"regional_network_foundation": map[string]any{"module": map[string]any{"module_calls": map[string]any{
				"workload_security_layer": map[string]any{"module": map[string]any{"resources": m.blocks}}}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// routesOfOneBlock: n routes of one block, whose target is written with the integration it
// names and n other references, none of which a route's target can be.
func routesOfOneBlock(t *testing.T, n int) []byte {
	var root planParts
	refs := []any{"aws_apigatewayv2_integration.service_backend.id", "aws_apigatewayv2_integration.service_backend"}
	for i := 0; i < n; i++ {
		refs = append(refs, fmt.Sprintf("aws_lambda_function.handler_for_the_route_%06d.invoke_arn", i))
	}
	root.add("", "aws_apigatewayv2_integration", "service_backend", nil, map[string]any{"id": "integ-backend", "api_id": "api-0public"}, nil)
	root.declare("aws_apigatewayv2_integration", "service_backend", map[string]any{})
	for i := 0; i < n; i++ {
		root.add("", "aws_apigatewayv2_route", "public", i, map[string]any{"api_id": "api-0public", "route_key": fmt.Sprintf("GET /items/%d", i)},
			map[string]any{"target": true, "id": true})
	}
	root.declare("aws_apigatewayv2_route", "public", map[string]any{"target": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// routesToEveryIntegration: n routes of one block, each to the same n integrations.
func routesToEveryIntegration(t *testing.T, n int) []byte {
	var root planParts
	var refs []any
	for i := 0; i < n; i++ {
		g := fmt.Sprintf("integration_for_the_service_%06d", i)
		root.add("", "aws_apigatewayv2_integration", g, nil, map[string]any{"id": "integ-" + g, "api_id": "api-0public"}, nil)
		refs = append(refs, refsTo("aws_apigatewayv2_integration", g)...)
	}
	for i := 0; i < n; i++ {
		root.add("", "aws_apigatewayv2_route", "public", i, map[string]any{"api_id": "api-0public", "route_key": fmt.Sprintf("GET /items/%d", i)},
			map[string]any{"target": true, "id": true})
	}
	root.declare("aws_apigatewayv2_route", "public", map[string]any{"target": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// groupsForEveryInstance: n instances of one block, each in the same n groups.
func groupsForEveryInstance(t *testing.T, n int) []byte {
	var root planParts
	var refs []any
	for i := 0; i < n; i++ {
		g := fmt.Sprintf("group_%06d", i)
		root.add("", "aws_security_group", g, nil, map[string]any{"id": "sg-" + g, "name": g, "ingress": []any{}}, nil)
		refs = append(refs, refsTo("aws_security_group", g)...)
	}
	for i := 0; i < n; i++ {
		root.add("", "aws_instance", "web", i, map[string]any{"vpc_security_group_ids": []any{nil}}, map[string]any{"vpc_security_group_ids": []any{true}})
	}
	root.declare("aws_instance", "web", map[string]any{"vpc_security_group_ids": map[string]any{"references": refs}})
	return testPlanJSON(t, root, "", planParts{})
}

// aListFollowedFromEveryInstance: in a module, n subnets and n subnet groups, each group's
// subnet_ids written by count.index, so every group holds all n subnets; an output names
// the groups' subnet_ids with no index - Terraform does not write it, a plan can - and a
// target group attachment in the root reads it.
func aListFollowedFromEveryInstance(t *testing.T, n int) []byte {
	const call = "database_network_foundation"
	var root, child planParts
	for i := 0; i < n; i++ {
		child.add("module."+call, "aws_subnet", "database_tier", i, map[string]any{"cidr_block": "10.0.0.0/24"}, map[string]any{"id": true})
		child.add("module."+call, "aws_db_subnet_group", "database_tier", i, map[string]any{"name": fmt.Sprintf("database_tier_%06d", i)},
			map[string]any{"id": true, "subnet_ids": true})
	}
	child.declare("aws_subnet", "database_tier", map[string]any{})
	child.declare("aws_db_subnet_group", "database_tier", map[string]any{"subnet_ids": byIndex("aws_subnet.database_tier", "count.index")})
	child.outputs = map[string]any{"subnets": map[string]any{"expression": map[string]any{"references": []any{"aws_db_subnet_group.database_tier.subnet_ids"}}}}
	root.add("", "aws_lb_target_group_attachment", "everything", nil, map[string]any{"target_group_arn": appTargetGroup, "port": 8080},
		map[string]any{"id": true, "target_id": true})
	root.declare("aws_lb_target_group_attachment", "everything",
		map[string]any{"target_id": map[string]any{"references": []any{"module." + call + ".subnets", "module." + call}}})
	return testPlanJSON(t, root, call, child)
}

// byIndex is a reference written with count.index or each.key, as Terraform lists it: the
// whole resource, and the meta-argument.
func byIndex(resource, meta string) map[string]any {
	return map[string]any{"references": []any{resource, meta}}
}

// rulesBetweenGroupsByIndex: n groups of one block, and n rules of another, each between two
// of the groups: security_group_id = aws_security_group.tier[count.index].id and
// source_security_group_id = aws_security_group.tier[(count.index + 1) % n].id, which the
// plan lists alike.
func rulesBetweenGroupsByIndex(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		root.add("", "aws_security_group", "application_tier", i, map[string]any{"name": fmt.Sprintf("application_tier_%06d", i), "ingress": []any{}},
			map[string]any{"id": true})
		root.add("", "aws_security_group_rule", "between_application_tiers", i,
			map[string]any{"type": "ingress", "from_port": 8443, "to_port": 8443, "protocol": "tcp"},
			map[string]any{"id": true, "security_group_id": true, "source_security_group_id": true})
	}
	root.declare("aws_security_group", "application_tier", map[string]any{"name": map[string]any{"references": []any{"count.index"}}})
	tier := byIndex("aws_security_group.application_tier", "count.index")
	root.declare("aws_security_group_rule", "between_application_tiers", map[string]any{"security_group_id": tier, "source_security_group_id": tier})
	return testPlanJSON(t, root, "", planParts{})
}

// attachmentsByKey: n policies of one block, each attached by its key to a role named at plan
// time: policy_arn = aws_iam_policy.team[each.key].arn.
func attachmentsByKey(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("team_%06d", i)
		root.add("", "aws_iam_policy", "team_permissions", k, map[string]any{"name": "permissions_of_" + k, "path": "/", "policy": `{"Statement":[]}`},
			map[string]any{"arn": true, "id": true})
		root.add("", "aws_iam_role_policy_attachment", "team_permissions", k, map[string]any{"role": "role_of_" + k},
			map[string]any{"id": true, "policy_arn": true})
	}
	root.declare("aws_iam_policy", "team_permissions", map[string]any{"name": map[string]any{"references": []any{"each.key"}}})
	root.declare("aws_iam_role_policy_attachment", "team_permissions", map[string]any{
		"policy_arn": byIndex("aws_iam_policy.team_permissions", "each.key"), "role": byIndex("aws_iam_role.team", "each.key")})
	return testPlanJSON(t, root, "", planParts{})
}

const appTargetGroup = "arn:aws:elasticloadbalancing:eu-north-1:111122223333:targetgroup/application/0123456789abcdef"

// targetsByIndex: n instances of one block, each registered in a target group by an
// attachment of another: target_id = aws_instance.application_server[count.index].id.
func targetsByIndex(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		root.add("", "aws_instance", "application_server", i, map[string]any{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}},
			map[string]any{"id": true})
		root.add("", "aws_lb_target_group_attachment", "application_server", i, map[string]any{"target_group_arn": appTargetGroup, "port": 8080},
			map[string]any{"id": true, "target_id": true})
	}
	root.declare("aws_instance", "application_server", map[string]any{})
	root.declare("aws_lb_target_group_attachment", "application_server", map[string]any{
		"target_id": byIndex("aws_instance.application_server", "count.index")})
	return testPlanJSON(t, root, "", planParts{})
}

// targetsByLiteralKey: n instances of one block, each registered by an attachment of its own
// that names it by key, as a generated configuration writes it:
// target_id = aws_instance.application_server[7].id.
func targetsByLiteralKey(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		root.add("", "aws_instance", "application_server", i, map[string]any{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}},
			map[string]any{"id": true})
		att := fmt.Sprintf("application_server_%06d", i)
		root.add("", "aws_lb_target_group_attachment", att, nil, map[string]any{"target_group_arn": appTargetGroup, "port": 8080},
			map[string]any{"id": true, "target_id": true})
		s := fmt.Sprintf("aws_instance.application_server[%d]", i)
		root.declare("aws_lb_target_group_attachment", att, map[string]any{"target_id": map[string]any{"references": []any{s + ".id", s, "aws_instance.application_server"}}})
	}
	root.declare("aws_instance", "application_server", map[string]any{})
	return testPlanJSON(t, root, "", planParts{})
}

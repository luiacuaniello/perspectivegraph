package terraform

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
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
// groups for each instance as AWS allows deep in a module, takes a step for every five
// bytes of the plan, under the budget of one for every two (followBudget), and is read
// large enough, 1.9 MB, for its bytes and not stepFloor to make most of that budget.
//
// What allocates nothing is not seen: a search of the module's configuration for each
// resource (configOf) costs the square of a module's blocks in time only, and the shape
// that would show it - a block for each instance - is here to say it grows linearly in
// bytes, no more. What the budget counts is seen even when it allocates nothing: a reading
// that takes more steps than its budget is refused, and the test fails.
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
	if _, err := p.change(ingestion.Options{EstateKnown: true}); err != nil {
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
// where the budget can stop nothing.
func TestAPlanWhoseReferencesCostTheSquareIsRefused(t *testing.T) {
	dense := sixteenGroupsInAModule(t, 1000)
	reading := allocatedReading(t, dense)
	for _, c := range []struct {
		name string
		plan []byte
	}{
		{"instances each in the same groups", groupsForEveryInstance(t, 1000)},
		{"routes each to the same integrations", routesToEveryIntegration(t, 1000)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := New().ParseChange(bytes.NewReader(c.plan), ingestion.Options{EstateKnown: true})
			runtime.ReadMemStats(&after)
			if !errors.Is(err, errTooCostly) {
				t.Fatalf("a plan whose references lead to a million values was read: %v", err)
			}
			if refusing := float64(after.TotalAlloc - before.TotalAlloc); refusing > 2*reading {
				t.Errorf("refusing a %d KiB plan allocated %.0f MiB, reading a %d KiB one %.0f MiB: the reading went on past its budget",
					len(c.plan)/1024, refusing/(1<<20), len(dense)/1024, reading/(1<<20))
			}
		})
	}
}

// Laid over the account's network, the plan is read again - which network ACL rules it
// deletes (droppedACLEntries) - and that reading is paid from the same budget: one that
// goes past it there is refused as well, not answered from the part read before it did.
func TestAPlanPastItsBudgetLaidOverTheAccountIsRefused(t *testing.T) {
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
	if _, err := alone.change(ingestion.Options{EstateKnown: true}); err != nil {
		t.Fatal(err)
	}
	p, err := Read(strings.NewReader(plan), "", "")
	if err != nil {
		t.Fatal(err)
	}
	p.budget = alone.cost // what reading the plan alone costs, and not a step more
	live := map[string][]byte{"cloudnet": []byte(`{"provider": "aws"}`)}
	if _, err := p.change(ingestion.Options{EstateKnown: true, LiveFeeds: live}); !errors.Is(err, errTooCostly) {
		t.Fatalf("read past its budget laid over the account, the plan was answered from the part read before: %v (%d steps against a budget of %d)",
			err, p.cost, p.budget)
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
	if index != nil {
		r["address"], r["index"] = fmt.Sprintf("%s[%v]", addr, index), index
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
// a step for every five bytes, as every reference and every placeholder carries the long
// address of the module.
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

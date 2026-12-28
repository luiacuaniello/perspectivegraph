package terraform_test

// What a plan names and does not hold, the account does: read live, or in the server's
// graph. There the gate gives an answer, and not the one of an estate it wrote over.

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// readBoth runs the plan as local mode does with -aws-region, its network and IAM feeds
// those given, over an estate that holds what they say and the nodes and edges given: what
// a feed the overlay does not take says.
func readBoth(t *testing.T, plan string, network, identities map[string]any, more graph.Snapshot) impact.Result {
	t.Helper()
	feeds := map[string][]byte{}
	estate := graph.Snapshot{Nodes: more.Nodes, Edges: more.Edges}
	for name, feed := range map[string]struct {
		bundle map[string]any
		read   ingestion.Collector
	}{"cloudnet": {network, cloudnet.New()}, "iam": {identities, iam.New()}} {
		if feed.bundle == nil {
			continue
		}
		feeds[name] = marshal(t, feed.bundle)
		evs, err := feed.read.Parse(bytes.NewReader(feeds[name]), ingestion.Options{Account: account})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			estate.Nodes, estate.Edges = append(estate.Nodes, ev.Nodes...), append(estate.Edges, ev.Edges...)
		}
	}
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account, LiveFeeds: feeds})
	if err != nil {
		t.Fatal(err)
	}
	return judged(t, estate, ch)
}

// The network of the account that the plan names and does not hold decides, as it was
// before the plan and as the plan leaves it.
func TestALiveReadHoldsTheNetworkOfThePlan(t *testing.T) {
	private := []any{map[string]any{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}}
	public := append(append([]any(nil), private...), map[string]any{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0live"})
	table := func(id string, routes []any) map[string]any {
		return map[string]any{"RouteTableId": id, "Routes": routes}
	}
	entry := func(port int) map[string]any {
		return map[string]any{"RuleNumber": 100, "Egress": false, "CidrBlock": "0.0.0.0/0", "RuleAction": "allow", "Protocol": "6", "PortRange": map[string]any{"From": port, "To": port}}
	}
	// The account, web-1 open to SSH in a public subnet, with what is given changed.
	live := func(more map[string]any) map[string]any {
		m := sharedWebMap([]any{perm(22, "0.0.0.0/0")}, true)
		m["subnets"] = []any{map[string]any{"SubnetId": "subnet-0live", "VpcId": "vpc-0live", "RouteTableId": "rtb-0live", "NetworkAclId": "acl-0live"}}
		m["vpcs"] = []any{map[string]any{"VpcId": "vpc-0live", "MainRouteTableId": "rtb-0main", "DefaultNetworkAclId": "acl-0main"}}
		maps.Copy(m, more)
		return m
	}
	groups := func(two ...any) map[string]any {
		return live(map[string]any{"security_groups": []any{
			map[string]any{"GroupId": "sg-0one", "GroupName": "one", "IpPermissions": []any{}},
			map[string]any{"GroupId": "sg-0two", "GroupName": "two", "IpPermissions": two}}})
	}
	// web-1 as the plan holds it, in the account's subnet and group.
	held := func(change vals) []res {
		w := with0(webValues(nil), vals{"id": "i-0live", "subnet_id": "subnet-0live", "vpc_security_group_ids": []any{"sg-0live"}})
		return with(adminRole(), exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
			exists("aws_instance.web", with0(w, change)))
	}
	assoc := exists("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0live", "route_table_id": "rtb-0live"})
	own := exists("aws_route_table.own", vals{"id": "rtb-0live", "vpc_id": "vpc-0live", "route": []any{}})
	strict := exists("aws_network_acl_association.web", vals{"id": "aclassoc-1", "network_acl_id": "acl-0live", "subnet_id": "subnet-0live"})
	// A load balancer the plan holds, whose listener and target group are the account's.
	edge := func(group string) res {
		return exists("aws_lb.edge", vals{"arn": edgeLB, "id": edgeLB, "name": "edge", "internal": false, "load_balancer_type": "application",
			"security_groups": []any{group}, "subnets": []any{"subnet-0live"}})
	}
	front := with(adminRole(), exists("aws_security_group.in", vals{"id": "sg-0in", "name": "in", "ingress": []any{ingress(80, "10.0.0.0/8")}}),
		exists("aws_security_group.out", vals{"id": "sg-0out", "name": "out", "ingress": []any{ingress(80, "0.0.0.0/0")}}))
	fronted := func(more map[string]any) map[string]any {
		m := live(map[string]any{"security_groups": []any{map[string]any{"GroupId": "sg-0live", "GroupName": "shared-web", "IpPermissions": []any{perm(8080, "10.0.0.0/8")}}}})
		group := map[string]any{"TargetGroupArn": edgeTG, "TargetType": "instance", "Protocol": "HTTP", "Port": 8080, "Targets": []any{map[string]any{"Id": "i-0live", "Port": 8080}}}
		m["load_balancers"] = []any{map[string]any{"LoadBalancerArn": edgeLB, "LoadBalancerName": "edge", "Type": "application", "Scheme": "internet-facing", "IpAddressType": "ipv4",
			"SecurityGroups": []any{"sg-0in"}, "AvailabilityZones": []any{map[string]any{"SubnetId": "subnet-0live"}},
			"Listeners": []any{map[string]any{"Protocol": "HTTP", "Port": 80}}, "TargetGroups": []any{group}}}
		maps.Copy(m, more)
		return m
	}
	idle := fronted(nil)
	idle["target_groups"] = idle["load_balancers"].([]any)[0].(map[string]any)["TargetGroups"]
	idle["load_balancers"].([]any)[0].(map[string]any)["TargetGroups"] = []any{}
	// A subnet the plan holds, put behind a public table by another configuration, and the
	// VPC, whose main table the plan adopted and emptied.
	vpc := with(held(nil), exists("aws_vpc.main", vals{"id": "vpc-0live", "main_route_table_id": "rtb-0main", "default_route_table_id": "rtb-0main"}),
		exists("aws_default_route_table.main", vals{"id": "rtb-0main", "default_route_table_id": "rtb-0main", "vpc_id": "vpc-0live", "route": []any{}}),
		exists("aws_subnet.web", vals{"id": "subnet-0live", "vpc_id": "vpc-0live", "map_public_ip_on_launch": false}))
	noRole := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") }
	// The same VPC, its main table public: no association of the plan says the subnet is
	// behind another, and the account does.
	leads := having(vpc, "aws_default_route_table.main", vals{"route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0live"}}})
	leads = with(leads, exists("aws_security_group.web", vals{"id": "sg-0live", "name": "shared-web", "ingress": []any{ingress(22, "10.0.0.0/8")}}))
	opens := vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}
	shut := func(more map[string]any) map[string]any {
		return with0(live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", public)},
			"security_groups": []any{map[string]any{"GroupId": "sg-0live", "GroupName": "shared-web", "IpPermissions": []any{perm(22, "10.0.0.0/8")}}}}), more)
	}
	moved := with(front, without(leads, "aws_instance.web", "aws_security_group.web", "aws_iam_role.web", "aws_iam_role_policy_attachment.admin")...)
	moved = with(moved, edge("sg-0out"))
	twoSubnets := fronted(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", public)}, "subnets": []any{
		map[string]any{"SubnetId": "subnet-0live", "VpcId": "vpc-0live", "RouteTableId": "rtb-0live", "NetworkAclId": "acl-0live"},
		map[string]any{"SubnetId": "subnet-0pub", "VpcId": "vpc-0live", "RouteTableId": "rtb-0main", "NetworkAclId": "acl-0live", "OnMainRouteTable": true}}})

	const viaEdge = "introduced: edge -> web-1 -> web -> account-admin (effective)"
	for _, c := range []struct {
		name           string
		prior, planned []res
		live           map[string]any
		route          string
	}{
		{name: "moved to a group that lets the internet in", prior: held(vals{"vpc_security_group_ids": []any{"sg-0one"}}),
			planned: updated(held(vals{"vpc_security_group_ids": []any{"sg-0one"}}), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0two"}}), live: groups(perm(22, "0.0.0.0/0")), route: webRoute},
		{name: "moved to a group that does not", prior: held(vals{"vpc_security_group_ids": []any{"sg-0one"}}),
			planned: updated(held(vals{"vpc_security_group_ids": []any{"sg-0one"}}), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0two"}}), live: groups(perm(22, "10.0.0.0/8"))},
		{name: "a route to the internet added to the table of its subnet", prior: held(nil), live: live(map[string]any{"route_tables": []any{table("rtb-0live", private)}}), route: webRoute,
			planned: with(held(nil), creates("aws_route.out", vals{"route_table_id": "rtb-0live", "destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-0live"}, vals{"id": true}, nil))},
		{name: "an entry added to its subnet's network ACL", prior: held(nil), route: webRoute,
			live: live(map[string]any{"network_acls": []any{map[string]any{"NetworkAclId": "acl-0live", "Entries": []any{entry(443)}}}}),
			planned: with(held(nil), creates("aws_network_acl_rule.ssh", vals{"network_acl_id": "acl-0live", "rule_number": 200, "egress": false, "protocol": "tcp", "rule_action": "allow",
				"cidr_block": "0.0.0.0/0", "from_port": 22, "to_port": 22}, vals{"id": true}, nil))},
		{name: "its subnet left to the main table of the VPC, a public one", prior: with(held(nil), assoc), planned: held(nil), route: webRoute,
			live: live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", public)}})},
		{name: "its subnet left to the main table of the VPC, a private one", prior: with(held(nil), assoc), planned: held(nil),
			live: live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", private)}})},
		{name: "its subnet left to the default network ACL of the VPC, which lets everything in", prior: with(held(nil), strict), planned: held(nil), route: webRoute,
			live: live(map[string]any{"network_acls": []any{map[string]any{"NetworkAclId": "acl-0live", "Entries": []any{entry(443)}},
				map[string]any{"NetworkAclId": "acl-0main", "Entries": []any{map[string]any{"RuleNumber": 100, "Egress": false, "CidrBlock": "0.0.0.0/0", "RuleAction": "allow", "Protocol": "-1"}}}}})},
		{name: "the table of its subnet destroyed, which another configuration put it behind, in a VPC whose main table is public", prior: with(held(nil), own), planned: held(nil), route: webRoute,
			live: live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", public)}})},
		{name: "the same in a VPC whose main table is private", prior: with(held(nil), own), planned: held(nil),
			live: live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0main", private)}})},
		{name: "the table of its subnet destroyed, and the subnet put behind a private one", prior: with(held(nil), own, assoc), route: "",
			planned: with(held(nil), inPlace(assoc, vals{"route_table_id": "rtb-0other"})),
			live:    live(map[string]any{"route_tables": []any{table("rtb-0live", private), table("rtb-0other", private), table("rtb-0main", public)}})},
		{name: "the network ACL of its subnet destroyed, which another configuration put it under", prior: with(held(nil), exists("aws_network_acl.web", vals{"id": "acl-0live", "vpc_id": "vpc-0live", "subnet_ids": []any{}, "ingress": []any{}, "egress": []any{}})),
			planned: held(nil), route: webRoute,
			live: live(map[string]any{"network_acls": []any{map[string]any{"NetworkAclId": "acl-0live", "Entries": []any{entry(443)}},
				map[string]any{"NetworkAclId": "acl-0main", "Entries": []any{map[string]any{"RuleNumber": 100, "Egress": false, "CidrBlock": "0.0.0.0/0", "RuleAction": "allow", "Protocol": "-1"}}}}})},
		{name: "its role given everything, its subnet behind a public table another configuration put it behind", prior: noRole(vpc), planned: with(noRole(vpc), adminAttached), live: live(nil), route: webRoute},
		{name: "its group opened, its subnet behind a private table another configuration put it behind, in a VPC whose main table is public", prior: leads,
			planned: updated(leads, "aws_security_group.web", opens), live: shut(nil)},
		{name: "the same, its subnet on that main table", prior: leads, planned: updated(leads, "aws_security_group.web", opens), route: webRoute,
			live: shut(map[string]any{"subnets": []any{map[string]any{"SubnetId": "subnet-0live", "VpcId": "vpc-0live", "RouteTableId": "rtb-0main", "NetworkAclId": "acl-0live", "OnMainRouteTable": true}}})},
		{name: "a load balancer moved to a public subnet, out of one another configuration put behind a private table, in a VPC whose main table is public", prior: moved,
			planned: updated(moved, "aws_lb.edge", vals{"subnets": []any{"subnet-0pub"}}), live: twoSubnets, route: viaEdge},
		{name: "a load balancer opened, its listener and its target group another configuration's", prior: with(front, edge("sg-0in")),
			planned: updated(with(front, edge("sg-0in")), "aws_lb.edge", vals{"security_groups": []any{"sg-0out"}}), live: fronted(nil), route: viaEdge},
		{name: "a listener led to a target group no load balancer forwarded to", prior: with(front, edge("sg-0out")), planned: with(front, edge("sg-0out"), listenerTo("aws_lb_listener.l", 80, edgeTG, nil)), live: idle, route: viaEdge},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := readBoth(t, planOf(t, c.prior, c.planned), c.live, nil, graph.Snapshot{})
			if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || r.Incomplete != "" {
				t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, c.route)
			}
		})
	}
}

// What the plan takes away of a group, of a route table or of an API goes from the account
// too: a route that would open through it alone, for something else the plan gives, does not.
// What another configuration adds to them stays, and so does what the plan only forgets.
func TestALiveReadLosesWhatThePlanTakesAway(t *testing.T) {
	const anywhere = "0.0.0.0/0"
	ssh := func(cidrs ...any) []any {
		return []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": cidrs, "ipv6_cidr_blocks": []any{}, "security_groups": []any{}, "self": false}}
	}
	group := func(rules []any) res {
		return exists("aws_security_group.web", vals{"id": "sg-0live", "name": "shared-web", "ingress": rules})
	}
	rule := func(cidr string) res {
		return exists("aws_vpc_security_group_ingress_rule.ssh", vals{"id": "sgr-1", "security_group_id": "sg-0live", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": cidr})
	}
	table := func(routes ...any) res {
		return exists("aws_route_table.web", vals{"id": "rtb-0live", "vpc_id": "vpc-0live", "route": routes})
	}
	out := exists("aws_route.out", vals{"id": "r-1", "route_table_id": "rtb-0live", "destination_cidr_block": anywhere, "gateway_id": "igw-0live"})
	puts := exists("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0live", "route_table_id": "rtb-0live"})
	role := without(adminRole(), "aws_iam_role_policy_attachment.admin")
	more := func(l []res) []res { return with(l, adminAttached) }
	live := func(rules ...any) map[string]any { return sharedWebMap(rules, true) }
	// web-1 behind front-1, whose group alone it lets in and which the internet reaches.
	const viaFront = "introduced: front-1 -> web-1 -> web -> account-admin (effective)"
	behind := func(rules ...any) map[string]any {
		m := live(append(rules, map[string]any{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": []any{map[string]any{"GroupId": "sg-0front"}}})...)
		m["security_groups"] = append(m["security_groups"].([]any), map[string]any{"GroupId": "sg-0front", "GroupName": "front", "IpPermissions": []any{perm(443, anywhere)}})
		m["instances"] = append(m["instances"].([]any), map[string]any{"InstanceId": "i-0front", "SubnetId": "subnet-0live", "SecurityGroups": []any{map[string]any{"GroupId": "sg-0front"}},
			"Tags": []any{map[string]any{"Key": "Name", "Value": "front-1"}}, "PrivateIpAddress": "10.0.1.20", "PublicIpAddress": "203.0.113.20"})
		return m
	}
	for _, c := range []struct {
		name           string
		prior, planned []res
		live           map[string]any
		edit           func(t *testing.T, plan string) string
		route          string
	}{
		{name: "the rule of a group, written in it", live: live(perm(22, anywhere)),
			prior: with(role, group(ssh(anywhere))), planned: more(with(role, inPlace(group(ssh(anywhere)), vals{"ingress": ssh("10.0.0.0/8")})))},
		{name: "one source of a rule, which the private network stays beside", prior: with(role, group(ssh(anywhere, "10.0.0.0/8"))),
			live:    live(map[string]any{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": []any{map[string]any{"CidrIp": anywhere}, map[string]any{"CidrIp": "10.0.0.0/8"}}}),
			planned: more(with(role, inPlace(group(ssh(anywhere, "10.0.0.0/8")), vals{"ingress": ssh("10.0.0.0/8")})))},
		{name: "one port of a group, which another stays beside", live: live(perm(22, anywhere), perm(3389, anywhere)), route: webRoute,
			prior: with(role, group([]any{ssh(anywhere)[0], ingress(3389, anywhere)})), planned: more(with(role, inPlace(group(ssh(anywhere)), vals{"ingress": []any{ingress(3389, anywhere)}})))},
		{name: "a rule on its own, of a group held elsewhere", live: live(perm(22, anywhere)), prior: with(role, rule(anywhere)), planned: more(role)},
		{name: "a rule on its own, beside one another configuration adds", live: live(perm(22, anywhere), perm(3389, anywhere)), route: webRoute,
			prior: with(role, rule(anywhere)), planned: more(role)},
		{name: "a rule the configuration forgets, and leaves there", live: live(perm(22, anywhere)), route: webRoute,
			prior: with(role, rule(anywhere)), planned: more(role), edit: doing("aws_vpc_security_group_ingress_rule.ssh", "forget")},
		{name: "a rule for IPv6 addresses", live: live(map[string]any{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": []any{map[string]any{"CidrIpv6": "::/0"}}}),
			prior: with(role, exists("aws_vpc_security_group_ingress_rule.ssh", vals{"id": "sgr-1", "security_group_id": "sg-0live", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": "::/0"})), planned: more(role)},
		{name: "the route to the internet, written in the table", live: live(perm(22, anywhere)),
			prior: with(role, table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"})), planned: more(with(role, inPlace(table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"}), vals{"route": []any{}})))},
		{name: "the route to the internet, on its own", live: live(perm(22, anywhere)), prior: with(role, out), planned: more(role)},
		{name: "the route to the internet, led to a NAT gateway", live: live(perm(22, anywhere)), prior: with(role, out),
			planned: more(with(role, inPlace(out, vals{"gateway_id": "", "nat_gateway_id": "nat-1"})))},
		{name: "a rule on its own, which the group the plan holds still shows", live: live(perm(22, anywhere)),
			prior: with(role, group(ssh(anywhere)), rule(anywhere)), planned: more(with(role, group(ssh(anywhere))))},
		{name: "the route to the internet, on its own, which the table the plan holds still shows", live: live(perm(22, anywhere)),
			prior: with(role, table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"}), out), planned: more(with(role, table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"})))},
		{name: "the same, with the subnet the plan puts behind that table", live: live(perm(22, anywhere)),
			prior: with(role, table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"}), puts, out), planned: more(with(role, table(vals{"cidr_block": anywhere, "gateway_id": "igw-0live"}), puts))},
		{name: "one address a group lets in beside another group", live: behind(perm(22, "10.0.0.0/8")), route: viaFront,
			prior: with(role, rule("10.0.0.0/8")), planned: more(role)},
		{name: "another route of the table", live: live(perm(22, anywhere)), route: webRoute,
			prior: with(role, exists("aws_route.peer", vals{"id": "r-2", "route_table_id": "rtb-0live", "destination_cidr_block": "10.9.0.0/16", "vpc_peering_connection_id": "pcx-1"})), planned: more(role)},
	} {
		t.Run(c.name, func(t *testing.T) {
			plan := planOf(t, c.prior, c.planned)
			if c.edit != nil {
				plan = c.edit(t, plan)
			}
			r := readBoth(t, plan, c.live, nil, graph.Snapshot{})
			if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || r.Incomplete != "" {
				t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, c.route)
			}
		})
	}
}

// An API is of the Region that is read, whatever Region the plan's first provider is of.
func TestAnAPIIsOfTheRegionThatIsRead(t *testing.T) {
	doc := `{"openapi":"3.0.1","paths":{"/orders":{"get":{"x-amazon-apigateway-integration":{"type":"aws_proxy","httpMethod":"POST","uri":"` + ordersARN + `"}}}}}`
	made := with(ordersFn(), creates("aws_apigatewayv2_api.http", vals{"name": "orders-http", "protocol_type": "HTTP", "body": doc}, vals{"id": true}, nil),
		v2Stage("aws_apigatewayv2_stage.default", nil, refs{"api_id": refTo("aws_apigatewayv2_api.http", "id")}))
	plan := planOf(t, ordersFn(), made)
	feeds := map[string][]byte{"cloudnet": sharedWeb(t, nil, true), "apigateway": marshal(t, map[string]any{"account": account, "region": "eu-north-1", "rest_apis": []any{}, "http_apis": []any{}})}
	const region = `"constant_value":"eu-north-1"`
	if strings.Count(plan, region) != 1 {
		t.Fatal("the plan names its provider's Region otherwise")
	}
	for name, p := range map[string]string{"the plan's own": plan, "not the plan's": strings.Replace(plan, region, `"constant_value":"us-east-1"`, 1)} {
		if r := verdictFeeds(t, p, feeds, true); !strings.Contains(r.Incomplete, "its routes are written in an OpenAPI document") {
			t.Errorf("read in a Region that is %s: routes %v, incomplete %q: want the document listed", name, routes(r), r.Incomplete)
		}
	}
}

// A read of an account is of one Region: of a plan for another it holds no network and no
// API, and what the estate beside it says of them still counts.
func TestAReadOfAnotherRegionSettlesNothingOfThePlan(t *testing.T) {
	network := func(vpc string) []byte { // with nothing in it
		return marshal(t, map[string]any{"provider": "aws", "security_groups": []any{}, "instances": []any{}, "vpc_peerings": []any{}, "instance_profiles": []any{}, "network_acls": []any{},
			"vpcs":         []any{map[string]any{"VpcId": vpc, "MainRouteTableId": "rtb-0" + vpc, "DefaultNetworkAclId": "acl-0" + vpc}},
			"subnets":      []any{map[string]any{"SubnetId": "subnet-0" + vpc, "VpcId": vpc, "CidrBlock": "10.0.1.0/24", "RouteTableId": "rtb-0" + vpc, "NetworkAclId": "acl-0" + vpc}},
			"route_tables": []any{map[string]any{"RouteTableId": "rtb-0" + vpc, "Routes": []any{}}}})
	}
	apis := func(region string) []byte {
		return marshal(t, map[string]any{"account": account, "region": region, "rest_apis": []any{}, "http_apis": []any{}})
	}
	own := map[string][]byte{"cloudnet": network("vpc-0own"), "apigateway": apis("eu-north-1")}
	other := map[string][]byte{"cloudnet": network("vpc-0far"), "apigateway": apis("us-east-1")}
	anyOf := vals{"source_account": account}
	lets := func(from vals) []res {
		return with(ordersFn(), creates("aws_lambda_permission.api", with0(vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"}, from), vals{"id": true, "statement_id": true}, nil))
	}
	of := func(region, account string) vals {
		return vals{"source_arn": "arn:aws:execute-api:" + region + ":" + account + ":*/*/*"}
	}
	behind := func(tg res) []res {
		return with(lbEdge(), tg, inPlace(listenerTo("aws_lb_listener.l", 80, tgARN0, nil), vals{"id": "listener-1", "arn": "listener-1"}))
	}
	front, anywhere := behind(inPlace(ipTG(tgKnown(0)), vals{"vpc_id": "vpc-0own"})), behind(ipTG(tgKnown(0)))
	edge := exists("aws_lambda_function.edge", vals{"function_name": "edge", "arn": strings.NewReplacer("eu-north-1", "us-east-1", "orders", "edge").Replace(ordersARN), "role": iamARN + "role/edge"})
	// The function orders and its permission in another Region, beside one of the Region read.
	far := func(plan string) string {
		return strings.ReplaceAll(inRegions(t, plan, "eu-north-1", "us-east-1", "aws_lambda_permission.api"), ordersARN, strings.Replace(ordersARN, "eu-north-1", "us-east-1", 1))
	}
	lbFar := func(plan string) string {
		return strings.ReplaceAll(plan, "arn:aws:elasticloadbalancing:eu-north-1", "arn:aws:elasticloadbalancing:us-east-1")
	}
	bare := map[string][]byte{"cloudnet": other["cloudnet"]} // of a Region without APIs, whose name only the read says
	quiet := exists("aws_lambda_function.quiet", vals{"function_name": "quiet", "arn": quietFn, "role": iamARN + "role/quiet"})
	target := creates("aws_lb_target_group_attachment.web", vals{"target_group_arn": tgARN0, "target_id": "10.0.7.7", "port": 8080}, vals{"id": true}, nil)
	http := with(ordersFn(), httpAPIRes(nil), inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"}))
	routed := with(http, v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int9", nil))
	const anyAPI, address = "function orders: the plan lets any API call it", "load balancer edge: it leads to the address 10.0.7.7"
	const leads = "API http1: its route GET /orders leads to an integration "
	for _, c := range []struct {
		name           string
		prior, planned []res
		feeds          map[string][]byte
		note           string
		edit           func(string) string
	}{
		{"a function any API of the account may call, the APIs of its Region read", ordersFn(), lets(anyOf), own, "", nil},
		{"a function any API of the account may call, those of another read", ordersFn(), lets(anyOf), other, anyAPI, nil},
		{"a function any API of its Region may call", ordersFn(), lets(of("eu-north-1", account)), own, "", nil},
		{"a function any API of another Region may call", ordersFn(), lets(of("us-east-1", account)), own, anyAPI, nil},
		{"a function any API of another account may call", ordersFn(), lets(of("eu-north-1", "999988887777")), own, anyAPI, nil},
		{"a function any API of an account may call, told by its number", ordersFn(), lets(vals{"source_account": "999988887777"}), own, anyAPI, nil},
		{"one of the Region read beside one of another", with(ordersFn(), edge), with(lets(anyOf), edge), own, "", nil},
		{"one of another Region beside one of the Region read", with(ordersFn(), quiet), with(lets(anyOf), quiet), own, anyAPI, far},
		{"one any API of any Region may call, of another than the read's", with(ordersFn(), quiet), with(lets(of("*", account)), quiet), own, anyAPI, far},
		{"an address behind a load balancer, its network read", front, with(front, target), own, "", nil},
		{"an address behind a load balancer, that of another Region read", front, with(front, target), other, address, nil},
		{"an address behind a load balancer, that of another Region without APIs read", front, with(front, target), bare, address, nil},
		{"an address behind a load balancer of the Region read, beside a function of another", with(anywhere, edge), with(anywhere, edge, target), own, "", nil},
		{"one behind a load balancer of another Region, beside a function of the Region read", with(anywhere, quiet), with(anywhere, quiet, target), own, address, lbFar},
		{"an open route to an integration held elsewhere, the APIs of its Region read", http, routed, own, leads + "neither the plan nor the account read live holds", nil},
		{"an open route to an integration held elsewhere, those of another read", http, routed, other, leads + "the plan does not hold", nil},
		{"an open route to an integration held elsewhere, a Region without APIs read", http, routed, bare, leads + "the plan does not hold", nil},
		{"an open route to an integration held elsewhere, beside something of the Region read", http, with(routed, inPlace(ipTG(tgKnown(0)), vals{"vpc_id": "vpc-0far"})), other, leads + "neither the plan nor the account read live holds", nil},
	} {
		plan, region := planOf(t, c.prior, c.planned), ""
		if c.edit != nil {
			plan = c.edit(plan)
		}
		if c.feeds["apigateway"] == nil {
			region = "us-east-1"
		}
		if r := verdictFeeds(t, plan, c.feeds, true, region); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, c.note) || c.note == "" && r.Incomplete != "" {
			t.Errorf("%s: routes %v, incomplete %q: want %q", c.name, routes(r), r.Incomplete, c.note)
		}
	}

	// web-1, in a subnet and a group of the estate's, given the administrator role.
	web := with(without(adminRole(), "aws_iam_role_policy_attachment.admin"), exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
		exists("aws_instance.web", with0(webValues(nil), vals{"id": "i-0live", "subnet_id": "subnet-0live", "vpc_security_group_ids": []any{"sg-0live"}})))
	for name, c := range map[string]struct {
		igw   bool
		route string
	}{"open": {true, webRoute}, "behind a private table": {false, ""}} {
		evs, err := cloudnet.New().Parse(bytes.NewReader(sharedWeb(t, []any{perm(22, "0.0.0.0/0")}, c.igw)), ingestion.Options{Account: account})
		if err != nil {
			t.Fatal(err)
		}
		var estate graph.Snapshot
		for _, ev := range evs {
			estate.Nodes, estate.Edges = append(estate.Nodes, ev.Nodes...), append(estate.Edges, ev.Edges...)
		}
		ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, web, with(web, adminAttached))), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account, LiveFeeds: other})
		if err != nil {
			t.Fatal(err)
		}
		if r := judged(t, estate, ch); c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || r.Incomplete != "" {
			t.Errorf("an instance the estate has %s: routes %v, incomplete %q: want %q", name, routes(r), r.Incomplete, c.route)
		}
	}
}

// inRegions is a plan whose default provider is of one Region, and a second one, by which the
// resources given are planned, of another.
func inRegions(t *testing.T, plan, first, second string, by ...string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(plan), &doc); err != nil {
		t.Fatal(err)
	}
	set := func(region string) vals {
		return vals{"name": "aws", "expressions": vals{"region": vals{"constant_value": region}}}
	}
	cfg := doc["configuration"].(map[string]any)
	cfg["provider_config"] = vals{"aws": set(first), "aws.b": set(second)}
	for _, r := range cfg["root_module"].(map[string]any)["resources"].([]any) {
		if r := r.(map[string]any); slices.Contains(by, r["address"].(string)) {
			r["provider_config_key"] = "aws.b"
			by = slices.DeleteFunc(slices.Clone(by), func(addr string) bool { return addr == r["address"] })
		}
	}
	if len(by) != 0 {
		t.Fatalf("the plan holds no %v", by)
	}
	return string(marshal(t, doc))
}

// A resource is of the Region its ARN or its provider says, not of that of the others beside
// it: a route the plan opens on an API of the account leads where that API does, and a URL
// opens the function of its own Region, of two of one name.
func TestEachResourceIsOfItsOwnRegion(t *testing.T) {
	const own, far = "eu-north-1", "us-east-1"
	in := func(arn string) string { return strings.Replace(arn, own, far, 1) }
	edge := exists("aws_lambda_function.edge", vals{"function_name": "edge", "arn": in(ordersARN[:strings.LastIndex(ordersARN, ":")+1]) + "edge", "role": iamARN + "role/edge"})
	open := v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)
	feeds := map[string][]byte{"apigateway": marshal(t, map[string]any{"account": account, "region": own, "http_apis": []any{map[string]any{"apiId": "http1", "name": "orders-http", "protocolType": "HTTP",
		"stages": []any{"$default"}, "autoDeploy": []any{"$default"}, "routes": []any{}, "integrations": []any{map[string]any{"integrationId": "int1", "integrationType": "AWS_PROXY", "integrationUri": ordersARN}}}}})}
	admin := with(ordersFn(), edge)
	for name, plan := range map[string]string{
		"beside a function of another Region":                       planOf(t, admin, with(admin, open)),
		"by a second provider, where the default one is of another": inRegions(t, planOf(t, admin, with(admin, open)), far, own, "aws_apigatewayv2_route.r"),
	} {
		if r := verdictFeeds(t, plan, feeds, true); !has(routes(r), "introduced: orders-http -> orders -> web -> account-admin (effective)") {
			t.Errorf("a route on an API of the account, %s: routes %v, incomplete %q", name, routes(r), r.Incomplete)
		}
	}

	twin := exists("aws_lambda_function.twin", vals{"function_name": "orders", "arn": in(ordersARN), "role": iamARN + "role/quiet"})
	two := with(ordersFn(), roleRes("aws_iam_role.quiet", "quiet", lambdaTrust), twin)
	plan := planOf(t, two, with(two, creates("aws_lambda_function_url.u", vals{"function_name": "orders", "authorization_type": "NONE"}, vals{"id": true, "function_url": true}, nil)))
	const route = "introduced: orders -> web -> account-admin (effective)"
	if r := verdict(t, inRegions(t, plan, own, far, "aws_lambda_function.twin")); !has(routes(r), route) {
		t.Errorf("a URL on the function that holds the account: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	if r := verdict(t, inRegions(t, plan, own, far, "aws_lambda_function.twin", "aws_lambda_function_url.u")); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("a URL on the one of that name in the other Region: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// The roles of an account are in every read of it, and what holds them in one of its Region:
// where that is not the plan's, what else is known of the account says whether anything does.
func TestAReadOfAnotherRegionDoesNotSayWhatHoldsARole(t *testing.T) {
	arn := iamARN + "role/web"
	identities := marshal(t, map[string]any{"UserDetailList": []any{}, "GroupDetailList": []any{}, "Policies": []any{}, "RoleDetailList": []any{map[string]any{"RoleName": "web", "Arn": arn,
		"AssumeRolePolicyDocument": map[string]any{"Version": "2012-10-17", "Statement": []any{}}, "AttachedManagedPolicies": []any{}}}})
	apis := func(region string) []byte {
		return marshal(t, map[string]any{"account": account, "region": region, "http_apis": []any{}})
	}
	held := []res{exists("aws_lambda_function.quiet", vals{"function_name": "quiet", "arn": quietFn, "role": iamARN + "role/quiet"})}
	plan := planOf(t, held, with(held, adminAttached))
	const note = "role web is given more by the plan, and what the plan does not describe may hold it"
	for region, want := range map[string]string{"eu-north-1": "", "us-east-1": note} {
		if r := verdictFeeds(t, plan, map[string][]byte{"iam": identities, "apigateway": apis(region)}, true); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, want) || want == "" && r.Incomplete != "" {
			t.Errorf("read in %s: routes %v, incomplete %q: want %q", region, routes(r), r.Incomplete, want)
		}
	}
	fn := ontology.NewID(ontology.LabelFunction, "arn:aws:lambda:eu-north-1:"+account+":function:job")
	for exposed, route := range map[bool]string{true: "introduced: job -> web -> account-admin (effective)", false: ""} {
		more := graph.Snapshot{Nodes: []ontology.Node{{ID: fn, Label: ontology.LabelFunction, Name: "job", Properties: map[string]any{ontology.PropNetworkExposed: exposed, ontology.PropInternetExposed: exposed}}},
			Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: fn, To: ontology.NewID(ontology.LabelIAMRole, arn), ExploitProbability: 0.9}}}
		evs, err := iam.New().Parse(bytes.NewReader(identities), ingestion.Options{Account: account})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			more.Nodes, more.Edges = append(more.Nodes, ev.Nodes...), append(more.Edges, ev.Edges...)
		}
		ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account, LiveRegion: "us-east-1", LiveFeeds: map[string][]byte{"iam": identities}})
		if err != nil {
			t.Fatal(err)
		}
		if r := judged(t, more, ch); route != "" && !has(routes(r), route) || route == "" && len(r.Blocking) != 0 || r.Incomplete != "" {
			t.Errorf("beside a function that holds it, exposed %v: routes %v, incomplete %q: want %q", exposed, routes(r), r.Incomplete, route)
		}
	}
}

// The same of a load balancer of another configuration: without a listener it lets nothing
// in. While it listens, what the plan takes from behind it still counts.
func TestALiveReadLosesTheListenerThePlanTakesAway(t *testing.T) {
	const on = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":listener/app/edge/0abc/0def"
	role := without(adminRole(), "aws_iam_role_policy_attachment.admin")
	group := exists("aws_lb_target_group.app", vals{"arn": edgeTG, "id": edgeTG, "name": "app", "target_type": "instance", "protocol": "HTTP", "port": 8080, "vpc_id": "vpc-0live"})
	target := exists("aws_lb_target_group_attachment.app", vals{"id": "tga-1", "target_group_arn": edgeTG, "target_id": "i-0live", "port": 8080})
	listens := inPlace(listenerTo("aws_lb_listener.l", 80, edgeTG, nil), vals{"id": on, "arn": on})
	rule := exists("aws_lb_listener_rule.app", vals{"id": "rule-1", "arn": "rule-1", "listener_arn": on, "priority": 10, "action": []any{vals{"type": "forward", "target_group_arn": edgeTG}}})
	live := func(ports ...any) map[string]any {
		m := sharedWebMap([]any{perm(8080, "10.0.0.0/8")}, true)
		m["security_groups"] = append(m["security_groups"].([]any), map[string]any{"GroupId": "sg-0lb", "GroupName": "lb", "IpPermissions": []any{perm(80, "0.0.0.0/0"), perm(443, "0.0.0.0/0")}})
		var serves []any
		for _, port := range ports {
			serves = append(serves, map[string]any{"Protocol": "HTTP", "Port": port})
		}
		m["load_balancers"] = []any{map[string]any{"LoadBalancerArn": edgeLB, "LoadBalancerName": "edge", "Type": "application", "Scheme": "internet-facing", "IpAddressType": "ipv4",
			"SecurityGroups": []any{"sg-0lb"}, "AvailabilityZones": []any{map[string]any{"SubnetId": "subnet-0live"}}, "Listeners": serves,
			"TargetGroups": []any{map[string]any{"TargetGroupArn": edgeTG, "TargetType": "instance", "Protocol": "HTTP", "Port": 8080, "Targets": []any{map[string]any{"Id": "i-0live", "Port": 8080}}}}}}
		return m
	}
	another := []res{creates("aws_lb.two", vals{"name": "two", "internal": false, "load_balancer_type": "application", "security_groups": []any{"sg-0lb"}, "subnets": []any{"subnet-0live"}}, vals{"id": true, "arn": true}, nil),
		creates("aws_lb_listener.two", vals{"port": 80, "protocol": "HTTP", "default_action": []any{vals{"type": "forward", "target_group_arn": edgeTG}}}, vals{"id": true, "arn": true, "load_balancer_arn": true}, refs{"load_balancer_arn": refTo("aws_lb.two", "arn")})}
	const route = "introduced: edge -> web-1 -> web -> account-admin (effective)"
	for _, c := range []struct {
		name           string
		prior, planned []res
		live           map[string]any
		route          string
	}{
		{"nothing", with(role, group, target, listens), with(role, group, target, listens), live(80), route},
		{"its only listener", with(role, group, target, listens), with(role, group, target), live(80), ""},
		{"its only listener, and what that led to", with(role, group, target, listens), role, live(80), ""},
		{"one listener of two", with(role, group, target, listens), with(role, group, target), live(80, 443), route},
		{"a rule of its listener, and what that led to", with(role, group, target, rule), role, live(80), route},
		{"nothing, and puts another in front of a group of the account", role, with(role, another...), live(), strings.Replace(route, "edge", "two", 1)},
	} {
		r := readBoth(t, planOf(t, c.prior, with(c.planned, adminAttached)), c.live, nil, graph.Snapshot{})
		if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || r.Incomplete != "" {
			t.Errorf("%s: routes %v, incomplete %q: want %q", c.name, routes(r), r.Incomplete, c.route)
		}
	}
}

// Two VPCs of one account may use the same addresses: the network a target group is in says
// which of two instances an address is.
func TestALiveReadTellsAnAddressApartByItsVPC(t *testing.T) {
	front := with(adminRole(), exists("aws_security_group.lb", vals{"id": "sg-0lb", "name": "lb", "ingress": []any{ingress(80, "10.0.0.0/8")}}))
	opened := updated(front, "aws_security_group.lb", vals{"ingress": []any{ingress(80, "0.0.0.0/0")}})
	live := func(vpc string, order ...int) map[string]any {
		m := sharedWebMap([]any{perm(8080, "10.0.0.0/8")}, true)
		web := m["instances"].([]any)[0].(map[string]any)
		web["VpcId"] = "vpc-0live"
		web["NetworkInterfaces"] = []any{}
		other := maps.Clone(web)
		maps.Copy(other, map[string]any{"InstanceId": "i-0other", "SubnetId": "subnet-0other", "VpcId": "vpc-0other", "Tags": []any{map[string]any{"Key": "Name", "Value": "stage-1"}}, "IamInstanceProfile": nil})
		both := []any{web, other}
		m["instances"] = []any{both[order[0]], both[order[1]]}
		m["subnets"] = []any{map[string]any{"SubnetId": "subnet-0live", "VpcId": "vpc-0live", "CidrBlock": "10.0.1.0/24", "RouteTableId": "rtb-0live", "NetworkAclId": "acl-0live"},
			map[string]any{"SubnetId": "subnet-0other", "VpcId": "vpc-0other", "CidrBlock": "10.0.1.0/24", "RouteTableId": "rtb-0live", "NetworkAclId": "acl-0live"}}
		m["security_groups"] = append(m["security_groups"].([]any), map[string]any{"GroupId": "sg-0lb", "GroupName": "lb", "IpPermissions": []any{perm(80, "10.0.0.0/8")}})
		m["load_balancers"] = []any{map[string]any{"LoadBalancerArn": edgeLB, "LoadBalancerName": "edge", "Type": "application", "Scheme": "internet-facing", "IpAddressType": "ipv4",
			"SecurityGroups": []any{"sg-0lb"}, "AvailabilityZones": []any{map[string]any{"SubnetId": "subnet-0live"}}, "Listeners": []any{map[string]any{"Protocol": "HTTP", "Port": 80}},
			"TargetGroups": []any{map[string]any{"TargetGroupArn": edgeTG, "TargetType": "ip", "Protocol": "HTTP", "Port": 8080, "VpcId": vpc, "Targets": []any{map[string]any{"Id": "10.0.1.10", "Port": 8080}}}}}}
		return m
	}
	const route = "introduced: edge -> web-1 -> web -> account-admin (effective)"
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		for vpc, want := range map[string]bool{"vpc-0live": true, "vpc-0other": false} {
			r := readBoth(t, planOf(t, front, opened), live(vpc, order...), nil, graph.Snapshot{})
			if has(routes(r), route) != want || !want && len(r.Blocking) != 0 || r.Incomplete != "" {
				t.Errorf("a target group of %s, the instances listed in the order %v: routes %v, incomplete %q: want a route %v", vpc, order, routes(r), r.Incomplete, want)
			}
		}
	}
}

// What the account did not give is not said to be missing from it, nor listed twice; and a
// default security group the plan adopts is there, whatever was read.
func TestAVerdictSaysWhatOfTheAccountWasRead(t *testing.T) {
	quiet := without(closedWeb(false), "aws_instance.web")
	opens := creates("aws_vpc_security_group_ingress_rule.ssh", vals{"security_group_id": "sg-0own", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"}, vals{"id": true}, nil)
	launched := newWeb(vals{"vpc_security_group_ids": []any{"sg-0else"}})
	api := with(ordersFn(), v2Route("aws_apigatewayv2_route.r", "http1", nil, refs{"target": refTo("aws_apigatewayv2_integration.i", "id")}), v2Integration("aws_apigatewayv2_integration.i", "http1", ordersARN, nil))
	adopts := creates("aws_default_security_group.d", vals{"vpc_id": "vpc-0a1", "ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true, "arn": true}, nil)
	const mayUse, notHeld = "what the plan does not describe", "the account read live"
	network, identities := marshal(t, sharedWebMap(nil, true)), marshal(t, map[string]any{"UserDetailList": []any{}, "GroupDetailList": []any{}, "RoleDetailList": []any{}, "Policies": []any{}})
	apisOf := func(region string) []byte {
		return marshal(t, map[string]any{"account": account, "region": region, "rest_apis": []any{}, "http_apis": []any{}})
	}
	apis := apisOf("eu-north-1")
	// A load balancer of the account, which a read that was let list none leaves out.
	fronted := sharedWebMap(nil, true)
	fronted["load_balancers"] = []any{map[string]any{"LoadBalancerArn": edgeLB, "LoadBalancerName": "edge", "Type": "application", "Scheme": "internal"}}
	target := with(adminRole(), createdWeb()...)
	registers := creates("aws_lb_target_group_attachment.web", vals{"target_group_arn": tgARN0, "port": 8080}, vals{"id": true, "target_id": true}, refs{"target_id": refTo("aws_instance.web", "id")})
	for _, c := range []struct {
		name           string
		prior, planned []res
		feeds          map[string][]byte
		about, not     string
	}{
		{"a group, of a network of another Region", quiet, with(quiet, opens), map[string][]byte{"cloudnet": network, "iam": identities, "apigateway": apisOf("us-east-1")}, "security group sg-0own", notHeld},
		{"a target group, of load balancers that were read", target, with(target, registers), map[string][]byte{"cloudnet": marshal(t, fronted), "iam": identities}, "target group " + tgARN0, "is not in the plan"},
		{"a target group, of load balancers that were refused", target, with(target, registers), map[string][]byte{"cloudnet": network, "iam": identities}, "target group " + tgARN0, notHeld},
		{"a group, of a network that was read", quiet, with(quiet, opens), map[string][]byte{"cloudnet": network, "iam": identities}, "security group sg-0own", mayUse},
		{"a group, of one that was refused", quiet, with(quiet, opens), map[string][]byte{"iam": identities}, "security group sg-0own", notHeld},
		{"the group of an instance, of a network that was read", quiet, with(quiet, launched, adminAttached), map[string][]byte{"cloudnet": network, "iam": identities}, "its security group sg-0else has rules neither", "rules the configuration does not hold"},
		{"the group of an instance, of one that was refused", quiet, with(quiet, launched, adminAttached), map[string][]byte{"iam": identities}, "its security group sg-0else has rules the configuration", notHeld},
		{"an API, of APIs that were read", ordersFn(), api, map[string][]byte{"cloudnet": network, "iam": identities, "apigateway": apis}, "API http1", mayUse},
		{"an API, of APIs that were refused", ordersFn(), api, map[string][]byte{"cloudnet": network, "iam": identities}, "API http1", notHeld},
		{"a VPC's default group the plan adopts", quiet, with(quiet, adopts), map[string][]byte{"cloudnet": network, "iam": identities}, "security group aws_default_security_group.d", notHeld},
	} {
		ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, c.prior, c.planned)), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account, LiveFeeds: c.feeds})
		if err != nil {
			t.Fatal(err)
		}
		r := judged(t, graph.Snapshot{}, ch)
		var about []string
		for _, n := range r.Outside {
			if strings.Contains(n, c.about) {
				about = append(about, n)
			}
			if strings.Contains(n, c.about) && strings.Contains(n, c.not) || strings.Contains(n, "planned:") {
				t.Errorf("%s: %q", c.name, n)
			}
		}
		if len(about) != 1 {
			t.Errorf("%s: said %d times in %q, want once: %q", c.name, len(about), r.Outside, c.about)
		}
	}
}

// Another account holds nothing of what a plan names, whatever a read of it brings.
func TestAPlanIsLaidOverItsOwnAccountAlone(t *testing.T) {
	opens := creates("aws_vpc_security_group_ingress_rule.ssh", vals{"security_group_id": "sg-0live", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"}, vals{"id": true}, nil)
	for read, want := range map[string]string{account: "", "999988887777": "security group sg-0live is opened to the internet on tcp/22"} {
		ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, adminRole(), with(adminRole(), opens))), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee",
			LiveAccount: read, LiveFeeds: map[string][]byte{"cloudnet": sharedWeb(t, nil, true)}})
		if err != nil {
			t.Fatal(err)
		}
		r := judged(t, graph.Snapshot{}, ch)
		if ch.Account != account || has(routes(r), webRoute) != (want == "") || !strings.Contains(r.Incomplete, want) || want == "" && r.Incomplete != "" {
			t.Errorf("account %s read: a plan of %s, routes %v, incomplete %q: want %q", read, ch.Account, routes(r), r.Incomplete, want)
		}
	}
}

// The same of an API: the stages and the routes the plan takes away, and what it does not.
// A route goes once a stage takes a deployment that has it no more, or deploys by itself.
func TestALiveReadLosesTheRoutesThePlanTakesAway(t *testing.T) {
	const orders = "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	role := without(ordersFn(), "aws_iam_role_policy_attachment.admin")
	more := func(l []res) []res { return with(l, adminAttached) }
	route := inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1"})
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	path := exists("data.aws_api_gateway_resource.orders", vals{"id": "res-orders", "rest_api_id": restID, "path": "/orders", "path_part": "orders", "parent_id": "root0"})
	get := inPlace(method("aws_api_gateway_method.m", restID, "res-orders", "NONE", nil), vals{"id": "agm-1"})
	prod := inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"})
	deployment := exists("aws_api_gateway_deployment.d", vals{"id": "dep0", "rest_api_id": restID})
	again := []res{creates("aws_api_gateway_deployment.d", vals{"rest_api_id": restID}, vals{"id": true}, nil), deployedAgain(prod)}
	// waiting is an HTTP API's record whose stage serves a change only once deployed again.
	waiting := func(m map[string]any) map[string]any {
		delete(m["http_apis"].([]any)[0].(map[string]any), "autoDeploy")
		return m
	}
	http := func(keys ...string) map[string]any {
		var on []any
		for _, k := range keys {
			on = append(on, map[string]any{"routeKey": k, "authorizationType": "NONE", "target": "integrations/int1"})
		}
		return map[string]any{"http_apis": []any{map[string]any{"apiId": "http1", "name": "orders-http", "protocolType": "HTTP", "stages": []any{"$default"}, "autoDeploy": []any{"$default"}, "routes": on,
			"integrations": []any{map[string]any{"integrationId": "int1", "integrationType": "AWS_PROXY", "integrationUri": orders}}}}}
	}
	// named is an API of two stages, whose route calls the function each names.
	named := func(one, calls, two, other string) map[string]any {
		m := http("GET /orders")
		api := m["http_apis"].([]any)[0].(map[string]any)
		api["stages"], api["autoDeploy"], api["stageVariables"] = []any{one, two}, []any{one, two}, map[string]any{one: map[string]any{"fn": calls}, two: map[string]any{"fn": other}}
		api["integrations"].([]any)[0].(map[string]any)["integrationUri"] = strings.Replace(orders, "orders", "${stageVariables.fn}", 1)
		return m
	}
	rest := func(verbs ...string) map[string]any {
		var on []any
		for _, v := range verbs {
			on = append(on, map[string]any{"path": "/orders", "httpMethod": v, "authorizationType": "NONE", "integrationType": "AWS_PROXY", "integrationUri": ordersInvoke()})
		}
		return map[string]any{"rest_apis": []any{map[string]any{"id": restID, "name": "orders-rest", "endpointTypes": []any{"REGIONAL"}, "stages": []any{"prod"}, "methods": on}}}
	}
	const viaHTTP, viaREST = "introduced: orders-http -> orders -> web -> account-admin (effective)", "introduced: orders-rest -> orders -> web -> account-admin (effective)"
	for _, c := range []struct {
		name           string
		prior, planned []res
		live           map[string]any
		route          string
	}{
		{name: "nothing of an HTTP API", prior: with(role, route, stage), planned: more(with(role, route, stage)), live: http("GET /orders"), route: viaHTTP},
		{name: "the route of an HTTP API", prior: with(role, route), planned: more(role), live: http("GET /orders")},
		{name: "one route of an HTTP API", prior: with(role, route), planned: more(role), live: http("GET /orders", "GET /all"), route: viaHTTP},
		{name: "the route of an HTTP API that waits for a deployment", prior: with(role, route), planned: more(role), live: waiting(http("GET /orders")), route: viaHTTP},
		{name: "a route put behind an authorizer", prior: with(role, route), planned: more(with(role, inPlace(route, vals{"authorization_type": "JWT"}))), live: http("GET /orders")},
		{name: "a route put behind an authorizer, of an API that waits for a deployment", prior: with(role, route),
			planned: more(with(role, inPlace(route, vals{"authorization_type": "JWT"}))), live: waiting(http("GET /orders")), route: viaHTTP},
		{name: "the stage of an HTTP API", prior: with(role, stage), planned: more(role), live: http("GET /orders")},
		{name: "the stage of an HTTP API, and another calls the function", prior: with(role, stage), planned: more(role), live: named("$default", "quiet", "next", "orders"), route: viaHTTP},
		{name: "nothing of a REST API", prior: with(role, path, get, prod), planned: more(with(role, path, get, prod)), live: rest("GET"), route: viaREST},
		{name: "the method of a REST API, which its stage goes on serving", prior: with(role, path, get), planned: more(with(role, path)), live: rest("GET"), route: viaREST},
		{name: "the method of a REST API, whose stage the plan leaves on the deployment it was", prior: with(role, path, get, deployment, prod), planned: more(with(role, path, deployment, prod)), live: rest("GET"), route: viaREST},
		{name: "the method of a REST API the plan deploys again", prior: with(role, path, get, deployment, prod), planned: more(with(role, path, again[0], again[1])), live: rest("GET")},
		{name: "the same, with a stage of another configuration", prior: with(role, path, get, deployment, prod), planned: more(with(role, path, again[0], again[1])), live: staged(rest("GET"), "prod", "v1"), route: viaREST},
		{name: "a method put behind the API's callers' keys, and not deployed", prior: with(role, path, get), planned: more(with(role, path, inPlace(get, vals{"authorization": "AWS_IAM"}))), live: rest("GET"), route: viaREST},
		{name: "a resource policy that keeps the internet out, and is not deployed", prior: with(role, restAPIRes(), path, get, deployment, prod),
			planned: more(with(role, having([]res{restAPIRes()}, "aws_api_gateway_rest_api.api", vals{"policy": officeOnly})[0], path, get, deployment, prod)), live: rest("GET"), route: viaREST},
		{name: "a resource policy that keeps the internet out, deployed", prior: with(role, restAPIRes(), path, get, deployment, prod),
			planned: more(with(role, having([]res{restAPIRes()}, "aws_api_gateway_rest_api.api", vals{"policy": officeOnly})[0], path, get, again[0], again[1])), live: rest("GET")},
		{name: "one method of a REST API", prior: with(role, path, get), planned: more(with(role, path)), live: rest("GET", "POST"), route: viaREST},
		{name: "the stage of a REST API", prior: with(role, prod), planned: more(role), live: rest("GET")},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.live["account"], c.live["region"] = account, "eu-north-1"
			r := verdictFeeds(t, planOf(t, c.prior, c.planned), map[string][]byte{"cloudnet": sharedWeb(t, nil, true), "apigateway": marshal(t, c.live)}, true)
			if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || r.Incomplete != "" {
				t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, c.route)
			}
		})
	}
}

// deployedAgain is a stage that takes a deployment the plan makes.
func deployedAgain(stage res) res {
	v := maps.Clone(stage.values)
	delete(v, "deployment_id")
	return res{addr: stage.addr, values: v, unknown: vals{"deployment_id": true}, refs: refs{"deployment_id": refTo("aws_api_gateway_deployment.d", "id")}, actions: []string{"update"}}
}

// staged is the account's record of a REST API with the stages given.
func staged(m map[string]any, names ...any) map[string]any {
	m["rest_apis"].([]any)[0].(map[string]any)["stages"] = names
	return m
}

// officeOnly is a REST API's resource policy that lets in one network.
const officeOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":["203.0.113.0/24"]}}}]}`

// The roles, profiles and policies the plan names and does not define are the account's, by
// the ARN the account gives them and with what it says they may do.
func TestALiveReadHoldsTheIdentitiesOfThePlan(t *testing.T) {
	const arn, nightly = "arn:aws:iam::" + account + ":", "arn:aws:sts::" + account + ":assumed-role/partner/nightly"
	role := func(path, name string, policies ...any) map[string]any {
		return map[string]any{"RoleName": name, "Arn": arn + "role" + path + name, "AssumeRolePolicyDocument": map[string]any{"Version": "2012-10-17", "Statement": []any{}},
			"AttachedManagedPolicies": policies}
	}
	everything := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Action": "*", "Resource": "*"}}}
	policy := func(name string, document map[string]any) map[string]any {
		return map[string]any{"PolicyName": name, "Arn": arn + "policy/" + name, "DefaultVersionId": "v1",
			"PolicyVersionList": []any{map[string]any{"VersionId": "v1", "IsDefaultVersion": true, "Document": document}}}
	}
	admin := policy("AdministratorAccess", everything)
	admin["Arn"] = adminARN
	identities := func(policies []any, roles ...any) map[string]any {
		return map[string]any{"UserDetailList": []any{}, "GroupDetailList": []any{}, "RoleDetailList": roles, "Policies": policies}
	}
	users := identities([]any{})
	users["UserDetailList"] = []any{map[string]any{"UserName": "ana", "Arn": arn + "user/ana"}}
	network := sharedWebMap([]any{perm(22, "0.0.0.0/0")}, true)
	network["instance_profiles"] = append(network["instance_profiles"].([]any), map[string]any{"Arn": arn + "instance-profile/shared",
		"Roles": []any{map[string]any{"Arn": arn + "role/shared", "RoleName": "shared"}}})
	attach := func(role, policy string) res {
		return creates("aws_iam_role_policy_attachment.more", vals{"role": role, "policy_arn": policy}, vals{"id": true}, nil)
	}
	other := exists("aws_iam_role.other", vals{"name": "other", "path": "/", "arn": arn + "role/other", "assume_role_policy": `{"Statement":[]}`})
	bare := having(openWeb(false), "aws_instance.web", vals{"iam_instance_profile": ""})
	// A function another configuration holds, open to the internet, whose role is under a path.
	fn := ontology.NewID(ontology.LabelFunction, "arn:aws:lambda:eu-north-1:"+account+":function:job")
	job := func(role string) graph.Snapshot {
		return graph.Snapshot{Nodes: []ontology.Node{{ID: fn, Label: ontology.LabelFunction, Name: "job", Properties: map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}}},
			Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: fn, To: ontology.NewID(ontology.LabelIAMRole, arn+role), ExploitProbability: 0.9}}}
	}
	// A bucket the graph holds and the plan does not.
	bucket := func(jewel bool) graph.Snapshot {
		return graph.Snapshot{Nodes: []ontology.Node{{ID: ontology.NewID(ontology.LabelBucket, "acme-exports"), Label: ontology.LabelBucket, Name: "acme-exports",
			Properties: map[string]any{ontology.PropNetworkExposed: false, ontology.PropCrownJewel: jewel}}}}
	}

	for _, c := range []struct {
		name           string
		prior, planned []res
		iam            map[string]any
		estate         graph.Snapshot
		route, note    string
	}{
		{name: "a policy that allows everything attached to the role", prior: openWeb(false), planned: with(openWeb(false), attach("web", arn+"policy/shared")),
			iam: identities([]any{policy("shared", everything)}, role("/", "web")), route: webRoute},
		{name: "a policy that allows nothing", prior: openWeb(false), planned: with(openWeb(false), attach("web", arn+"policy/shared")),
			iam: identities([]any{policy("shared", map[string]any{"Version": "2012-10-17", "Statement": []any{}})}, role("/", "web"))},
		{name: "a profile whose role is administrator given to the instance", prior: bare, planned: updated(bare, "aws_instance.web", vals{"iam_instance_profile": "shared"}),
			iam: identities([]any{admin}, role("/", "shared", map[string]any{"PolicyName": "AdministratorAccess", "PolicyArn": adminARN})), route: "introduced: web-1 -> shared -> account-admin (effective)"},
		{name: "a profile whose role may do nothing", prior: bare, planned: updated(bare, "aws_instance.web", vals{"iam_instance_profile": "shared"}), iam: identities([]any{}, role("/", "shared"))},
		{name: "a role named by its name, under a path in the account", prior: []res{other}, planned: []res{other, attach("orders-role", adminARN)}, iam: identities([]any{}, role("/service-role/", "orders-role")),
			estate: job("role/service-role/orders-role"), route: "introduced: job -> orders-role -> account-admin (effective)"},
		{name: "a bucket opened to a role an exposed function holds", prior: []res{pii("acme-exports")}, planned: []res{pii("acme-exports"), readable("acme-exports", arn+"role/partner")},
			iam: identities([]any{}, role("/", "partner")), estate: job("role/partner"), route: "introduced: job -> partner -> acme-exports"},
		{name: "a bucket opened to a user of the account", prior: []res{pii("acme-exports")}, planned: []res{pii("acme-exports"), readable("acme-exports", arn+"user/ana")}, iam: users},
		{name: "a bucket opened to a role nothing holds", prior: []res{pii("acme-exports")}, planned: []res{pii("acme-exports"), readable("acme-exports", arn+"role/partner")},
			iam: identities([]any{}, role("/", "partner"))},
		{name: "a bucket opened to a session of a role nothing holds, under a path in the account", prior: []res{pii("acme-exports")}, planned: []res{pii("acme-exports"), readable("acme-exports", nightly)},
			iam: identities([]any{}, role("/aws-reserved/sso.amazonaws.com/", "partner"))},
		{name: "a bucket opened to a session of a role an exposed function holds", prior: []res{pii("acme-exports")}, planned: []res{pii("acme-exports"), readable("acme-exports", nightly)},
			iam: identities([]any{}, role("/service-role/", "partner")), estate: job("role/service-role/partner"), note: "bucket acme-exports: its policy lets in the role session partner/nightly"},
		{name: "a bucket of the graph that holds what matters opened to the role of web-1", prior: openWeb(false), planned: with(openWeb(false), readable("acme-exports", webRoleARN)),
			iam: identities([]any{}, role("/", "web")), estate: bucket(true), route: "introduced: web-1 -> web -> acme-exports"},
		{name: "a bucket of the graph that does not opened to it", prior: openWeb(false), planned: with(openWeb(false), readable("acme-exports", webRoleARN)),
			iam: identities([]any{}, role("/", "web")), estate: bucket(false)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := readBoth(t, planOf(t, c.prior, c.planned), network, c.iam, c.estate)
			if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) || (r.Incomplete != "") != (c.note != "") || !strings.Contains(r.Incomplete, c.note) {
				t.Errorf("routes %v, incomplete %q: want route %q, note %q", routes(r), r.Incomplete, c.route, c.note)
			}
		})
	}
}

// The account knows the role of the tasks a service runs, whichever revision that is, and
// not that of one the plan or a deployment moves it to.
func TestALiveReadSaysWhichRoleTasksHold(t *testing.T) {
	runs := func(role string) map[string]any {
		return map[string]any{"ecs_services": []any{map[string]any{"serviceArn": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api", "serviceName": "api",
			"clusterArn": "arn:aws:ecs:eu-north-1:" + account + ":cluster/main", "securityGroups": []any{"sg-0a1"}, "subnets": []any{"subnet-0a1"},
			"assignPublicIp": "ENABLED", "taskRoleArn": iamARN + "role/" + role}}}
	}
	quiet, back := apiRuns(appTask+":9", "quiet"), apiRuns(appTask+":9", "boss")
	for _, c := range []struct {
		name           string
		prior, planned []res
		live           map[string]any
		route, note    string
	}{
		{name: "the role that is given everything", prior: quiet, planned: attached(quiet, "task", adminARN), live: runs("task"), route: "introduced: api -> task -> account-admin (effective)"},
		{name: "another", prior: quiet, planned: attached(quiet, "task", adminARN), live: runs("quiet")},
		{name: "not that of the revision the plan holds", prior: apiRuns(appTask+":9", "task"), planned: attached(apiRuns(appTask+":9", "task"), "task", adminARN), live: runs("quiet")},
		{name: "of a service moved to a revision nobody holds", prior: quiet, planned: updated(quiet, "aws_ecs_service.s", vals{"task_definition": appTask + ":12"}), live: runs("quiet"),
			note: "aws_ecs_service.s: its task definition " + appTask + ":12 is outside the plan"},
		{name: "of a service that stays while the plan registers another", prior: quiet, planned: registering(quiet, iamARN+"role/boss"), live: runs("quiet"),
			note: "aws_ecs_service.s: it stays on the task definition " + appTask + ":9 while the plan registers another revision"},
		{name: "of a service that holds the account already", prior: quiet, planned: registering(quiet, iamARN+"role/boss"), live: runs("boss")},
		{name: "of one put back on the revision the plan holds, whose role holds the account", prior: back, planned: updated(back, "aws_ecs_service.s", vals{"task_definition": appTask + ":7"}), live: runs("quiet"),
			route: "introduced: api -> boss -> account-admin (effective)"},
		{name: "the same, where the tasks held that role before", prior: back, planned: updated(back, "aws_ecs_service.s", vals{"task_definition": appTask + ":7"}), live: runs("boss")},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := readBoth(t, planOf(t, c.prior, c.planned), c.live, map[string]any{"RoleDetailList": []any{}}, graph.Snapshot{})
			if c.route == "" && len(r.Blocking) != 0 || c.route != "" && !has(routes(r), c.route) {
				t.Errorf("routes %v: want %q", routes(r), c.route)
			}
			if noted := slices.ContainsFunc(r.Outside, func(n string) bool { return strings.Contains(n, c.note) }); c.note != "" && !noted || c.note == "" && r.Incomplete != "" {
				t.Errorf("incomplete %q, notes %q: want %q", r.Incomplete, r.Outside, c.note)
			}
		})
	}
}

// What the plan holds a part of, the server's graph may hold whole: what the plan says of
// how the internet gets to it is then no better, and does not close what the graph has
// open. Where the graph does not hold it, the plan's word stands.
func TestAnEstateIsNotClosedByThePlansPartOfIt(t *testing.T) {
	open := func(label ontology.Label, id, name string) ontology.Node {
		return ontology.Node{ID: id, Label: label, Name: name, Properties: map[string]any{ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true}}
	}
	service := inPlace(service("aws_ecs_service.s", "api", "arn:aws:ecs:eu-north-1:"+account+":task-definition/app:3", nil, true, nil), vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api",
		"network_configuration": []any{vals{"subnets": []any{"subnet-0x"}, "security_groups": []any{"sg-0out"}, "assign_public_ip": true}}})
	def := exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 3, "arn": "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app:3", "id": "app", "task_role_arn": webRoleARN})
	fnARN := "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	noRole := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") }

	for _, c := range []struct {
		name           string
		prior          []res
		estate, absent ontology.Node
		route          string
	}{
		{name: "a service in a security group held elsewhere", prior: with(noRole(adminRole()), def, service), route: "introduced: api -> web -> account-admin (effective)",
			estate: open(ontology.LabelContainer, ontology.NewID(ontology.LabelContainer, "arn:aws:ecs:eu-north-1:"+account+":service/main/api"), "api")},
		{name: "a function whose URL is held elsewhere", prior: noRole(ordersFn()), route: "introduced: orders -> web -> account-admin (effective)",
			estate: open(ontology.LabelFunction, ontology.NewID(ontology.LabelFunction, fnARN), "orders")},
	} {
		t.Run(c.name, func(t *testing.T) {
			plan := planOf(t, c.prior, with(c.prior, adminAttached))
			if r := verdictOn(t, plan, graph.Snapshot{Nodes: []ontology.Node{c.estate}}); !has(routes(r), c.route) {
				t.Errorf("open in the graph: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, c.route)
			}
			shut := c.estate
			shut.Properties = map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false}
			if r := verdictOn(t, plan, graph.Snapshot{Nodes: []ontology.Node{shut}}); len(r.Blocking) != 0 || r.Incomplete != "" {
				t.Errorf("closed in the graph: routes %v, incomplete %q: want none", routes(r), r.Incomplete)
			}
		})
	}

	// An instance the plan holds whole and leaves as it was, in a graph that does not hold it.
	plan := planOf(t, openWeb(false), with(openWeb(false), adminAttached))
	other := open(ontology.LabelVirtualMachine, ontology.NewID(ontology.LabelVirtualMachine, "aws:"+account+":i-0other"), "other")
	if r := verdictOn(t, plan, graph.Snapshot{Nodes: []ontology.Node{other}}); !has(routes(r), webRoute) {
		t.Errorf("a graph without the instance: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, webRoute)
	}
}

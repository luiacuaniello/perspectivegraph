package terraform_test

// What AWS makes with a VPC - a security group, a route table, a network ACL, and in the
// VPC an account comes with its subnets too - is there whether or not a configuration names
// it: what names no group is in the default one, a configuration that takes one of them on
// takes what others use already, and one that lets it go leaves it as it is.

import "testing"

// defaultVPC is the VPC an account comes with, whose main route table is another than the
// one it came with, and defaultSubnet a subnet of it.
func defaultVPC() res {
	return exists("aws_default_vpc.main", vals{"id": "vpc-0df", "cidr_block": "172.31.0.0/16", "main_route_table_id": "rtb-0pr", "default_route_table_id": "rtb-0df",
		"default_security_group_id": "sg-0df", "default_network_acl_id": "acl-0df", "force_destroy": false})
}

func defaultSubnet() res {
	return exists("aws_default_subnet.a", vals{"id": "subnet-0df", "vpc_id": "vpc-0df", "availability_zone": "eu-north-1a", "cidr_block": "172.31.0.0/20", "map_public_ip_on_launch": true, "force_destroy": false})
}

// Taken out of the configuration, the VPC an account comes with and its subnets stay, with
// what is in them. So what the plan takes away beside them - the route table, the network
// ACL that kept the internet out - it takes from them.
func TestADefaultVPCTakenOutOfTheConfigurationStays(t *testing.T) {
	private := exists("aws_route_table.private", vals{"id": "rtb-0pr", "vpc_id": "vpc-0df", "route": []any{vals{"cidr_block": "172.31.0.0/16", "gateway_id": "local"}}})
	main := exists("aws_main_route_table_association.m", vals{"id": "rtbassoc-m", "vpc_id": "vpc-0df", "route_table_id": "rtb-0pr", "original_route_table_id": "rtb-0df"})
	strict := exists("aws_network_acl.strict", vals{"id": "acl-0st", "vpc_id": "vpc-0df", "subnet_ids": []any{}, "egress": []any{}, "ingress": only443()})
	under := exists("aws_network_acl_association.a", vals{"id": "aclassoc-a", "subnet_id": "subnet-0df", "network_acl_id": "acl-0st"})
	routed, walled := with(closedWeb(true), defaultVPC(), private, main), with(closedWeb(true), defaultSubnet(), strict, under)
	gone := func(l []res, addr string, more ...string) []res { return without(l, append(more, addr)...) }
	own := func(l []res, addr, as string, force any) []res { // the same, made by the configuration or to be destroyed with it
		out := having(l, addr, vals{"force_destroy": force})
		for i := range out {
			if out[i].addr == addr {
				out[i].addr = as
			}
		}
		return out
	}
	const vpc, subnet = "aws_default_vpc.main", "aws_default_subnet.a"
	judgeElsewhere(t, []elsewhereCase{
		{name: "the VPC with its main route table", prior: routed, planned: gone(routed, vpc, "aws_main_route_table_association.m"),
			note: "VPC vpc-0df is given the main route table rtb-0df, whose routes the plan does not hold"},
		{name: "the VPC alone", prior: routed, planned: gone(routed, vpc)},
		{name: "the VPC, destroyed", prior: own(routed, vpc, vpc, true), planned: gone(routed, vpc, "aws_main_route_table_association.m")},
		{name: "a VPC of the configuration", prior: own(routed, vpc, "aws_vpc.main", nil), planned: gone(routed, vpc, "aws_main_route_table_association.m")},
		{name: "a subnet with its network ACL", prior: walled, planned: gone(walled, subnet, "aws_network_acl_association.a"),
			note: "subnet subnet-0df leaves network ACL acl-0st for the default one of its VPC, which the plan does not hold"},
		{name: "a subnet alone", prior: walled, planned: gone(walled, subnet)},
		{name: "a subnet, destroyed", prior: own(walled, subnet, subnet, true), planned: gone(walled, subnet, "aws_network_acl_association.a")},
		{name: "a subnet of the configuration", prior: own(walled, subnet, "aws_subnet.a", nil), planned: gone(walled, subnet, "aws_network_acl_association.a")},
	})
}

// A configuration that takes on the VPC an account comes with, or a subnet of it, makes
// nothing: what it opens there is opened for what is in it already. What it makes itself has
// nothing in it yet.
func TestADefaultVPCTakenOnIsNotEmpty(t *testing.T) {
	anyone := []any{ingress(22, "0.0.0.0/0")}
	pub := exists("aws_route_table.pub", vals{"id": "rtb-0pub", "vpc_id": "vpc-0df", "route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0df"}}})
	takes := func(typ string, v vals) res {
		return creates(typ, v, vals{"id": true, "vpc_id": true, "default_security_group_id": true, "main_route_table_id": true}, nil)
	}
	group := func(vpc string) res {
		return creates("aws_default_security_group.d", vals{"ingress": anyone}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refTo(vpc, "id")})
	}
	behind := func(subnet string) res {
		return creates("aws_route_table_association.a", vals{"route_table_id": "rtb-0pub"}, vals{"id": true, "subnet_id": true}, refs{"subnet_id": refTo(subnet, "id")})
	}
	zone := vals{"availability_zone": "eu-north-1a"}
	base := with(closedWeb(true), pub)
	judgeElsewhere(t, []elsewhereCase{
		{name: "its default group opened", prior: base, planned: with(base, takes("aws_default_vpc.main", vals{}), group("aws_default_vpc.main")),
			note: "security group aws_default_vpc.main.default is opened to the internet on tcp/22, and what the plan does not describe"},
		{name: "the default group of a VPC it makes opened", prior: base, planned: with(base, takes("aws_vpc.main", vals{"cidr_block": "10.9.0.0/16"}), group("aws_vpc.main"))},
		{name: "a subnet of it routed to the internet", prior: base, planned: with(base, takes("aws_default_subnet.a", zone), behind("aws_default_subnet.a")),
			note: "subnet aws_default_subnet.a is routed to the internet, and instances the plan does not describe may be in it"},
		{name: "a subnet it makes routed to the internet", prior: base, planned: with(base, takes("aws_subnet.a", vals{"cidr_block": "10.9.0.0/24"}), behind("aws_subnet.a"))},
		{name: "a subnet of it, and nothing else", prior: base, planned: with(base, takes("aws_default_subnet.a", zone))},
	})
}

// A group shows the rules written beside it, and a table its routes: the state of a plan that
// takes one of them away still does, and the plan leaves them out.
func TestWhatAGroupStillShowsOfARuleThePlanTakesAway(t *testing.T) {
	const anywhere = "0.0.0.0/0"
	web := openWeb(false) // the group shows SSH from anywhere, the table its route to the internet
	more := func(l []res) []res { return with(l, adminAttached) }
	rule := func(port int, cidr string) res {
		return exists("aws_vpc_security_group_ingress_rule.ssh", vals{"id": "sgr-1", "security_group_id": "sg-0a1", "ip_protocol": "tcp", "from_port": port, "to_port": port, "cidr_ipv4": cidr})
	}
	old := exists("aws_security_group_rule.ssh", vals{"id": "sgrule-1", "security_group_id": "sg-0a1", "type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": []any{anywhere}, "self": false})
	out := exists("aws_route.out", vals{"id": "r-1", "route_table_id": "rtb-0a1", "destination_cidr_block": anywhere, "gateway_id": "igw-0a1"})
	peer := exists("aws_route.peer", vals{"id": "r-2", "route_table_id": "rtb-0a1", "destination_cidr_block": "10.9.0.0/16", "vpc_peering_connection_id": "pcx-1"})
	two := having(web, "aws_security_group.web", vals{"ingress": []any{ingress(22, anywhere), ingress(3389, anywhere)}})
	led := func(r res, change vals) res { return updated([]res{r}, r.addr, change)[0] } // changed by the plan
	written := func(addr, attr string) []res {                                          // web, with the attribute in the configuration of addr
		l := having(web, addr, nil)
		for i := range l {
			if l[i].addr == addr {
				l[i].refs = refs{attr: {}}
			}
		}
		return l
	}
	unsettled := creates("aws_vpc_security_group_ingress_rule.more", vals{"security_group_id": "sg-0a1", "ip_protocol": "tcp", "from_port": 22, "to_port": 22}, vals{"id": true, "cidr_ipv4": true}, refs{"cidr_ipv4": {"data.http.office.body", "data.http.office"}})
	judgeElsewhere(t, []elsewhereCase{
		{name: "a rule taken away", prior: with(web, rule(22, anywhere)), planned: more(web)},
		{name: "a rule of the older kind taken away", prior: with(web, old), planned: more(web)},
		{name: "a rule led to the private network", prior: with(web, rule(22, anywhere)), planned: more(with(web, led(rule(22, anywhere), vals{"cidr_ipv4": "10.0.0.0/8"})))},
		{name: "a rule moved to another port", prior: with(web, rule(22, anywhere)), planned: more(with(web, led(rule(22, anywhere), vals{"from_port": 443, "to_port": 443}))), route: webRoute},
		{name: "a rule taken away beside one another configuration adds", prior: with(two, rule(22, anywhere)), planned: more(two), route: webRoute},
		{name: "a rule taken away of a group that writes its own", prior: with(web, rule(22, anywhere)), planned: more(written("aws_security_group.web", "ingress")), route: webRoute},
		{name: "a rule the configuration forgets", prior: with(web, rule(22, anywhere)), planned: more(web), edit: doing("aws_vpc_security_group_ingress_rule.ssh", "forget"), route: webRoute},
		{name: "a rule taken away, and one whose source is known only after apply", prior: with(web, rule(22, anywhere)), planned: more(with(web, unsettled)), route: webRoute},
		{name: "the route to the internet taken away", prior: with(web, out), planned: more(web)},
		{name: "the route to the internet led to a NAT gateway", prior: with(web, out), planned: more(with(web, led(out, vals{"gateway_id": "", "nat_gateway_id": "nat-1"})))},
		{name: "the route to the internet taken away of a table that writes its own", prior: with(web, out), planned: more(written("aws_route_table.main", "route")), route: webRoute},
		{name: "another route taken away", prior: with(web, peer), planned: more(web), route: webRoute},
	})
}

// A service that names no security group is in the default one of the VPC of its subnets.
func TestAServiceInNoGroupIsInItsVPCsDefaultOne(t *testing.T) {
	const route, svc = "introduced: api -> task -> account-admin (effective)", "aws_ecs_service.s"
	inNone := having(having(apiRuns(appTask+":7", "task"), "aws_subnet.web", vals{"vpc_id": "vpc-0a1"}), svc,
		vals{"network_configuration": []any{vals{"subnets": []any{"subnet-0a1"}, "security_groups": []any{}, "assign_public_ip": true}}})
	vpc := func(group any) res {
		return exists("aws_vpc.main", vals{"id": "vpc-0a1", "cidr_block": "10.0.0.0/16", "default_security_group_id": group})
	}
	group := func(cidr string) res {
		return exists("aws_default_security_group.d", vals{"id": "sg-0df", "vpc_id": "vpc-0a1", "name": "default", "ingress": []any{ingress(22, cidr)}})
	}
	open, shut := with(inNone, group("0.0.0.0/0")), with(inNone, group("10.0.0.0/8"))
	admin := with(shut, adminAttach("aws_iam_role_policy_attachment.task", "task"))
	judgeElsewhere(t, []elsewhereCase{
		{name: "open", prior: open, planned: attached(open, "task", adminARN), route: route},
		{name: "closed", prior: shut, planned: attached(shut, "task", adminARN)},
		{name: "opened by the plan", prior: admin, planned: updated(admin, "aws_default_security_group.d", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}), route: route},
		{name: "held elsewhere, and named by the VPC", prior: with(inNone, vpc("sg-0df")), planned: attached(with(inNone, vpc("sg-0df")), "task", adminARN),
			note: "ECS service api: its security group sg-0df has rules the configuration does not hold"},
		{name: "held elsewhere, and named by nothing", prior: inNone, planned: attached(inNone, "task", adminARN),
			note: "ECS service api: its VPC's default security group (vpc-0a1) has rules the configuration does not hold"},
		{name: "held elsewhere, by a VPC that does not say it", prior: with(inNone, vpc("")), planned: attached(with(inNone, vpc("")), "task", adminARN),
			note: "ECS service api: its VPC's default security group (vpc-0a1) has rules the configuration does not hold"},
		{name: "held elsewhere, with nothing the plan gives", prior: inNone, planned: updated(inNone, svc, vals{"desired_count": 3})},
	})

	// The account read live says which group that is, of a subnet it holds and of one the plan
	// makes in a VPC of the account.
	live := func(cidr string, subnets ...any) []byte {
		group := func(id, name, vpc, cidr string) any {
			return map[string]any{"GroupId": id, "GroupName": name, "VpcId": vpc, "IpPermissions": []any{perm(22, cidr)}}
		}
		other := map[string]string{"0.0.0.0/0": "10.0.0.0/8", "10.0.0.0/8": "0.0.0.0/0"}[cidr] // what the groups it is not in let in
		return marshal(t, map[string]any{"security_groups": []any{group("sg-0x", "default", "vpc-0x", other), group("sg-0df", "default", "vpc-0a1", cidr), group("sg-0y", "web", "vpc-0a1", other)},
			"instances": []any{}, "subnets": subnets})
	}
	held := map[string]any{"SubnetId": "subnet-0a1", "VpcId": "vpc-0a1", "RouteTableId": "rtb-0a1"}
	for cidr, want := range map[string]string{"0.0.0.0/0": route, "10.0.0.0/8": ""} {
		for name, feed := range map[string][]byte{"in a subnet of the account": live(cidr, held), "in a subnet it does not hold": live(cidr)} {
			r := verdictLive(t, planOf(t, inNone, attached(inNone, "task", adminARN)), feed)
			if want == "" && len(r.Blocking) != 0 || want != "" && !has(routes(r), want) || r.Incomplete != "" {
				t.Errorf("read live, %s, open to %s: routes %v, incomplete %q: want %q", name, cidr, routes(r), r.Incomplete, want)
			}
		}
	}
}

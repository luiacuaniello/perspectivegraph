package terraform_test

// What a plan uses and another configuration holds - the group an instance is in, the route
// table of its subnet, the policy attached to its role - is named in the plan and not
// described. Read as nothing, it closed the route it may open: each case below is a plan
// the gate called clean for that, or for a shape of the plan it read wrong. Beside each is
// the plan with the thing described, or the change that opens nothing, where the verdict
// must stay what it was.

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// elsewhereCase is a plan, and what the gate says of it: the route it opens, or, where the
// plan does not tell, the note that says why - of what is outside the plan, or of what is
// known only after apply. With none of them it is clean.
type elsewhereCase struct {
	name               string
	prior, planned     []res
	edit               func(t *testing.T, plan string) string
	route, note, after string
}

func (c elsewhereCase) plan(t *testing.T) string {
	t.Helper()
	plan := planOf(t, c.prior, c.planned)
	if c.edit != nil {
		plan = c.edit(t, plan)
	}
	return plan
}

func judgeElsewhere(t *testing.T, cases []elsewhereCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan := c.plan(t)
			r := verdict(t, plan)
			switch noted := slices.ContainsFunc(r.Outside, func(n string) bool { return strings.Contains(n, c.note) }); {
			case c.route != "" && !has(routes(r), c.route):
				t.Errorf("routes %v, incomplete %q: want %q", routes(r), r.Incomplete, c.route)
			case c.route == "" && len(r.Blocking) != 0:
				t.Errorf("routes %v: want none", routes(r))
			case c.note != "" && !noted:
				t.Errorf("notes %q: want %q", r.Outside, c.note)
			case c.after != "" && !strings.Contains(r.Incomplete, "known only after apply - "+c.after):
				t.Errorf("incomplete %q: want %q known only after apply", r.Incomplete, c.after)
			case c.route == "" && c.note == "" && c.after == "" && (r.Incomplete != "" || !r.Analysed):
				t.Errorf("analysed=%v incomplete %q: want a clean verdict", r.Analysed, r.Incomplete)
			}
		})
	}
}

// without is l but for the resources at the addresses given.
func without(l []res, addrs ...string) []res {
	return slices.DeleteFunc(slices.Clone(l), func(r res) bool { return slices.Contains(addrs, r.addr) })
}

// updated is l with some values of the resource at addr changed by the plan.
func updated(l []res, addr string, change vals) []res {
	out, held := slices.Clone(l), false
	for i, r := range out {
		if r.addr == addr {
			v := maps.Clone(r.values)
			maps.Copy(v, change)
			out[i], held = updates(addr, v, nil, r.refs), true
		}
	}
	if !held {
		panic("a test changes " + addr + ", which it does not hold")
	}
	return out
}

// having is l with some values of the resource at addr changed, before the plan as after it.
func having(l []res, addr string, change vals) []res {
	out := updated(l, addr, change)
	for i := range out {
		if out[i].addr == addr {
			out[i].actions = nil
		}
	}
	return out
}

const webRoute = "introduced: web-1 -> web -> account-admin (effective)"

// openWeb is web-1 on the internet, open on SSH, and closedWeb the same web-1 behind a group
// that lets in its own network alone. Its role is administrator where admin is set.
func openWeb(admin bool) []res   { return webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", admin) }
func closedWeb(admin bool) []res { return webTier([]any{ingress(22, "10.0.0.0/8")}, "igw-0a1", admin) }

var adminAttached = creates("aws_iam_role_policy_attachment.admin", vals{"role": "web", "policy_arn": adminARN}, vals{"id": true}, nil)

// newWeb is web-1, created by the plan in web's subnet, group and profile.
func newWeb(change vals) res {
	v := vals{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}, "iam_instance_profile": "web",
		"associate_public_ip_address": true, "tags": vals{"Name": "web-1"}}
	maps.Copy(v, change)
	return creates("aws_instance.web", v, vals{"id": true, "public_ip": true, "private_ip": true}, nil)
}

// An instance's groups, its subnet's routes and its network ACL decide whether the internet
// reaches it. Those the plan names and does not hold - or holds one rule of - may let it in.
func TestANetworkHeldElsewhereIsNotReadAsClosed(t *testing.T) {
	const rules = " has rules the configuration does not hold"
	in := func(group string) []res {
		return having(closedWeb(true), "aws_instance.web", vals{"vpc_security_group_ids": []any{group}})
	}
	behind := func(table string) []res { // web-1's subnet, behind a table held elsewhere
		return having(without(openWeb(true), "aws_route_table.main", "aws_instance.web"), "aws_route_table_association.web", vals{"route_table_id": table})
	}
	private := exists("aws_route_table.private", vals{"id": "rtb-0pr", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}})
	aclRule := func(n int, action, cidr string) res {
		return exists("aws_network_acl_rule."+action, vals{"id": "nacl-" + action, "network_acl_id": "acl-0out", "rule_number": n, "egress": false,
			"protocol": "tcp", "rule_action": action, "cidr_block": cidr, "ipv6_cidr_block": "", "from_port": 22, "to_port": 22})
	}
	underACL := exists("aws_network_acl_association.web", vals{"id": "aclassoc-1", "network_acl_id": "acl-0out", "subnet_id": "subnet-0a1"})
	listRule := creates("aws_vpc_security_group_ingress_rule.list", vals{"security_group_id": "sg-0a1", "ip_protocol": "tcp", "from_port": 22, "to_port": 22,
		"prefix_list_id": "pl-0a1"}, vals{"id": true}, nil)
	list := func(cidr string) res {
		return exists("aws_ec2_managed_prefix_list.l", vals{"id": "pl-0a1", "name": "l", "address_family": "IPv4", "entry": []any{vals{"cidr": cidr, "description": ""}}})
	}
	// The group lets the list in already, and the plan adds to the list.
	listed := func(more ...res) []res {
		return with(with(closedWeb(true), inPlace(listRule, vals{"id": "sgr-1"})), more...)
	}
	entry := func(cidr string) res {
		return creates("aws_ec2_managed_prefix_list_entry.new", vals{"prefix_list_id": "pl-0a1", "cidr": cidr}, vals{"id": true}, nil)
	}
	office := list("198.51.100.0/24")
	inVPC := func(l []res) []res {
		if !slices.ContainsFunc(l, func(r res) bool { return r.addr == "aws_subnet.web" }) {
			return l // the routing alone
		}
		return having(l, "aws_subnet.web", vals{"vpc_id": "vpc-0a1"})
	}
	mainTable := func(table string) res {
		return exists("aws_main_route_table_association.m", vals{"id": "rtbassoc-m", "vpc_id": "vpc-0a1", "route_table_id": table})
	}
	unassociated := without(inVPC(with(openWeb(true), private)), "aws_route_table_association.web")
	// web-1's subnet under a network ACL that lets in 443 alone, by the resource that puts it
	// there: the ACL lists it too, as the provider reads it.
	strict := with(openWeb(true), exists("aws_network_acl.strict", vals{"id": "acl-0st", "vpc_id": "vpc-0a1", "subnet_ids": []any{"subnet-0a1"}, "egress": []any{}, "ingress": only443()}),
		exists("aws_network_acl_association.web", vals{"id": "aclassoc-1", "network_acl_id": "acl-0st", "subnet_id": "subnet-0a1"}))
	// The network alone: its instances are another configuration's.
	network := func(l []res) []res { return without(l, "aws_instance.web") }
	tables := without(network(unassociated), "aws_subnet.web")
	// The routing alone, of a subnet that may have IPv6 addresses: nobody says it has not.
	subnetless := without(network(openWeb(true)), "aws_subnet.web")
	apart := having(behind("rtb-0out"), "aws_subnet.web", nil) // web-1 in another subnet than the one the plan holds
	apart = with(apart, exists("aws_instance.web", webValues(vals{"subnet_id": "subnet-0x"})))
	out := func(name, by, target string) res { // a default route of a table held elsewhere
		return creates("aws_route."+name, vals{"route_table_id": "rtb-0out", "destination_cidr_block": "0.0.0.0/0", by: target}, vals{"id": true}, nil)
	}
	there := func(r res) res { return inPlace(r, vals{"id": "r-1"}) }
	v6 := func(route ...any) vals {
		return vals{"route": append([]any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}, vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}, route...)}
	}
	over6 := vals{"ipv6_cidr_block": "::/0", "gateway_id": "igw-0a1"}
	// web-1's subnet with an IPv6 range, and the same network in a VPC that has none.
	ranged := having(network(openWeb(true)), "aws_subnet.web", vals{"ipv6_cidr_block": "2001:db8:0:1::/64"})
	inRange := func(l []res, v6 string) []res {
		return with(having(inVPC(l), "aws_route_table.main", vals{"vpc_id": "vpc-0a1"}), exists("aws_vpc.main", vals{"id": "vpc-0a1", "cidr_block": "10.0.0.0/16", "ipv6_cidr_block": v6}))
	}
	only4 := func(l []res) []res { return inRange(l, "") }
	unsaid := func(l []res) []res {
		l = only4(l)
		for _, r := range l {
			if r.addr == "aws_vpc.main" {
				delete(r.values, "ipv6_cidr_block")
			}
		}
		return l
	}
	// The same without its way out to the internet.
	shut := func(l []res) []res {
		return having(l, "aws_route_table.main", vals{"route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}})
	}
	renumbered := func(action string, from, to int) (prior, planned []res) { // an entry of an ACL held elsewhere, on SSH
		return with(network(openWeb(true)), aclRule(from, action, "0.0.0.0/0")), with(network(openWeb(true)), aclRule(to, action, "0.0.0.0/0"))
	}
	denyLater, denyThere := renumbered("deny", 50, 150)
	allowSooner, allowThere := renumbered("allow", 200, 100)
	allowLater, allowAfter := renumbered("allow", 100, 200)
	denyFirst, denyNow := renumbered("deny", 50, 1)
	// web-1 with an IPv6 address and no public IPv4 one, its group open over both, in a
	// subnet behind a table held elsewhere.
	six := having(having(behind("rtb-0out"), "aws_security_group.web", vals{"ingress": []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp",
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{"::/0"}, "security_groups": []any{}}}}), "aws_subnet.web", vals{"ipv6_cidr_block": "2001:db8:0:1::/64"})
	six = with(six, exists("aws_instance.web", webValues(vals{"public_ip": "", "associate_public_ip_address": false, "ipv6_addresses": []any{"2001:db8:0:1::10"}})))
	over46 := func(from, to int) vals {
		return vals{"from_port": from, "to_port": to, "protocol": "tcp", "cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{"::/0"}, "security_groups": []any{}}
	}
	only6 := vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"}, "security_groups": []any{}}
	public4 := vals{"public_ip": "203.0.113.10", "associate_public_ip_address": true}
	mainless6 := without(six, "aws_route_table_association.web")
	eip := creates("aws_eip.web", vals{"domain": "vpc", "instance": "i-0a1"}, vals{"id": true, "public_ip": true, "allocation_id": true, "association_id": true}, nil)
	both := func(l []res) []res { return having(l, "aws_route_table.main", v6(over6)) }
	onlyV6 := func(l []res) []res { return having(l, "aws_route_table.main", vals{"route": []any{over6}}) }
	under6 := with(with(both(openWeb(true)), mainless6...), underACL)
	// The main table of the VPC, adopted and emptied, and a subnet of it that no association
	// of the plan puts behind another: one written elsewhere may.
	adopted := with(without(inVPC(openWeb(true)), "aws_route_table.main", "aws_route_table_association.web", "aws_instance.web"),
		exists("aws_vpc.main", vals{"id": "vpc-0a1", "cidr_block": "10.0.0.0/16", "main_route_table_id": "rtb-0df", "default_route_table_id": "rtb-0df"}),
		exists("aws_default_route_table.main", vals{"id": "rtb-0df", "default_route_table_id": "rtb-0df", "vpc_id": "vpc-0a1", "route": []any{}}))
	// The same main table, that leads out over IPv4 alone, and a group open over IPv6 alone.
	sixless := having(having(having(adopted, "aws_default_route_table.main", v6()), "aws_subnet.web", vals{"ipv6_cidr_block": "2001:db8:0:1::/64"}), "aws_security_group.web",
		vals{"ingress": []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"}, "security_groups": []any{}}}})
	new6 := newWeb(vals{"associate_public_ip_address": false, "ipv6_addresses": []any{"2001:db8:0:1::10"}})
	// web-1 with an IPv6 address alone, in a subnet that an association written elsewhere may
	// put behind another table.
	loose6 := with(having(having(adopted, "aws_subnet.web", vals{"ipv6_cidr_block": "2001:db8:0:1::/64"}), "aws_security_group.web", vals{"ingress": []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp",
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{"::/0"}, "security_groups": []any{}}}}),
		exists("aws_instance.web", webValues(vals{"public_ip": "", "associate_public_ip_address": false, "ipv6_addresses": []any{"2001:db8:0:1::10"}})))
	// A subnet the plan makes, on the main table of its VPC, and web-1 in it.
	fresh := creates("aws_subnet.new", vals{"vpc_id": "vpc-0a1", "cidr_block": "10.0.9.0/24", "map_public_ip_on_launch": true}, vals{"id": true}, nil)
	inFresh := newWeb(nil)
	delete(inFresh.values, "subnet_id")
	inFresh.unknown["subnet_id"], inFresh.refs = true, refs{"subnet_id": refTo("aws_subnet.new", "id")}
	// Network ACLs of the plan, and one held elsewhere that a rule of the plan opens to everyone.
	aclOf := func(name, id string, ingress []any) res {
		return exists("aws_network_acl."+name, vals{"id": id, "vpc_id": "vpc-0a1", "subnet_ids": []any{}, "egress": []any{}, "ingress": ingress})
	}
	putUnder := func(id string) res {
		return creates("aws_network_acl_association.web", vals{"network_acl_id": id, "subnet_id": "subnet-0a1"}, vals{"id": true}, nil)
	}
	everyone4 := []any{vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "icmp_type": 0, "icmp_code": 0}}
	allowAll := exists("aws_network_acl_rule.all", vals{"id": "nacl-all", "network_acl_id": "acl-0out", "rule_number": 100, "egress": false,
		"protocol": "-1", "rule_action": "allow", "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "from_port": 0, "to_port": 0})
	leaving := func(l []res, id string) (prior, planned []res) { // web-1's subnet, out of an ACL
		return with(l, inPlace(putUnder(id), vals{"id": "aclassoc-1"})), l
	}
	leavesOpen, leftOpen := leaving(with(both(ranged), aclOf("open4", "acl-0o4", everyone4)), "acl-0o4")
	leavesOpen4, leftOpen4 := leaving(with(network(openWeb(true)), aclOf("open4", "acl-0o4", everyone4)), "acl-0o4")
	leavesPart, leftPart := leaving(with(network(openWeb(true)), allowAll), "acl-0out")
	defaultACL := exists("aws_default_network_acl.d", vals{"id": "acl-0df", "default_network_acl_id": "acl-0df", "vpc_id": "vpc-0a1", "subnet_ids": []any{}, "egress": []any{}, "ingress": []any{}})
	forwardedOver := func(protocol string) []res { // web-1, in a target group
		return with(having([]res{tgKnown(0)}, "aws_lb_target_group.tg[0]", vals{"protocol": protocol, "port": 22}),
			exists("aws_lb_target_group_attachment.web", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": "i-0a1", "port": 22}))
	}
	// The network load balancer that forwards to it, too.
	balanced := with(forwardedOver("TCP"), exists("aws_lb.edge", vals{"arn": edgeLB, "id": edgeLB, "name": "edge", "internal": false, "load_balancer_type": "network", "security_groups": []any{}, "subnets": []any{"subnet-0a1"}}),
		exists("aws_lb_listener.l", vals{"id": "l-1", "arn": "l-1", "load_balancer_arn": edgeLB, "port": 22, "protocol": "TCP", "default_action": []any{vals{"type": "forward", "target_group_arn": tgARN0}}}))
	mainBefore := having([]res{mainTable("rtb-0pr")}, "aws_main_route_table_association.m", vals{"original_route_table_id": "rtb-0orig"})[0]

	judgeElsewhere(t, []elsewhereCase{
		{name: "moved from one group held elsewhere to another", prior: in("sg-0one"), planned: updated(in("sg-0one"), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0two"}}),
			note: "aws_instance.web: its security group sg-0two" + rules},
		{name: "left in the group held elsewhere it was in", prior: in("sg-0one"), planned: updated(in("sg-0one"), "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "given an administrator role in a group held elsewhere", prior: without(in("sg-0one"), "aws_iam_role_policy_attachment.admin"),
			planned: with(without(in("sg-0one"), "aws_iam_role_policy_attachment.admin"), adminAttached), note: "aws_instance.web: its security group sg-0one" + rules},
		{name: "launched behind a route table held elsewhere", prior: behind("rtb-0out"), planned: with(behind("rtb-0out"), newWeb(nil)),
			note: "aws_instance.web: its subnet's route table rtb-0out has routes the configuration does not hold"},
		{name: "launched behind a route table held through one of its routes", prior: behind("rtb-0out"),
			planned: with(behind("rtb-0out"), newWeb(nil), creates("aws_route.peer", vals{"route_table_id": "rtb-0out", "destination_cidr_block": "10.9.0.0/16",
				"vpc_peering_connection_id": "pcx-0a1"}, vals{"id": true}, nil)),
			note: "aws_instance.web: its subnet's route table rtb-0out has routes the configuration does not hold"},
		{name: "launched behind a private route table", prior: with(behind("rtb-0pr"), private), planned: with(behind("rtb-0pr"), private, newWeb(nil))},
		{name: "a subnet with nothing of the plan in it, put behind a route table held elsewhere", prior: with(behind("rtb-0pr"), private),
			planned: updated(with(behind("rtb-0pr"), private), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"}),
			note:    "subnet subnet-0a1 is put behind route table rtb-0out, whose routes the plan does not hold"},
		{name: "the same, out of a public table", prior: network(openWeb(true)), planned: updated(network(openWeb(true)), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"})},
		{name: "the same, of a subnet that may have IPv6 addresses", prior: subnetless, planned: updated(subnetless, "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"}),
			note: "subnet subnet-0a1 is put behind route table rtb-0out, whose routes the plan does not hold and may lead to the internet over IPv6 too"},
		{name: "the same, out of a table that led there over IPv6 too", prior: both(subnetless), planned: updated(both(subnetless), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"})},
		{name: "the same, out of a table that led there over IPv6 alone", prior: onlyV6(subnetless), planned: updated(onlyV6(subnetless), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"}),
			note: "subnet subnet-0a1 is put behind route table rtb-0out, whose routes the plan does not hold and may lead to the internet over IPv4 too"},
		{name: "a subnet that may have IPv6 addresses, taken out of a public table", prior: subnetless, planned: without(subnetless, "aws_route_table_association.web"),
			note: "subnet subnet-0a1 leaves route table rtb-0a1 for the main one of its VPC, which the plan does not hold and may lead to the internet over IPv6 too"},
		{name: "a subnet put behind a route table held elsewhere whose default route the plan holds", prior: with(network(behind("rtb-0pr")), private, there(out("nat", "nat_gateway_id", "nat-1"))),
			planned: updated(with(network(behind("rtb-0pr")), private, there(out("nat", "nat_gateway_id", "nat-1"))), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"})},
		{name: "a subnet that loses its route table association", prior: with(behind("rtb-0pr"), private),
			planned: without(with(behind("rtb-0pr"), private), "aws_route_table_association.web"), note: "subnet subnet-0a1 leaves route table rtb-0pr"},
		{name: "the main route table of the VPC moved to a public one", prior: with(unassociated, mainTable("rtb-0pr")),
			planned: updated(with(unassociated, mainTable("rtb-0pr")), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0a1"}), route: webRoute},
		{name: "the main route table of the VPC moved to a public one, with nothing of the plan in it", prior: with(tables, mainTable("rtb-0pr")),
			planned: updated(with(tables, mainTable("rtb-0pr")), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0a1"}),
			note:    "VPC vpc-0a1 is given the main route table rtb-0a1, which leads to the internet"},
		{name: "the main route table of the VPC, a public one, moved to one held elsewhere", prior: with(tables, mainTable("rtb-0a1")),
			planned: updated(with(tables, mainTable("rtb-0a1")), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0out"}),
			note:    "VPC vpc-0a1 is given the main route table rtb-0out, whose routes the plan does not hold and may lead to the internet over IPv6 too"},
		{name: "the same, of a VPC that has no IPv6 range", prior: with(only4(tables), mainTable("rtb-0a1")),
			planned: updated(with(only4(tables), mainTable("rtb-0a1")), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0out"})},
		{name: "the main route table of the VPC, public over IPv6 too, moved to one held elsewhere", prior: both(with(tables, mainTable("rtb-0a1"))),
			planned: updated(both(with(tables, mainTable("rtb-0a1"))), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0out"})},
		{name: "the main route table of the VPC moved to one held elsewhere", prior: with(unassociated, mainTable("rtb-0pr")),
			planned: updated(with(unassociated, mainTable("rtb-0pr")), "aws_main_route_table_association.m", vals{"route_table_id": "rtb-0out"}),
			note:    "VPC vpc-0a1 is given the main route table rtb-0out"},
		{name: "the main route table association of the VPC deleted, which gives back the one it had", planned: with(tables, private), note: "VPC vpc-0a1 is given the main route table rtb-0orig",
			prior: with(tables, private, having([]res{mainTable("rtb-0pr")}, "aws_main_route_table_association.m", vals{"original_route_table_id": "rtb-0orig"})[0])},
		{name: "the same, with an instance of the plan behind it", prior: with(unassociated, mainBefore), planned: unassociated, route: webRoute},
		{name: "the main route table association of the VPC deleted, which does not say the one it had", prior: with(tables, private, mainTable("rtb-0pr")), planned: with(tables, private),
			note: "VPC vpc-0a1 loses its main route table rtb-0pr to another the plan does not hold"},
		{name: "launched under a network ACL held through one of its rules", prior: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(50, "deny", "198.51.100.0/24")),
			planned: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(50, "deny", "198.51.100.0/24"), newWeb(nil)),
			note:    "aws_instance.web: its subnet's network ACL acl-0out" + rules},
		{name: "launched under a network ACL held through a rule that keeps everyone out", prior: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(50, "deny", "0.0.0.0/0")),
			planned: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(50, "deny", "0.0.0.0/0"), newWeb(nil)),
			note:    "aws_instance.web: its subnet's network ACL acl-0out" + rules},
		{name: "the same, by the first rule there can be", prior: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(1, "deny", "0.0.0.0/0")),
			planned: with(without(openWeb(true), "aws_instance.web"), underACL, aclRule(1, "deny", "0.0.0.0/0"), newWeb(nil))},
		{name: "an instance of another configuration, put under a network ACL held through a rule that keeps everyone out", prior: with(network(openWeb(true)), aclRule(50, "deny", "0.0.0.0/0")),
			planned: with(network(openWeb(true)), aclRule(50, "deny", "0.0.0.0/0"), creates("aws_network_acl_association.web", vals{"network_acl_id": "acl-0out", "subnet_id": "subnet-0a1"}, vals{"id": true}, nil)),
			note:    "subnet subnet-0a1 is put under network ACL acl-0out"},
		{name: "a subnet put under a network ACL of the plan that lets nothing in", prior: with(network(openWeb(true)), aclOf("shut", "acl-0sh", []any{})),
			planned: with(network(openWeb(true)), aclOf("shut", "acl-0sh", []any{}), putUnder("acl-0sh"))},
		{name: "a subnet put under a network ACL of the plan that lets everyone in", prior: with(network(openWeb(true)), aclOf("open4", "acl-0o4", everyone4)),
			planned: with(network(openWeb(true)), aclOf("open4", "acl-0o4", everyone4), putUnder("acl-0o4")), note: "subnet subnet-0a1 is put under network ACL acl-0o4"},
		{name: "a subnet taken out of its network ACL", prior: strict, planned: without(strict, "aws_network_acl_association.web"), route: webRoute},
		{name: "a subnet with nothing of the plan in it, taken out of its network ACL", prior: network(strict), planned: network(without(strict, "aws_network_acl_association.web")),
			note: "subnet subnet-0a1 leaves network ACL acl-0st for the default one of its VPC"},
		{name: "the same, for the default one the plan holds, which lets nothing in", prior: with(network(strict), defaultACL), planned: with(network(without(strict, "aws_network_acl_association.web")), defaultACL)},
		{name: "a subnet taken out of a network ACL that lets in everyone over IPv4", prior: leavesOpen4, planned: leftOpen4},
		{name: "the same, of a subnet that has an IPv6 range", prior: leavesOpen, planned: leftOpen, note: "subnet subnet-0a1 leaves network ACL acl-0o4 for the default one of its VPC"},
		{name: "a subnet taken out of a network ACL held through a rule that lets everyone in", prior: leavesPart, planned: leftPart,
			note: "subnet subnet-0a1 leaves network ACL acl-0out for the default one of its VPC"},
		{name: "a private subnet taken out of its network ACL", prior: shut(network(strict)), planned: shut(network(without(strict, "aws_network_acl_association.web")))},
		{name: "the same, where a network load balancer forwards to an instance in it", prior: with(shut(strict), forwardedOver("TCP")...),
			planned: with(shut(without(strict, "aws_network_acl_association.web")), forwardedOver("TCP")...),
			note:    "subnet subnet-0a1 leaves network ACL acl-0st for the default one of its VPC, which the plan does not hold"},
		{name: "the same, for one of another kind", prior: with(shut(strict), forwardedOver("HTTP")...),
			planned: with(shut(without(strict, "aws_network_acl_association.web")), forwardedOver("HTTP")...)},
		{name: "the same, for one of the plan", prior: with(shut(strict), balanced...), planned: with(shut(without(strict, "aws_network_acl_association.web")), balanced...),
			note: "subnet subnet-0a1 leaves network ACL acl-0st for the default one of its VPC, which the plan does not hold, and a network load balancer passes on the internet's own addresses to an instance in it"},
		{name: "the same, for a gateway load balancer", prior: with(shut(strict), forwardedOver("GENEVE")...),
			planned: with(shut(without(strict, "aws_network_acl_association.web")), forwardedOver("GENEVE")...)},
		{name: "a subnet taken out of its network ACL, on the main route table the plan holds, off which another configuration may take it", prior: with(adopted, strict[len(strict)-2:]...),
			planned: with(adopted, strict[len(strict)-2]), note: "subnet subnet-0a1 leaves network ACL acl-0st for the default one of its VPC"},
		{name: "a public route table given the IPv6 route to the internet", prior: ranged, planned: updated(ranged, "aws_route_table.main", v6(over6)),
			note: "subnet subnet-0a1 is routed to the internet over IPv6"},
		{name: "the same, over a subnet that has no IPv6 range", prior: network(openWeb(true)), planned: updated(network(openWeb(true)), "aws_route_table.main", v6(over6)),
			note: "route table rtb-0a1 is given a route to the internet over IPv6"},
		{name: "the same, in a VPC that has no IPv6 range", prior: only4(network(openWeb(true))), planned: updated(only4(network(openWeb(true))), "aws_route_table.main", v6(over6))},
		{name: "the same, in a VPC that has one", prior: inRange(ranged, "2001:db8::/56"), planned: updated(inRange(ranged, "2001:db8::/56"), "aws_route_table.main", v6(over6)),
			note: "subnet subnet-0a1 is routed to the internet over IPv6"},
		{name: "the same, in a VPC that does not show whether it has one", prior: unsaid(network(openWeb(true))), planned: updated(unsaid(network(openWeb(true))), "aws_route_table.main", v6(over6)),
			note: "route table rtb-0a1 is given a route to the internet over IPv6"},
		{name: "a private route table given both routes in a VPC that has no IPv6 range", prior: shut(only4(network(openWeb(true)))),
			planned: updated(only4(network(openWeb(true))), "aws_route_table.main", v6(over6)), note: "subnet subnet-0a1 is routed to the internet, and"},
		{name: "given an Elastic IP behind a route table held elsewhere, with an IPv6 address already", prior: six, planned: with(six, eip),
			note: "aws_instance.web: its subnet's route table rtb-0out has routes the configuration does not hold"},
		{name: "the same, where an association may be written elsewhere", prior: loose6, planned: with(loose6, eip),
			note: "aws_instance.web: its subnet subnet-0a1 has no route table association in the configuration"},
		{name: "the same, on the main route table of a VPC held elsewhere", prior: mainless6, planned: with(mainless6, eip),
			note: "aws_instance.web: its subnet subnet-0a1 has a route table the configuration does not hold"},
		{name: "the same, where the internet got to it over IPv4 already", prior: having(mainless6, "aws_instance.web", public4),
			planned: with(having(mainless6, "aws_instance.web", public4), eip)},
		{name: "the same, changed in what does not open it", prior: mainless6, planned: updated(mainless6, "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "opened over IPv4 too on the main route table of a VPC held elsewhere", prior: having(having(mainless6, "aws_instance.web", public4), "aws_security_group.web", vals{"ingress": []any{only6}}),
			planned: updated(having(having(mainless6, "aws_instance.web", public4), "aws_security_group.web", vals{"ingress": []any{only6}}), "aws_security_group.web", vals{"ingress": []any{over46(22, 22)}}),
			note:    "aws_instance.web: its subnet subnet-0a1 has a route table the configuration does not hold"},
		{name: "given an Elastic IP under a network ACL held elsewhere, with an IPv6 address already", prior: under6, planned: with(under6, eip),
			note: "aws_instance.web: its subnet's network ACL acl-0out" + rules},
		{name: "launched in a subnet the plan makes on a private main route table", prior: adopted, planned: with(adopted, fresh, inFresh)},
		{name: "a denial moved down in a network ACL held elsewhere", prior: denyLater, planned: denyThere, note: "network ACL acl-0out lets in more from the internet (tcp/22)"},
		{name: "a denial moved to the first place of one", prior: denyFirst, planned: denyNow},
		{name: "an allowance moved up in a network ACL held elsewhere", prior: allowSooner, planned: allowThere, note: "network ACL acl-0out lets in more from the internet (tcp/22)"},
		{name: "an allowance moved down in one", prior: allowLater, planned: allowAfter},
		{name: "a public route table given a route inside the network", prior: network(openWeb(true)),
			planned: network(updated(openWeb(true), "aws_route_table.main", v6(vals{"cidr_block": "10.9.0.0/16", "vpc_peering_connection_id": "pcx-0a1"})))},
		{name: "launched in a subnet whose association may be written elsewhere", prior: adopted, planned: with(adopted, newWeb(nil)),
			note: "aws_instance.web: its subnet subnet-0a1 has no route table association in the configuration"},
		{name: "launched with an IPv6 address where the main route table leads out over IPv4 alone, and an association may be written elsewhere", prior: sixless, planned: with(sixless, new6),
			note: "aws_instance.web: its subnet subnet-0a1 has no route table association in the configuration"},
		{name: "the same, where the main route table leads out over both", prior: having(sixless, "aws_default_route_table.main", v6(over6)), planned: with(having(sixless, "aws_default_route_table.main", v6(over6)), new6), route: webRoute},
		{name: "a denial deleted from a network ACL held in part", prior: with(openWeb(false), aclRule(50, "deny", "0.0.0.0/0")), planned: openWeb(false),
			note: "network ACL acl-0out lets in more from the internet (tcp/22)"},
		{name: "a group opened to a prefix list held elsewhere", prior: closedWeb(true), planned: with(closedWeb(true), listRule),
			note: "security group sg-0a1 lets in the prefix list pl-0a1 on tcp/22, which is outside the plan"},
		{name: "a group opened to a prefix list of the whole internet", prior: with(closedWeb(true), list("0.0.0.0/0")), planned: with(closedWeb(true), list("0.0.0.0/0"), listRule), route: webRoute},
		{name: "a group opened to a prefix list of the office", prior: with(closedWeb(true), office), planned: with(closedWeb(true), office, listRule)},
		{name: "the internet added to a prefix list a group lets in", prior: listed(office), planned: listed(office, entry("0.0.0.0/0")), route: webRoute},
		{name: "the internet added to a prefix list held elsewhere that a group lets in", prior: listed(), planned: listed(entry("0.0.0.0/0")), route: webRoute},
		{name: "an office added to a prefix list held elsewhere that a group lets in", prior: listed(), planned: listed(entry("198.51.100.0/24"))},
		{name: "the internet added to a prefix list no group of the plan lets in", prior: with(closedWeb(true), office), planned: with(closedWeb(true), office, entry("0.0.0.0/0")),
			note: "prefix list pl-0a1 is given the internet, and a security group the plan does not describe may let it in"},
		{name: "the internet added to a prefix list held elsewhere that no group of the plan lets in", prior: closedWeb(true), planned: with(closedWeb(true), entry("0.0.0.0/0")),
			note: "prefix list pl-0a1 is given the internet"},
		{name: "the internet over IPv6 added to a prefix list a group lets in", prior: listed(office), planned: listed(office, entry("::/0")),
			note: "security group sg-0a1 is opened to the internet on tcp/22"},
		{name: "an entry known after apply added to a prefix list a group lets in", prior: listed(office),
			planned: listed(office, creates("aws_ec2_managed_prefix_list_entry.new", vals{"prefix_list_id": "pl-0a1"}, vals{"id": true, "cidr": true}, refs{"cidr": {"var.cidr"}})),
			after:   "aws_ec2_managed_prefix_list_entry.new: the entry it adds, or the list it adds it to, is known only after apply"},
		{name: "a prefix list a group lets in, whose entries are known after apply", prior: listed(office),
			planned: listed(updates("aws_ec2_managed_prefix_list.l", vals{"id": "pl-0a1", "name": "l"}, vals{"entry": true}, refs{"entry": {"var.cidrs"}})),
			after:   "aws_ec2_managed_prefix_list.l: its entries are known only after apply"},
		{name: "made anew out of a subnet nobody describes, behind a table held elsewhere", prior: apart, planned: with(without(apart, "aws_instance.web"), newWeb(nil)), edit: madeAnew("aws_instance.web"),
			note: "aws_instance.web: its subnet's route table rtb-0out has routes the configuration does not hold"},
		{name: "made anew, where the state does not show it", prior: without(openWeb(true), "aws_instance.web"), planned: with(without(openWeb(true), "aws_instance.web"), newWeb(nil)), edit: madeAnew("aws_instance.web"),
			route: webRoute},
		{name: "in a subnet nobody describes, and left there", prior: apart, planned: updated(apart, "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "a table held elsewhere given a route to the internet", prior: tables, planned: with(tables, out("igw", "gateway_id", "igw-1")),
			note: "route table rtb-0out is given a route to the internet, and subnets the plan does not describe may use it"},
		{name: "a route to the internet taken out of a table held elsewhere", prior: with(tables, there(out("igw", "gateway_id", "igw-1"))), planned: tables},
		{name: "a NAT gateway taken out of a table held elsewhere", prior: with(tables, there(out("nat", "nat_gateway_id", "nat-1"))), planned: tables},
		{name: "a group held elsewhere opened to a prefix list held elsewhere", prior: openWeb(false),
			planned: with(openWeb(false), creates("aws_security_group_rule.list", vals{"type": "ingress", "security_group_id": "sg-0out", "protocol": "tcp", "from_port": 22,
				"to_port": 22, "prefix_list_ids": []any{"pl-0a1"}, "self": false}, vals{"id": true}, nil)),
			note: "security group sg-0out lets in the prefix list pl-0a1 on tcp/22"},
	})
}

// The same subnet, route table, network ACL or group is named in more than one way in a
// plan, and by more than one resource. Read by one of them alone, it is not the one the
// instance is in.
func TestANetworkNamedInTwoWaysIsOne(t *testing.T) {
	private := exists("aws_route_table.private", vals{"id": "rtb-0pr", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}})
	hidden := func() []res {
		return having(with(openWeb(true), private), "aws_route_table_association.web", vals{"route_table_id": "rtb-0pr"})
	}
	subnetRead := exists("data.aws_subnet.web", vals{"id": "subnet-0a1", "map_public_ip_on_launch": false})
	acl := func(name string, port int) res {
		return exists("aws_network_acl."+name, vals{"id": "acl-0" + name, "subnet_ids": []any{"subnet-0a1"}, "egress": []any{}, "ingress": []any{
			vals{"rule_no": 100, "action": "allow", "protocol": "tcp", "from_port": port, "to_port": port, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}}})
	}
	// A subnet that hands out public addresses, which a module below reads: before the plan,
	// so with the value it had.
	launch := func(public bool, more ...res) []res {
		return with(having(without(openWeb(true), "aws_instance.web"), "aws_subnet.web", vals{"map_public_ip_on_launch": public}), more...)
	}
	bare := newWeb(nil)
	delete(bare.values, "associate_public_ip_address")
	bare.unknown["associate_public_ip_address"] = true

	// A VPC the plan creates: its default route table, adopted and led to the internet, and
	// its default security group, opened, each named by the VPC's attribute and by the
	// resource that adopts it.
	vpc := creates("aws_vpc.main", vals{"cidr_block": "10.0.0.0/16"}, vals{"id": true, "default_route_table_id": true, "default_security_group_id": true, "main_route_table_id": true}, nil)
	subnet := creates("aws_subnet.web", vals{"map_public_ip_on_launch": true}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refTo("aws_vpc.main", "id")})
	table := creates("aws_default_route_table.main", vals{"route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}}, vals{"id": true, "default_route_table_id": true},
		refs{"default_route_table_id": refTo("aws_vpc.main", "default_route_table_id")})
	assoc := func(by, attr string) res {
		return creates("aws_route_table_association.web", vals{}, vals{"id": true, "subnet_id": true, "route_table_id": true},
			refs{"subnet_id": refTo("aws_subnet.web", "id"), "route_table_id": refTo(by, attr)})
	}
	group := creates("aws_default_security_group.main", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refTo("aws_vpc.main", "id")})
	webIn := func(r refs) res {
		w := newWeb(nil)
		delete(w.values, "subnet_id")
		delete(w.values, "vpc_security_group_ids")
		w.unknown["subnet_id"], w.unknown["vpc_security_group_ids"] = true, true
		w.refs = refs{"subnet_id": refTo("aws_subnet.web", "id"), "vpc_security_group_ids": r["group"]}
		return w
	}
	open := creates("aws_security_group.web", vals{"name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true}, nil)
	identity := []res{roleRes("aws_iam_role.web", "web", ec2Trust), adminAttach("aws_iam_role_policy_attachment.admin", "web"),
		exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"})}

	judgeElsewhere(t, []elsewhereCase{
		{name: "a route table by the resource that adopts it", prior: identity, route: webRoute,
			planned: with(identity, vpc, subnet, table, open, assoc("aws_default_route_table.main", "id"), webIn(refs{"group": refTo("aws_security_group.web", "id")}))},
		{name: "a route table by the VPC's attribute", prior: identity, route: webRoute,
			planned: with(identity, vpc, subnet, table, open, assoc("aws_vpc.main", "default_route_table_id"), webIn(refs{"group": refTo("aws_security_group.web", "id")}))},
		{name: "a group by the VPC's attribute, adopted by another resource", prior: identity, route: webRoute,
			planned: with(identity, vpc, subnet, table, group, assoc("aws_default_route_table.main", "id"), webIn(refs{"group": refTo("aws_vpc.main", "default_security_group_id")}))},
		{name: "a subnet moved to a public table, which a data source reads", prior: with(without(hidden(), "aws_subnet.web"), subnetRead), route: webRoute,
			planned: updated(with(without(hidden(), "aws_subnet.web"), subnetRead), "aws_route_table_association.web", vals{"route_table_id": "rtb-0a1"})},
		{name: "a subnet two network ACLs list, moved to the open one", prior: with(openWeb(true), acl("strict", 443)), route: webRoute,
			planned: with(openWeb(true), acl("strict", 443), creates("aws_network_acl.open", acl("open", 22).values, nil, nil))},
		{name: "a subnet given public addresses, which a data source read before", prior: launch(false, exists("data.aws_subnet.web", vals{"id": "subnet-0a1", "map_public_ip_on_launch": false})), route: webRoute,
			planned: with(updated(launch(false, exists("data.aws_subnet.web", vals{"id": "subnet-0a1", "map_public_ip_on_launch": false})), "aws_subnet.web", vals{"map_public_ip_on_launch": true}), bare)},
	})
}

// inPlace is a resource as it stands once applied: with the values given, known.
func inPlace(r res, change vals) res {
	v := maps.Clone(r.values)
	maps.Copy(v, change)
	return exists(r.addr, v)
}

// A security group another configuration holds may have anything in it: what a rule lets in
// from it, and what a rule opened to one of ours leads to.
func TestAGroupHeldElsewhereIsNotReadAsEmpty(t *testing.T) {
	fromGroup := func(port int, from string) vals {
		return vals{"from_port": port, "to_port": port, "protocol": "tcp", "cidr_blocks": []any{}, "security_groups": []any{from}}
	}
	group := func(id string, ingress ...any) res {
		return exists("aws_security_group."+id, vals{"id": "sg-0" + id, "name": id, "ingress": ingress})
	}
	// web-1 behind the application's group, that lets in the front's, held elsewhere.
	app := with(closedWeb(true), group("app", fromGroup(8080, "sg-0front")))
	inApp := vals{"vpc_security_group_ids": []any{"sg-0app"}}
	// A rule on the database's group, held elsewhere, that lets in web's.
	db := func(l []res) []res {
		return with(l, exists("aws_vpc_security_group_ingress_rule.db", vals{"id": "sgr-0db", "security_group_id": "sg-0db", "ip_protocol": "tcp", "from_port": 5432, "to_port": 5432,
			"referenced_security_group_id": "sg-0a1"}))
	}
	adoption := func(ingress ...any) res {
		return creates("aws_default_security_group.default", vals{"vpc_id": "vpc-0a1", "ingress": ingress}, vals{"id": true, "arn": true}, nil)
	}
	front := with(app, group("front", ingress(443, "0.0.0.0/0")))
	// An interface there before the plan, in a group the plan holds one rule of, whose
	// instance is given the administrator role.
	iface := with(without(closedWeb(true), "aws_iam_role_policy_attachment.admin"),
		exists("aws_network_interface.n", vals{"id": "eni-0n", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0app"}, "private_ip": "10.0.1.20", "private_ips": []any{"10.0.1.20"},
			"attachment": []any{vals{"attachment_id": "eni-attach-0n", "device_index": 1, "instance": "i-0a1"}}}),
		exists("aws_vpc_security_group_ingress_rule.app", vals{"id": "sgr-0app", "security_group_id": "sg-0app", "ip_protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidr_ipv4": "10.0.0.0/8"}))

	judgeElsewhere(t, []elsewhereCase{
		{name: "an instance put in a group that lets one in from elsewhere", prior: app, planned: updated(app, "aws_instance.web", inApp),
			note: "security group sg-0front is let into sg-0app on tcp/8080"},
		{name: "an instance that was in it", prior: having(app, "aws_instance.web", inApp), planned: updated(having(app, "aws_instance.web", inApp), "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "an instance that was in it, given the administrator role", prior: without(having(app, "aws_instance.web", inApp), "aws_iam_role_policy_attachment.admin"),
			planned: with(without(having(app, "aws_instance.web", inApp), "aws_iam_role_policy_attachment.admin"), adminAttached), note: "security group sg-0front is let into sg-0app on tcp/8080"},
		{name: "put in a group that lets in an open one, which nothing of the plan is in", prior: front, planned: updated(front, "aws_instance.web", inApp),
			note: "security group sg-0front, open to the internet, is let into sg-0app on tcp/8080"},
		{name: "put in a group that lets in a closed one", prior: with(app, group("front", ingress(443, "10.0.0.0/8"))),
			planned: updated(with(app, group("front", ingress(443, "10.0.0.0/8"))), "aws_instance.web", inApp)},
		{name: "launched open to the internet, in a group let into one held elsewhere", prior: db(without(openWeb(false), "aws_instance.web")), planned: with(db(without(openWeb(false), "aws_instance.web")), newWeb(nil)),
			note: "security group sg-0db is opened to sg-0a1 on tcp/5432"},
		{name: "open before the plan, and let into a group held elsewhere", prior: db(openWeb(false)), planned: db(updated(openWeb(false), "aws_instance.web", vals{"instance_type": "t3.small"}))},
		{name: "the default group of a VPC, adopted and opened", prior: closedWeb(true), planned: with(closedWeb(true), adoption(ingress(22, "0.0.0.0/0"))), note: "is opened to the internet on tcp/22"},
		{name: "the default group of a VPC, adopted and emptied", prior: closedWeb(true), planned: with(closedWeb(true), adoption())},
		{name: "an interface of an instance given the administrator role, in a group held in part", prior: iface, planned: with(iface, adminAttached),
			note: "aws_network_interface.n: it was there before the plan, which does not show an address bound to it"},
	})
}

// What a load balancer of the plan leads to, and the load balancer in front of what the plan
// holds, are often another configuration's.
func TestALoadBalancerHeldElsewhereIsNotReadAsLeadingNowhere(t *testing.T) {
	const tg = tgARN0
	attached := func(target string) res {
		return creates("aws_lb_target_group_attachment.web", vals{"target_group_arn": tg, "target_id": target, "port": 8080}, vals{"id": true}, nil)
	}
	registered := func(target string) res { return inPlace(attached(target), vals{"id": "tga-1"}) }
	listener := func(tg string) res { return listenerTo("aws_lb_listener.l", 80, tg, nil) }
	listening := func(tg string) res { return inPlace(listener(tg), vals{"id": "listener-1", "arn": "listener-1"}) }
	admin := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") } // the role before it is given everything
	ip := func(r res) res { return ipTG(r) }
	// A target group that takes another kind of target, that the load balancer forwards to.
	taking := func(kind string, front vals) []res {
		return having(having(with(lbEdge(), tgKnown(0), listening(tg)), "aws_lb.edge", front), "aws_lb_target_group.tg[0]", vals{"target_type": kind})
	}
	fn, network := taking("lambda", nil), taking("alb", vals{"load_balancer_type": "network"})
	billing := "arn:aws:lambda:eu-north-1:" + account + ":function:billing"
	innerLB := "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":loadbalancer/app/inner/0123456789abcdef"

	// A service, its tasks holding the role web, in a group that lets in the load balancer.
	def := exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 3, "arn": "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app:3",
		"id": "app", "task_role_arn": webRoleARN})
	svc := func(td string, tg any, public bool, change vals) res {
		return inPlace(service("aws_ecs_service.s", "api", td, tg, public, nil), with0(vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}, change))
	}
	net := func(sg string, subnets ...any) vals {
		return vals{"network_configuration": []any{vals{"subnets": subnets, "security_groups": []any{sg}, "assign_public_ip": true}}}
	}
	held3 := "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app:3"
	inner := vals{"security_groups": []any{"sg-0a1"}} // the load balancer in web's group, which lets in the VPC alone
	edge := having(lbEdge(), "aws_lb.edge", inner)
	open := vals{"security_groups": []any{"sg-0lb"}}
	// A subnet behind a route table held elsewhere.
	outside := having(without(lbEdge(), "aws_route_table.main", "aws_lb.edge"), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"})
	newEdge := creates("aws_lb.edge", vals{"name": "edge", "internal": false, "load_balancer_type": "application", "security_groups": []any{"sg-0lb"}, "subnets": []any{"subnet-0a1"}},
		vals{"id": true, "arn": true}, nil)
	toEdge := creates("aws_lb_listener.l", vals{"port": 80, "protocol": "HTTP", "default_action": []any{vals{"type": "forward", "target_group_arn": tg}}},
		vals{"id": true, "arn": true, "load_balancer_arn": true}, refs{"load_balancer_arn": refTo("aws_lb.edge", "arn")})

	judgeElsewhere(t, []elsewhereCase{
		{name: "a service registered in a target group held elsewhere", prior: with(admin(lbEdge()), def), planned: with(lbEdge(), def, svc(held3, tg, false, nil)),
			note: "target group " + tg + " gains target ECS service api"},
		{name: "a service that was, given the administrator role", prior: with(admin(lbEdge()), def, svc(held3, tg, false, nil)), planned: with(admin(lbEdge()), def, svc(held3, tg, false, nil), adminAttached),
			note: "target group " + tg + " has target ECS service api"},
		{name: "an instance registered there before, given the administrator role", prior: with(admin(lbEdge()), registered("i-0a1")), planned: with(admin(lbEdge()), registered("i-0a1"), adminAttached),
			note: "target group " + tg + " has target i-0a1"},
		{name: "a listener that forwards to a target group held elsewhere", prior: lbEdge(), planned: with(lbEdge(), listener(tg)), note: "target group " + tg + " is forwarded to by edge"},
		{name: "a listener that did before", prior: with(lbEdge(), listening(tg)), planned: updated(with(lbEdge(), listening(tg)), "aws_lb_listener.l", vals{"port": 8080})},
		{name: "a target by an address of no instance the plan describes", prior: with(lbEdge(), ip(tgKnown(0)), listening(tg)), planned: with(lbEdge(), ip(tgKnown(0)), listening(tg), attached("10.0.7.7")),
			note: "load balancer edge: it leads to the address 10.0.7.7"},
		{name: "a target by an instance's own address", prior: with(lbEdge(), ip(tgKnown(0)), listening(tg)), planned: with(lbEdge(), ip(tgKnown(0)), listening(tg), attached("10.0.1.10")),
			route: "introduced: edge -> web-1 -> web -> account-admin (effective)"},
		{name: "a target that is another configuration's instance", prior: with(lbEdge(), tgKnown(0), listening(tg)), planned: with(lbEdge(), tgKnown(0), listening(tg), attached("i-0other")),
			note: "load balancer edge: it leads to the instance i-0other, which is outside the plan"},
		{name: "a target that is another configuration's function", prior: fn, planned: with(fn, attached(billing)), note: "load balancer edge: it leads to the function billing, which is outside the plan"},
		{name: "a target that is an alias of another configuration's function", prior: fn, planned: with(fn, attached(billing+":live")), note: "load balancer edge: it leads to the function billing, which is outside the plan"},
		{name: "a target that is another configuration's load balancer", prior: network, planned: with(network, attached(innerLB)), note: "load balancer edge: it leads to the load balancer inner, which is outside the plan"},
		{name: "a load balancer there before, opened to the internet", prior: edge, planned: updated(edge, "aws_lb.edge", open), note: "load balancer edge: the plan opens a way in to it"},
		{name: "a load balancer there before, given another idle timeout", prior: lbEdge(), planned: updated(lbEdge(), "aws_lb.edge", vals{"idle_timeout": 120})},
		{name: "a load balancer moved between two subnets held elsewhere", prior: having(with(lbEdge(), tgKnown(0), listening(tg), registered("i-0a1")), "aws_lb.edge", vals{"subnets": []any{"subnet-0one"}}),
			planned: updated(with(lbEdge(), tgKnown(0), listening(tg), registered("i-0a1")), "aws_lb.edge", vals{"subnets": []any{"subnet-0two"}}),
			note:    "load balancer edge: the plan puts it in other subnets, and does not hold the routes, or the network ACL, of those it was in"},
		{name: "a new load balancer behind a route table held elsewhere", prior: with(outside, tgKnown(0), registered("i-0a1")), planned: with(outside, tgKnown(0), registered("i-0a1"), newEdge, toEdge),
			note: "load balancer edge: its subnet's route table rtb-0out has routes the configuration does not hold"},
		{name: "a service moved between two subnets held elsewhere", prior: with(openWeb(true), def, svc(held3, nil, true, net("sg-0a1", "subnet-0one"))),
			planned: updated(with(openWeb(true), def, svc(held3, nil, true, net("sg-0a1", "subnet-0one"))), "aws_ecs_service.s", net("sg-0a1", "subnet-0two")),
			note:    "ECS service api: the plan puts it in other subnets"},
		{name: "a service opened, with a task definition held elsewhere", prior: with(openWeb(true), closedGroupThere(), svc("legacy:4", nil, true, net("sg-0c1", "subnet-0a1"))),
			planned: updated(with(openWeb(true), closedGroupThere(), svc("legacy:4", nil, true, net("sg-0c1", "subnet-0a1"))), "aws_ecs_service.s", net("sg-0a1", "subnet-0a1")),
			note:    "aws_ecs_service.s: it runs the task definition legacy:4, which is outside the plan"},
		{name: "a service that runs another revision of a family the plan holds", prior: with(admin(openWeb(true)), def, svc(held3, nil, true, nil)),
			planned: updated(with(admin(openWeb(true)), def, svc(held3, nil, true, nil)), "aws_ecs_service.s", vals{"task_definition": "app:7"}),
			note:    "aws_ecs_service.s: its task definition app:7 is outside the plan"},
	})
}

// closedGroupThere is a group of the account that lets nothing in.
func closedGroupThere() res {
	return exists("aws_security_group.shut", vals{"id": "sg-0c1", "name": "shut", "ingress": []any{}})
}

// with0 is a and b together, b's where both have one.
func with0(a, b vals) vals {
	out := maps.Clone(a)
	maps.Copy(out, b)
	return out
}

// An API's stage, its resource policy, its routes and the function behind them may each be
// another configuration's; so may the URL of a function and who may invoke it.
func TestAnAPIHeldElsewhereIsNotReadAsClosed(t *testing.T) {
	const denyAll = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"execute-api:Invoke","Resource":"*"}]}`
	const orders = "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	otherInvoke := strings.Replace(ordersInvoke(), "function:orders", "function:billing", 1)
	route := "introduced: orders-rest -> orders -> web -> account-admin (effective)"
	stage := inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"})
	open := func(addr, resource string) res { return method(addr, restID, resource, "NONE", nil) }
	calls := func(addr, resource, uri string) res { return integration(addr, restID, resource, uri, nil) }
	opened := func(addr, resource string) res { return inPlace(open(addr, resource), vals{"id": "agm-" + resource}) }
	called := func(addr, resource, uri string) res {
		return inPlace(calls(addr, resource, uri), vals{"id": "agi-" + resource})
	}
	held := with(ordersFn(), restAPIRes(), restResource(0, false))
	// The API and all of it, with the open route on /p0 that calls orders.
	served := with(held, stage, opened("aws_api_gateway_method.m", "res0"), called("aws_api_gateway_integration.g", "res0", ordersInvoke()))
	// The same, closed to all by a policy of its own resource, which the API shows too.
	policed := with(having(served, "aws_api_gateway_rest_api.api", vals{"policy": denyAll}), exists("aws_api_gateway_rest_api_policy.p", vals{"id": restID, "rest_api_id": restID, "policy": denyAll}))
	// An API of another configuration, two of whose resources a data source names.
	path := func(name string) res {
		return exists("data.aws_api_gateway_resource."+name, vals{"id": "res-" + name, "rest_api_id": restID, "path": "/" + name, "path_part": name, "parent_id": "root0"})
	}
	apart := with(ordersFn(), path("one"), path("two"), opened("aws_api_gateway_method.one", "res-one"), called("aws_api_gateway_integration.one", "res-one", otherInvoke))
	read := exists("data.aws_api_gateway_rest_api.shop", vals{"id": "0ther", "name": "shop", "root_resource_id": "root9"})
	outOn := inPlace(v2Route("aws_apigatewayv2_route.r", "0ther", "integrations/int7", nil), vals{"id": "r-7"})

	http := exists("aws_apigatewayv2_api.http", vals{"id": "http1", "name": "orders-http", "protocol_type": "HTTP", "api_endpoint": "https://http1.execute-api.eu-north-1.amazonaws.com"})
	httpStage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	document := `{"openapi":"3.0.1","paths":{"/orders":{"get":{"x-amazon-apigateway-integration":{"type":"aws_proxy","httpMethod":"POST","uri":"` + orders + `"}}}}}`
	documented := func(body any) res {
		r := creates("aws_apigatewayv2_api.http", vals{"name": "orders-http", "protocol_type": "HTTP"}, vals{"id": true, "api_endpoint": true}, refs{"body": {"aws_lambda_function.orders.arn", "aws_lambda_function.orders"}})
		if body != nil {
			r.values["body"] = body
		} else {
			r.unknown["body"] = true
		}
		return r
	}
	newStage := v2Stage("aws_apigatewayv2_stage.default", nil, refs{"api_id": refTo("aws_apigatewayv2_api.http", "id")})
	balancer := "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":listener/app/inner/0abc/0def"
	to := func(uri string) res {
		return inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", uri, nil), vals{"id": "int1"})
	}
	link := func() res {
		r := v2Integration("aws_apigatewayv2_integration.i", "http1", balancer, nil)
		r.values["integration_type"], r.values["connection_type"], r.values["connection_id"], r.values["integration_method"] = "HTTP_PROXY", "VPC_LINK", "vpclink-1", "ANY"
		return inPlace(r, vals{"id": "int1"})
	}
	// The API at addr with its default endpoint off, and the same turned on by the plan.
	quiet := func(l []res, addr string) []res { return having(l, addr, vals{"disable_execute_api_endpoint": true}) }
	turnedOn := func(l []res, addr string) []res {
		return updated(quiet(l, addr), addr, vals{"disable_execute_api_endpoint": false})
	}
	const restAPI, httpAPI, on = "aws_api_gateway_rest_api.api", "aws_apigatewayv2_api.http", ": the plan turns its default endpoint on"
	unstaged := without(served, "aws_api_gateway_stage.prod")
	unrouted := with(ordersFn(), http, httpStage)
	routed := with(ordersFn(), http, to(orders), inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r1"}))

	judgeElsewhere(t, []elsewhereCase{
		{name: "the default endpoint of an API turned on", prior: quiet(served, restAPI), planned: turnedOn(served, restAPI), note: "API " + restID + on},
		{name: "the same with its stage made elsewhere", prior: quiet(unstaged, restAPI), planned: turnedOn(unstaged, restAPI), note: "API " + restID + on},
		{name: "the same closed to all by its policy", prior: quiet(policed, restAPI), planned: turnedOn(policed, restAPI)},
		{name: "the default endpoint of an HTTP API turned on, its stage made elsewhere", prior: quiet(routed, httpAPI), planned: turnedOn(routed, httpAPI), note: "API http1" + on},
		{name: "the same with its routes made elsewhere", prior: quiet(unrouted, httpAPI), planned: turnedOn(unrouted, httpAPI), note: "API http1" + on},
		{name: "a default endpoint turned off", prior: unstaged, planned: updated(unstaged, restAPI, vals{"disable_execute_api_endpoint": true})},
		{name: "an open route on an API whose stage is made elsewhere", prior: held, planned: with(held, open("aws_api_gateway_method.m", "res0"), calls("aws_api_gateway_integration.g", "res0", ordersInvoke())),
			note: "API " + restID + " has no stage in the plan"},
		{name: "the same route asking for IAM", prior: held, planned: with(held, method("aws_api_gateway_method.m", restID, "res0", "AWS_IAM", nil), calls("aws_api_gateway_integration.g", "res0", ordersInvoke()))},
		{name: "the resource policy that closed it deleted", prior: policed, planned: without(policed, "aws_api_gateway_rest_api_policy.p"), route: route},
		{name: "a stage added to an API another configuration holds", prior: ordersFn(), planned: with(ordersFn(), v2Stage("aws_apigatewayv2_stage.default", "http1", nil)), note: "API http1 gets the stage $default"},
		{name: "an open route of another configuration's API, led to a function that holds the account", prior: apart,
			planned: updated(apart, "aws_api_gateway_integration.one", vals{"uri": ordersInvoke()}), note: "API " + restID + " leads a route that asks for nothing (GET /one) to something else"},
		{name: "a second open route on another configuration's API, beside one with the same verb", prior: apart,
			planned: with(apart, open("aws_api_gateway_method.two", "res-two"), calls("aws_api_gateway_integration.two", "res-two", ordersInvoke())), note: "API " + restID + " gets a route that asks for nothing (GET /two)"},
		{name: "an open route of another configuration's HTTP API, moved to another path", prior: []res{outOn}, planned: updated([]res{outOn}, "aws_apigatewayv2_route.r", vals{"route_key": "GET /orders/{id}"}),
			note: "API 0ther gets a route that asks for nothing (GET /orders/{id})"},
		{name: "an open route at the root of an API a data source reads", prior: with(ordersFn(), read), planned: with(ordersFn(), read, method("aws_api_gateway_method.m", "0ther", "root9", "NONE", nil), integration("aws_api_gateway_integration.g", "0ther", "root9", ordersInvoke(), nil)),
			note: "API 0ther gets a route that asks for nothing (GET /)"},
		{name: "an open route that calls a function held elsewhere", prior: with(held, stage), planned: with(held, stage, open("aws_api_gateway_method.m", "res0"), calls("aws_api_gateway_integration.g", "res0", otherInvoke)),
			note: "it leads to the function billing, which is outside the plan"},
		{name: "a function that lets in an API held elsewhere", prior: ordersFn(), note: "function orders: the plan lets the API 0ther call it",
			planned: with(ordersFn(), creates("aws_lambda_permission.api", vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com",
				"source_arn": "arn:aws:execute-api:eu-north-1:" + account + ":0ther/*/*"}, vals{"id": true, "statement_id": true}, nil))},
		{name: "routes in an OpenAPI document", prior: ordersFn(), planned: with(ordersFn(), documented(document), newStage), note: "its routes are written in an OpenAPI document"},
		{name: "routes in an OpenAPI document known after apply", prior: ordersFn(), planned: with(ordersFn(), documented(nil), newStage), note: "its routes are written in an OpenAPI document"},
		{name: "an open route over a VPC link to a load balancer held elsewhere", prior: with(ordersFn(), http, httpStage, link()),
			planned: with(ordersFn(), http, httpStage, link(), v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)), note: "it leads to the load balancer inner, which is outside the plan"},
		{name: "a route to an integration held elsewhere", prior: with(ordersFn(), http, httpStage), planned: with(ordersFn(), http, httpStage, v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int9", nil)),
			note: "its route GET /orders leads to an integration the plan does not hold"},
		{name: "an integration whose route is held elsewhere, led to a function", prior: with(ordersFn(), http, httpStage, to("https://status.example.com")),
			planned: updated(with(ordersFn(), http, httpStage, to("https://status.example.com")), "aws_apigatewayv2_integration.i", vals{"integration_uri": orders}),
			note:    "API http1: the plan holds its integration int1 and no route to it"},
		{name: "an integration the plan creates, which no route elsewhere names", prior: with(ordersFn(), http, httpStage),
			planned: with(ordersFn(), http, httpStage, v2Integration("aws_apigatewayv2_integration.i", "http1", orders, nil))},
	})
}

// A function's URL is open to everyone where it asks for nothing and the function lets
// everyone through it: the provider adds both permissions with the URL, and any of the
// three may be another configuration's.
func TestAFunctionURLHeldElsewhereIsNotReadAsClosed(t *testing.T) {
	const route = "introduced: orders -> web -> account-admin (effective)"
	url := func(name, auth string, qualifier any) res {
		return creates("aws_lambda_function_url."+name, vals{"function_name": "orders", "authorization_type": auth, "qualifier": qualifier}, vals{"id": true, "function_url": true}, nil)
	}
	there := func(name, auth string, qualifier any) res {
		return inPlace(url(name, auth, qualifier), vals{"id": "orders-" + name, "function_url": "https://" + name + ".lambda-url.eu-north-1.on.aws/"})
	}
	named := func(auth, function string) res {
		u := url("u", auth, nil)
		u.values["function_name"] = function
		return u
	}
	everyone := func(name, action string, more vals) res {
		return creates("aws_lambda_permission."+name, with0(vals{"function_name": "orders", "action": action, "principal": "*"}, more), vals{"id": true, "statement_id": true}, nil)
	}
	throughURL, viaURL := everyone("url", "lambda:InvokeFunctionUrl", vals{"function_url_auth_type": "NONE"}), everyone("function", "lambda:InvokeFunction", vals{"invoked_via_function_url": true})
	// The same function name in another Region, whose role is another.
	west := func(l []res) []res {
		arn := "arn:aws:lambda:eu-west-1:" + account + ":function:orders"
		return with(l, exists("aws_lambda_function.west", vals{"function_name": "orders", "arn": arn, "role": "arn:aws:iam::" + account + ":role/batch", "region": "eu-west-1"}))
	}

	judgeElsewhere(t, []elsewhereCase{
		{name: "a new URL that asks for nothing", prior: ordersFn(), planned: with(ordersFn(), url("u", "NONE", nil)), route: route},
		{name: "a new URL that asks for nothing, of a function named by its ARN", prior: ordersFn(), planned: with(ordersFn(), named("NONE", ordersARN)), route: route},
		{name: "the same, by that of its alias", prior: ordersFn(), planned: with(ordersFn(), named("NONE", ordersARN+":live")), route: route},
		{name: "the same, without the account", prior: ordersFn(), planned: with(ordersFn(), named("NONE", account+":function:orders")), route: route},
		{name: "a new URL that asks for nothing, of another function named by its ARN", prior: ordersFn(), planned: with(ordersFn(), named("NONE", strings.Replace(ordersARN, "orders", "billing", 1))), note: "function billing: it is defined outside the plan"},
		{name: "a new URL that asks for IAM", prior: ordersFn(), planned: with(ordersFn(), url("u", "AWS_IAM", nil))},
		{name: "beside a URL of an alias that asks for IAM", prior: with(ordersFn(), there("a", "NONE", nil), there("z", "AWS_IAM", "live")),
			planned: with(ordersFn(), there("a", "NONE", nil), there("z", "AWS_IAM", "live"), throughURL, viaURL), route: route},
		{name: "a URL that asks for nothing from now on", prior: with(ordersFn(), there("u", "AWS_IAM", nil)),
			planned: updated(with(ordersFn(), there("u", "AWS_IAM", nil)), "aws_lambda_function_url.u", vals{"authorization_type": "NONE"}), note: "function orders: its URL asks for nothing"},
		{name: "everyone let in through a URL held elsewhere", prior: ordersFn(), planned: with(ordersFn(), throughURL, viaURL), note: "function orders: the plan lets everyone invoke it through a URL it does not hold"},
		{name: "in one of two Regions", prior: west(ordersFn()), planned: with(west(ordersFn()), url("u", "NONE", nil)), route: route},
		{name: "a URL that asks for nothing on a function held elsewhere", prior: adminRole(), planned: with(adminRole(), url("u", "NONE", nil)),
			note: "function orders: it is defined outside the plan"},
	})
}

// What a bucket holds and who may read it is written on the bucket, on its policy and on
// the account's Block Public Access, each often in a configuration of its own.
func TestABucketHeldElsewhereIsNotReadAsPrivate(t *testing.T) {
	const everyone = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-exports/*"}]}`
	bucket := func(more vals) res {
		return exists("aws_s3_bucket.exports", with0(vals{"id": "acme-exports", "bucket": "acme-exports", "arn": "arn:aws:s3:::acme-exports", "tags": vals{"data": "pii"}}, more))
	}
	block := func(addr string, more vals) res {
		return exists(addr, with0(vals{"id": "bpa", "block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}, more))
	}
	account := block("aws_s3_account_public_access_block.account", vals{"account_id": account})
	own := block("aws_s3_bucket_public_access_block.exports", vals{"bucket": "acme-exports"})
	policy := creates("aws_s3_bucket_policy.exports", vals{"bucket": "acme-exports", "policy": everyone}, vals{"id": true}, nil)
	granted := vals{"grant": []any{vals{"id": "", "type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers", "permissions": []any{"READ"}}}}
	written := func(more, unknown vals, from refs) res { // on the bucket, in place
		return updates("aws_s3_bucket.exports", bucket(more).values, unknown, from)
	}

	judgeElsewhere(t, []elsewhereCase{
		{name: "the account's Block Public Access taken away", prior: []res{account, bucket(nil)}, planned: []res{bucket(nil)}, note: "S3 Block Public Access of account"},
		{name: "the block of a bucket held elsewhere taken away", prior: with(adminRole(), own), planned: adminRole(), note: "bucket acme-exports: the plan takes its Block Public Access away"},
		{name: "a bucket held elsewhere opened to everyone", prior: adminRole(), planned: with(adminRole(), policy), note: "bucket acme-exports is opened to everyone, and the plan does not define it"},
		{name: "the block taken off a bucket whose public policy is written elsewhere", prior: []res{bucket(vals{"policy": everyone}), own}, planned: []res{bucket(vals{"policy": everyone})},
			route: "introduced: acme-exports"},
		{name: "the block taken off a bucket with no policy", prior: []res{bucket(nil), own}, planned: []res{bucket(nil)}},
		{name: "the block taken off a bucket whose grants, written elsewhere, let everyone read", prior: []res{bucket(granted), own}, planned: []res{bucket(granted)}, route: "introduced: acme-exports"},
		{name: "a canned ACL written on the bucket itself", prior: []res{bucket(nil)}, planned: []res{written(vals{"acl": "public-read"}, nil, refs{"acl": {"var.acl"}})}, route: "introduced: acme-exports"},
		{name: "one that lets everyone write", prior: []res{bucket(nil)}, planned: []res{written(vals{"acl": "public-read-write"}, nil, refs{"acl": {"var.acl"}})}, route: "introduced: acme-exports"},
		{name: "a canned ACL known after apply written on the bucket itself", prior: []res{bucket(nil)}, planned: []res{written(nil, vals{"acl": true}, refs{"acl": {"var.acl"}})},
			after: "aws_s3_bucket.exports: the canned ACL it sets is known only after apply"},
		{name: "a grant to its owner written on the bucket itself", prior: []res{bucket(nil)}, planned: []res{written(vals{"grant": []any{vals{"id": "0wner", "type": "CanonicalUser", "uri": "", "permissions": []any{"FULL_CONTROL"}}}}, nil, nil)}},
		{name: "a grant to everyone whose permissions are known after apply", prior: []res{bucket(nil)},
			planned: []res{written(vals{"grant": []any{vals{"id": "", "type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}}}, vals{"grant": []any{vals{"permissions": true}}}, refs{"grant": {"var.permissions"}})}, route: "introduced: acme-exports"},
		{name: "a policy known after apply written on the bucket itself", prior: []res{bucket(nil)}, planned: []res{written(nil, vals{"policy": true}, refs{"policy": {"var.policy"}})},
			after: "aws_s3_bucket.exports: its policy is known only after apply"},
		{name: "grants known after apply written on the bucket itself", prior: []res{bucket(nil)}, planned: []res{written(nil, vals{"grant": true}, refs{"grant": {"var.grants"}})},
			after: "aws_s3_bucket.exports: the grants it sets are known only after apply"},
	})
}

// One configuration holds a thing and another what opens it, and the plans of both are judged in
// one run: together they say what one plan of the two would, whichever comes first, with an
// estate that knows how things stand and with none.
func TestThePlansOfOneRunSayWhatOnePlanWould(t *testing.T) {
	const everyone = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-exports/*"}]}`
	const orders = "introduced: orders -> web -> account-admin (effective)"
	url := creates("aws_lambda_function_url.u", vals{"function_name": "orders", "authorization_type": "NONE"}, vals{"id": true, "function_url": true}, nil)
	urlThere := inPlace(url, vals{"id": "orders", "function_url": "https://u.lambda-url.eu-north-1.on.aws/"})
	urlThere.actions = nil
	policy := creates("aws_s3_bucket_policy.exports", vals{"bucket": "acme-exports", "policy": everyone}, vals{"id": true}, nil)
	policyThere := inPlace(policy, vals{"id": "acme-exports"})
	policyThere.actions = nil
	block := exists("aws_s3_bucket_public_access_block.exports", vals{"id": "acme-exports", "bucket": "acme-exports", "block_public_acls": true,
		"block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true})
	bucket := []res{pii("acme-exports")}
	other := exists("aws_s3_bucket.other", vals{"id": "acme-other", "bucket": "acme-other", "arn": "arn:aws:s3:::acme-other"})
	aside := []res{other} // a plan holds something, or it is not a plan of this run

	type config struct{ prior, planned []res }
	for _, c := range []struct {
		name       string
		one, other config
		route      string
	}{
		{"a URL put on a function another holds", config{ordersFn(), ordersFn()}, config{aside, with(aside, url)}, orders},
		{"a policy that opens a bucket another holds", config{bucket, bucket}, config{aside, with(aside, policy)}, "introduced: acme-exports"},
		{"the block taken off a bucket whose open policy another holds", config{with(bucket, policyThere), with(bucket, policyThere)}, config{with(aside, block), aside}, "introduced: acme-exports"},
		{"a function given a role beside a URL another holds", config{ordersFn()[:1], ordersFn()[:1]}, config{with(aside, urlThere), with(aside, urlThere)}, ""},
		{"a URL that moves from one to the other", config{with(ordersFn(), urlThere), ordersFn()}, config{aside, with(aside, url)}, ""},
		{"a second policy, beside a URL that is there", config{with(ordersFn(), urlThere), with(ordersFn(), urlThere)}, config{aside, with(aside, policy)}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			read := func(prior, planned []res) ingestion.Change {
				ch, err := terraform.New().ParseChange(strings.NewReader(planOf(t, prior, planned)), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account})
				if err != nil {
					t.Fatal(err)
				}
				return ch
			}
			one, other := read(c.one.prior, c.one.planned), read(c.other.prior, c.other.planned)
			var known graph.Snapshot
			for _, ev := range read(with(c.one.prior, without(c.other.prior, "aws_s3_bucket.other")...), nil).Before {
				known.Nodes, known.Edges = append(known.Nodes, ev.Nodes...), append(known.Edges, ev.Edges...)
			}
			for estate, base := range map[string]graph.Snapshot{"no estate": {}, "an estate": known} {
				for order, run := range map[string][]ingestion.Change{"one first": {one, other}, "the other first": {other, one}} {
					r := judged(t, base, run...)
					if got := routes(r); c.route != "" && !has(got, c.route) || c.route == "" && len(got) != 0 {
						t.Errorf("%s, %s: routes %v, incomplete %q: want %q", estate, order, got, r.Incomplete, c.route)
					}
				}
			}
		})
	}
}

// readable is a policy that lets the role or the user named read a bucket.
func readable(bucket string, who ...any) res {
	doc, _ := json.Marshal(vals{"Version": "2012-10-17", "Statement": []any{vals{"Effect": "Allow", "Principal": vals{"AWS": who}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + bucket + "/*"}}})
	return creates("aws_s3_bucket_policy."+strings.TrimPrefix(bucket, "acme-"), vals{"bucket": bucket, "policy": string(doc)}, vals{"id": true}, nil)
}

// pii is a bucket the plan holds, tagged as one that holds personal data.
func pii(name string) res {
	return exists("aws_s3_bucket."+strings.TrimPrefix(name, "acme-"), vals{"id": name, "bucket": name, "arn": "arn:aws:s3:::" + name, "tags": vals{"data": "pii"}})
}

// A bucket's policy may let in a role by name: one of the two is often another
// configuration's, and then what the bucket holds, or who can take the role, is not known.
func TestABucketPolicyNamesWhatAnotherConfigurationHolds(t *testing.T) {
	const web, partner = "arn:aws:iam::" + account + ":role/web", "arn:aws:iam::" + account + ":role/partner"
	const ana = "arn:aws:iam::" + account + ":user/ana"
	const let = " is let into the bucket "
	held := pii("acme-exports")
	logs := exists("aws_s3_bucket.logs", vals{"id": "acme-logs", "bucket": "acme-logs", "arn": "arn:aws:s3:::acme-logs", "tags": vals{}})
	there := func(r res) res { r.actions, r.unknown = nil, nil; return r }

	judgeElsewhere(t, []elsewhereCase{
		{name: "a bucket held elsewhere opened to the role of an exposed instance", prior: openWeb(false), planned: with(openWeb(false), readable("acme-exports", web)),
			note: "bucket acme-exports is opened to role web, and the plan does not define it, so what it holds is not known"},
		{name: "the same bucket held", prior: with(openWeb(false), held), planned: with(openWeb(false), held, readable("acme-exports", web)), route: "introduced: web-1 -> web -> acme-exports"},
		{name: "a bucket held elsewhere opened to the role of an instance nothing reaches", prior: closedWeb(false), planned: with(closedWeb(false), readable("acme-exports", web))},
		{name: "an instance opened whose role reads a bucket held elsewhere", prior: with(closedWeb(false), there(readable("acme-exports", web))), planned: with(openWeb(false), there(readable("acme-exports", web))),
			note: "bucket acme-exports is opened to role web"},

		{name: "a bucket opened to a role held elsewhere", prior: []res{held}, planned: []res{held, readable("acme-exports", partner)},
			note: "role partner" + let + "acme-exports, and what the plan does not describe may hold it"},
		{name: "a bucket opened to a user held elsewhere", prior: []res{held}, planned: []res{held, readable("acme-exports", ana)}, note: "user ana" + let + "acme-exports, and who uses it is not known"},
		{name: "a bucket held elsewhere opened to a role held elsewhere", prior: adminRole(), planned: with(adminRole(), readable("acme-exports", partner)),
			note: "bucket acme-exports is opened to role partner"},
		{name: "a bucket of no account opened to a role held elsewhere", prior: []res{logs}, planned: []res{logs, readable("acme-logs", partner)}},
		{name: "a role held elsewhere that was let in, beside another", prior: []res{held, there(readable("acme-exports", partner))}, planned: []res{held, readable("acme-exports", partner, web)},
			note: "role web" + let + "acme-exports"},
		{name: "a role held elsewhere that was let in", prior: []res{held, there(readable("acme-exports", partner, ana))}, planned: []res{held, readable("acme-exports", partner)}},
		{name: "one let into a second bucket", prior: []res{held, pii("acme-hr"), there(readable("acme-exports", partner))}, planned: []res{held, pii("acme-hr"), there(readable("acme-exports", partner)), readable("acme-hr", partner)},
			note: "role partner" + let + "acme-exports, acme-hr"},
		{name: "one let into a second bucket of no account", prior: []res{held, logs, there(readable("acme-exports", partner))}, planned: []res{held, logs, there(readable("acme-exports", partner)), readable("acme-logs", partner)}},
	})
}

// A trust policy, or a bucket's, may let in one session of a role, which only its name tells
// from the role's others: whoever gets to the role need not get that one. So who goes by it is
// not known: a way through it is no route the gate found, nor one that was there already.
func TestASessionOfARoleIsNotTheRole(t *testing.T) {
	const iam = "arn:aws:iam::" + account + ":role/"
	session := func(name string) string { return "arn:aws:sts::" + account + ":assumed-role/" + name }
	trust := func(who ...string) vals {
		doc, _ := json.Marshal(vals{"Version": "2012-10-17", "Statement": []any{vals{"Effect": "Allow", "Principal": vals{"AWS": who}, "Action": "sts:AssumeRole"}}})
		return vals{"assume_role_policy": string(doc)}
	}
	// Two administrators, beside web-1, which the internet gets to.
	web := with(openWeb(false), roleRes("aws_iam_role.boss", "boss", lambdaTrust), adminAttach("aws_iam_role_policy_attachment.boss", "boss"),
		roleRes("aws_iam_role.second", "second", lambdaTrust), adminAttach("aws_iam_role_policy_attachment.second", "second"))
	boss := func(l []res, who ...string) []res { return having(l, "aws_iam_role.boss", trust(who...)) }
	lets := func(l []res, who ...string) []res { return updated(l, "aws_iam_role.boss", trust(who...)) }
	onPath := having(web, "aws_iam_role.web", vals{"path": "/app/", "arn": iam + "app/web"})
	closed := with(closedWeb(false), web[len(web)-4:]...)
	bucket := with(openWeb(false), pii("acme-exports"))
	reads := func(who ...any) res { r := readable("acme-exports", who...); r.actions, r.unknown = nil, nil; return r }
	const own, other = "web/i-0a1", "web/i-0b2"
	// Beside a bucket that lets in a session of web's: ci, which web may come to take, or can.
	ci := func(trusted string, sessions ...any) []res {
		return with(bucket, roleRes("aws_iam_role.ci", "ci", trusted), reads(sessions...))
	}
	byWeb := trust(webRoleARN)["assume_role_policy"].(string)
	// Of a role the plan holds, it is known what takes it, and not the name it goes by.
	who := func(name string) string {
		if strings.HasPrefix(name, "partner/") {
			return name + ", and who can take that is not known"
		}
		return name + ", and who goes by that name is not known"
	}
	taken := func(name string) string { return "role boss: it trusts the role session " + who(name) }
	read := func(name string) string {
		return "bucket acme-exports: its policy lets in the role session " + who(name)
	}
	const viaBoss, viaSecond = "introduced: web-1 -> web -> boss -> account-admin (effective)", "introduced: web-1 -> web -> second -> account-admin (effective)"

	judgeElsewhere(t, []elsewhereCase{
		{name: "an administrator that comes to let in one of the exposed role", prior: web, planned: lets(web, session(own)), note: taken(own)},
		{name: "of the exposed role under a path", prior: onPath, planned: lets(onPath, session(own)), note: taken(own)},
		{name: "of a role nothing reaches", prior: closed, planned: lets(closed, session(own))},
		{name: "of a role held elsewhere", prior: web, planned: lets(web, session("partner/nightly")), note: taken("partner/nightly")},
		{name: "of a role of another account", prior: web, planned: lets(web, "arn:aws:sts::444455556666:assumed-role/web/i-0a1"),
			note: "role boss: it trusts the role session " + own + ", and who can take that is not known"},
		{name: "of the administrator itself", prior: web, planned: lets(web, session("boss/nightly"))},
		{name: "of a role the plan destroys", prior: with(web, inPlace(roleRes("aws_iam_role.ci", "ci", lambdaTrust), vals{"path": "/ops/", "arn": iam + "ops/ci"})), planned: lets(web, session("ci/nightly"))},

		{name: "the role let in where one was", prior: boss(web, session(other)), planned: lets(web, webRoleARN), route: viaBoss},
		{name: "one let in where the role was", prior: boss(web, webRoleARN), planned: lets(web, session(own))},
		{name: "another let in where one was", prior: boss(web, session(other)), planned: lets(web, session(own)), note: taken(own)},
		{name: "another beside one", prior: boss(web, session(other)), planned: lets(web, session(other), session(own)), note: taken(own)},
		{name: "another beside one of a role held elsewhere", prior: boss(web, session("partner/daily")), planned: lets(web, session("partner/daily"), session("partner/nightly")), note: taken("partner/nightly")},
		{name: "one let in all along", prior: boss(web, session(own)), planned: updated(boss(web, session(own)), "aws_iam_role.boss", vals{"tags": vals{"team": "web"}})},
		{name: "one let in all along, of a role the plan moves off its path", prior: boss(onPath, session(own)),
			planned: updated(updated(boss(onPath, session(own)), "aws_iam_role.web", vals{"path": "/", "arn": webRoleARN}), "aws_iam_role.boss", vals{"tags": vals{}})},
		{name: "one let in all along, of a role the plan makes", prior: boss(web[len(web)-4:], session(own)), planned: with(boss(web[len(web)-4:], session(own)), createdWeb()...), note: taken(own)},
		{name: "everything given to a role that lets one in", prior: without(boss(web, session(own)), "aws_iam_role_policy_attachment.boss"),
			planned: with(without(boss(web, session(own)), "aws_iam_role_policy_attachment.boss"), creates("aws_iam_role_policy_attachment.boss", vals{"role": "boss", "policy_arn": adminARN}, vals{"id": true}, nil)), note: taken(own)},
		{name: "everything given to another role that lets one in, beside an administrator that lets in another", prior: without(having(boss(web, session(other)), "aws_iam_role.second", trust(session(own))), "aws_iam_role_policy_attachment.second"),
			planned: with(without(having(boss(web, session(other)), "aws_iam_role.second", trust(session(own))), "aws_iam_role_policy_attachment.second"),
				creates("aws_iam_role_policy_attachment.second", vals{"role": "second", "policy_arn": adminARN}, vals{"id": true}, nil)), note: "role second: it trusts the role session " + own},
		{name: "a second administrator that lets in the role", prior: boss(web, session(other)), planned: updated(boss(web, session(other)), "aws_iam_role.second", trust(webRoleARN)), route: viaSecond},
		{name: "a second administrator that lets in another", prior: boss(web, session(other)), planned: updated(boss(web, session(other)), "aws_iam_role.second", trust(session(own))),
			note: "role second: it trusts the role session " + own},

		{name: "a bucket opened to one of the role of an exposed instance", prior: bucket, planned: with(bucket, readable("acme-exports", session(own))), note: read(own)},
		{name: "of an instance nothing reaches", prior: with(closedWeb(false), pii("acme-exports")), planned: with(closedWeb(false), pii("acme-exports"), readable("acme-exports", session(own)))},
		{name: "of a role held elsewhere, and a bucket", prior: bucket, planned: with(bucket, readable("acme-exports", session("partner/nightly"))), note: read("partner/nightly")},
		{name: "a bucket held elsewhere opened to one", prior: openWeb(false), planned: with(openWeb(false), readable("acme-exports", session(own))),
			note: "bucket acme-exports is opened to the role session " + own + ", and the plan does not define it, so what it holds is not known"},
		{name: "a bucket that let one in, opened to the role", prior: with(bucket, reads(session(other))), planned: with(bucket, readable("acme-exports", webRoleARN)), route: "introduced: web-1 -> web -> acme-exports"},
		{name: "a bucket that let one in, opened to another", prior: with(bucket, reads(session(other))), planned: with(bucket, readable("acme-exports", session(own))), note: read(own)},
		{name: "a way to a role a bucket lets one of in, beside one of the exposed role", prior: ci(lambdaTrust, session(other), session("ci/nightly")),
			planned: updated(ci(lambdaTrust, session(other), session("ci/nightly")), "aws_iam_role.ci", trust(webRoleARN)), note: read("ci/nightly")},
		{name: "a bucket opened to one of a role the exposed one can take, beside one of its own", prior: ci(byWeb, session(other)),
			planned: updated(ci(byWeb, session(other)), "aws_s3_bucket_policy.exports", readable("acme-exports", session(other), session("ci/nightly")).values), note: read("ci/nightly")},
		{name: "a bucket that lets one in, no longer tagged as holding personal data", prior: with(bucket, reads(session(own))),
			planned: updated(with(bucket, reads(session(own))), "aws_s3_bucket.exports", vals{"tags": vals{"data": "internal"}, "tags_all": vals{"data": "internal"}})},
		{name: "two let in all along, one of a role the exposed one can take", prior: ci(byWeb, session(other), session("ci/nightly")),
			planned: updated(ci(byWeb, session(other), session("ci/nightly")), "aws_iam_role.ci", vals{"tags": vals{"team": "web"}})},
	})
}

// createdWeb is what openWeb holds, made by the plan.
func createdWeb() []res {
	l := openWeb(false)
	for i := range l {
		l[i].actions = []string{"create"}
	}
	return l
}

// What a role may do, who may take it and which role a workload holds are written on the
// role, on its policies and in the profile, each often another configuration's.
func TestAnIdentityHeldElsewhereIsNotReadAsHarmless(t *testing.T) {
	const iam = "arn:aws:iam::" + account + ":"
	const attachAny = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"*"}]}`
	const denied = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"*"},{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`
	const allowAll = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	const passes = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"` + iam + `role/app-task"},{"Effect":"Allow","Action":"lambda:CreateFunction","Resource":"*"}]}`
	const readOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	trust := func(arn string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + arn + `"},"Action":"sts:AssumeRole"}]}`
	}
	attach := func(policy string) res {
		return creates("aws_iam_role_policy_attachment.more", vals{"role": "web", "policy_arn": policy}, vals{"id": true}, nil)
	}
	web := openWeb(false)
	bare := having(web, "aws_instance.web", vals{"iam_instance_profile": ""}) // no profile yet
	inline := func(doc string) res {
		return exists("aws_iam_role_policy.guard", vals{"id": "web:guard", "name": "guard", "role": "web", "policy": doc})
	}
	// The role as the provider reads it: with the text of its inline policy, the attached
	// policies and the boundary, whichever configuration wrote them.
	withInline := having(with(web, inline(denied)), "aws_iam_role.web", vals{"inline_policy": []any{vals{"name": "guard", "policy": denied}}})
	listed := having(bare, "aws_iam_role.web", vals{"managed_policy_arns": []any{adminARN}})
	bounded := func(l []res, boundary string) []res {
		return having(l, "aws_iam_role.web", vals{"permissions_boundary": iam + "policy/" + boundary})
	}
	deploy := func(trusts string) res { return roleRes("aws_iam_role.deploy", "deploy", trusts) }
	data := func(trusts string) res {
		return exists("data.aws_iam_role.deploy", vals{"id": "deploy", "name": "deploy", "path": "/", "arn": iam + "role/deploy", "assume_role_policy": trusts})
	}
	adminOf := func(role string) res {
		return creates("aws_iam_role_policy_attachment.of", vals{"role": role, "policy_arn": adminARN}, vals{"id": true}, nil)
	}
	given := func(profile string) []res {
		return updated(bare, "aws_instance.web", vals{"iam_instance_profile": profile})
	}
	template := func() res {
		w := newWeb(vals{"launch_template": []any{vals{"id": "lt-0out", "version": "$Latest"}}})
		delete(w.values, "iam_instance_profile")
		w.unknown["iam_instance_profile"] = true
		return w
	}
	fn := func(role string) res {
		return creates("aws_lambda_function.job", vals{"function_name": "job", "role": role}, vals{"id": true, "arn": true, "invoke_arn": true, "qualified_arn": true}, nil)
	}
	fnURL := creates("aws_lambda_function_url.job", vals{"function_name": "job", "authorization_type": "NONE"}, vals{"id": true, "function_url": true}, nil)
	policy := func(doc string) vals {
		return vals{"id": iam + "policy/ops", "arn": iam + "policy/ops", "name": "ops", "path": "/", "policy": doc}
	}
	// An instance whose profile another configuration holds, and the role web, which may take deploy.
	chain := with(having(web, "aws_instance.web", vals{"iam_instance_profile": "platform"}), deploy(trust(webRoleARN)))
	batch := roleRes("aws_iam_role.batch", "batch", ec2Trust)
	further := with(chain, roleRes("aws_iam_role.last", "last", trust(iam+"role/deploy")))
	boss := func(trusts string) []res {
		return with(having(web, "aws_instance.web", vals{"iam_instance_profile": "platform"}), roleRes("aws_iam_role.boss", "boss", trusts), adminAttach("aws_iam_role_policy_attachment.boss", "boss"))
	}
	worker := exists("aws_lambda_function.worker", vals{"function_name": "worker", "arn": "arn:aws:lambda:eu-north-1:" + account + ":function:worker", "role": iamARN + "role/boss"})
	refusing := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	readTwice := with(web, exists("aws_iam_policy.ops", policy(readOnly)), exists("data.aws_iam_policy.ops", policy(readOnly)), inPlace(attach(iam+"policy/ops"), vals{"id": "a"}))

	judgeElsewhere(t, []elsewhereCase{
		{name: "a policy held elsewhere attached to the role", prior: web, planned: with(web, attach(iam+"policy/shared")), note: "the policy shared attached to it is outside the plan"},
		{name: "a policy held elsewhere that was attached to it", prior: with(web, inPlace(attach(iam+"policy/shared"), vals{"id": "a"})),
			planned: updated(with(web, inPlace(attach(iam+"policy/shared"), vals{"id": "a"})), "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "an AWS managed policy that gives nothing of the kind", prior: web, planned: with(web, attach("arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"))},
		{name: "the denial of an inline policy taken out", prior: withInline, planned: updated(withInline, "aws_iam_role_policy.guard", vals{"policy": attachAny}), route: webRoute},
		{name: "a profile held elsewhere given to the instance", prior: bare, planned: given("shared"), note: "aws_instance.web: its instance profile shared is outside the plan"},
		{name: "a profile a data source reads given to it", prior: with(bare, adminAttach("aws_iam_role_policy_attachment.admin", "web"), dataProfile("shared", "web")),
			planned: updated(with(bare, adminAttach("aws_iam_role_policy_attachment.admin", "web"), dataProfile("shared", "web")), "aws_instance.web", vals{"iam_instance_profile": "shared"}), route: webRoute},
		{name: "a profile whose role has a policy attached elsewhere, given to it", prior: listed, planned: updated(listed, "aws_instance.web", vals{"iam_instance_profile": "web"}), route: webRoute},
		{name: "launched with the profile of a launch template held elsewhere", prior: without(web, "aws_instance.web"), planned: with(without(web, "aws_instance.web"), template()),
			note: "aws_instance.web: the launch template lt-0out is outside the plan"},
		{name: "an open function given a role held elsewhere", prior: nil, planned: []res{fn(iam + "role/shared"), fnURL}, note: "the role it holds, shared, is defined outside the plan"},
		{name: "a role that comes to trust one held elsewhere", prior: with(web, deploy(ec2Trust), adminAttach("aws_iam_role_policy_attachment.of", "deploy")),
			planned: updated(with(web, deploy(ec2Trust), adminAttach("aws_iam_role_policy_attachment.of", "deploy")), "aws_iam_role.deploy", vals{"assume_role_policy": trust(iam + "role/ci")}),
			note:    "it trusts role/ci, which is defined outside the plan"},
		{name: "a role that comes to trust the exposed one", prior: with(web, deploy(ec2Trust), adminAttach("aws_iam_role_policy_attachment.of", "deploy")),
			planned: updated(with(web, deploy(ec2Trust), adminAttach("aws_iam_role_policy_attachment.of", "deploy")), "aws_iam_role.deploy", vals{"assume_role_policy": trust(webRoleARN)}),
			route:   "introduced: web-1 -> web -> deploy -> account-admin (effective)"},
		{name: "everything given to a role a data source reads, which trusts the exposed one", prior: with(web, data(trust(webRoleARN))), planned: with(web, data(trust(webRoleARN)), adminOf("deploy")),
			route: "introduced: web-1 -> web -> deploy -> account-admin (effective)"},
		{name: "everything given to a role held elsewhere", prior: web, planned: with(web, adminOf("shared")), note: "role shared is given more by the plan"},
		{name: "a permissions boundary held elsewhere swapped for another", prior: bounded(openWeb(true), "strict"), planned: updated(bounded(openWeb(true), "strict"), "aws_iam_role.web", vals{"permissions_boundary": iam + "policy/loose"}),
			note: "its permissions boundary loose is outside the plan"},
		{name: "everything given to a role that could already do some, behind a boundary held elsewhere", prior: bounded(with(web, inline(passes)), "strict"),
			planned: with(bounded(with(web, inline(passes)), "strict"), adminAttached), note: "its permissions boundary strict is outside the plan"},
		{name: "little given to a role behind a boundary held elsewhere", prior: bounded(web, "strict"), planned: with(bounded(web, "strict"), attach("arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"))},
		{name: "a role behind a boundary held elsewhere left as it was", prior: bounded(openWeb(true), "strict"),
			planned: updated(bounded(openWeb(true), "strict"), "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "the administrator policy of another partition", prior: web, planned: with(web, attach("arn:aws-us-gov:iam::aws:policy/AdministratorAccess")), route: webRoute},
		{name: "everything given to a role it does not know the holder of, which another may take", prior: chain, planned: with(chain, adminOf("deploy")), route: "",
			note: "role web is given more by the plan, and nothing the plan describes holds it"},
		{name: "the same, through another role between them", prior: further, planned: with(further, adminOf("last")), note: "role web is given more by the plan, and nothing the plan describes holds it"},
		{name: "and to one that may take another, which holds nothing", prior: chain, planned: with(chain, creates("aws_iam_role_policy_attachment.of", vals{"role": "deploy", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, vals{"id": true}, nil))},
		{name: "an administrator that comes to let in instances", prior: boss(lambdaTrust), planned: updated(boss(lambdaTrust), "aws_iam_role.boss", vals{"assume_role_policy": ec2Trust}),
			note: "role boss lets in ec2 from the plan on, and nothing the plan describes holds it"},
		{name: "one a function nobody reaches holds, that comes to let in functions, and to refuse instances", prior: with(boss(trusting("ecs-tasks")), worker),
			planned: updated(with(boss(trusting("ecs-tasks")), worker), "aws_iam_role.boss", vals{"assume_role_policy": refusing})},
		{name: "everything given to two roles it does not know the holders of", prior: with(chain, batch), planned: with(chain, batch, adminAttached, adminOf("batch")), note: " is given more by the plan, and nothing the plan describes holds it"},
		{name: "the same, of one that let in instances, beside one", prior: with(boss(ec2Trust), worker), planned: updated(with(boss(ec2Trust), worker), "aws_iam_role.boss", vals{"assume_role_policy": lambdaTrust})},
		{name: "a policy widened, which a data source read before", prior: readTwice, planned: updated(readTwice, "aws_iam_policy.ops", policy(allowAll)), route: webRoute},
	})

	// What caps a role - a boundary, a denial - decides what a policy held elsewhere leaves it:
	// taken off, or widened, it may leave it the account.
	shared := inPlace(attach(iam+"policy/shared"), vals{"id": "a"})
	const denies = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`
	capped := func(doc string) []res { // under a boundary of the plan
		return with(bounded(web, "cap"), exists("aws_iam_policy.cap", vals{"id": iam + "policy/cap", "arn": iam + "policy/cap", "name": "cap", "path": "/", "policy": doc}))
	}
	off := func(l []res, to any) []res { return updated(l, "aws_iam_role.web", vals{"permissions_boundary": to}) }
	const leaves = "the policy shared attached to it is outside the plan, so what it allows is not known"
	judgeElsewhere(t, []elsewhereCase{
		{name: "a policy held elsewhere attached under a boundary that allows little", prior: capped(readOnly), planned: with(capped(readOnly), attach(iam+"policy/shared"))},
		{name: "a policy held elsewhere attached under a boundary that allows everything", prior: capped(allowAll), planned: with(capped(allowAll), attach(iam+"policy/shared")), note: leaves},
		{name: "that boundary taken off a role that has the policy", prior: with(capped(readOnly), shared), planned: off(with(capped(readOnly), shared), ""), note: leaves},
		{name: "that boundary taken off a role that has none", prior: capped(readOnly), planned: off(capped(readOnly), "")},
		{name: "that boundary widened", prior: with(capped(readOnly), shared), planned: updated(with(capped(readOnly), shared), "aws_iam_policy.cap", vals{"policy": allowAll}), note: leaves},
		{name: "that boundary said another way", prior: with(capped(readOnly), shared),
			planned: updated(with(capped(readOnly), shared), "aws_iam_policy.cap", vals{"policy": strings.Replace(readOnly, "s3:GetObject", "s3:ListBucket", 1)})},
		{name: "a boundary held elsewhere taken off a role that has a policy held elsewhere", prior: with(bounded(web, "strict"), shared), planned: off(with(bounded(web, "strict"), shared), ""), note: leaves},
		{name: "a boundary held elsewhere put on a role that has a policy held elsewhere", prior: with(web, shared), planned: off(with(web, shared), iam+"policy/strict")},
		{name: "a boundary held elsewhere kept, and another tag", prior: with(bounded(web, "strict"), shared), planned: updated(with(bounded(web, "strict"), shared), "aws_iam_role.web", vals{"tags": vals{"team": "web"}})},
		{name: "a denial taken off a role that has the policy", prior: with(web, inline(denies), shared), planned: with(web, shared), note: leaves},
		{name: "a denial put on it", prior: with(web, shared), planned: with(web, shared, creates("aws_iam_role_policy.guard", vals{"name": "guard", "role": "web", "policy": denies}, vals{"id": true}, nil))},
		{name: "an allowance taken off it", prior: with(web, inline(readOnly), shared), planned: with(web, shared)},
	})

	// An estate says what a role may do as it was, under what capped it then.
	read := graph.Snapshot{Nodes: []ontology.Node{{ID: ontology.NewID(ontology.LabelIAMRole, webRoleARN), Label: ontology.LabelIAMRole, Name: "web",
		Properties: map[string]any{ontology.PropARN: webRoleARN, ontology.PropPoliciesRead: true}}}}
	for _, c := range []struct {
		name           string
		prior, planned []res
		settled        bool
	}{
		{"attached before, and more of the instance", with(web, shared), with(web, shared), true},
		{"its boundary taken off", with(capped(readOnly), shared), off(with(capped(readOnly), shared), ""), false},
	} {
		if r := verdictOn(t, planOf(t, c.prior, c.planned), read); len(r.Blocking) != 0 || (r.Incomplete == "") != c.settled {
			t.Errorf("in an estate that read the role, %s: routes %v, incomplete %q: want settled %v", c.name, routes(r), r.Incomplete, c.settled)
		}
	}

	// A role under a path is named by its ARN in one resource and by its name in another.
	const pathed = iam + "role/service-role/orders-role"
	under := []res{exists("aws_lambda_function.job", vals{"function_name": "job", "arn": "arn:aws:lambda:eu-north-1:" + account + ":function:job", "role": pathed}), inPlace(fnURL, vals{"id": "job"}),
		exists("aws_lambda_permission.url", vals{"id": "url", "function_name": "job", "action": "lambda:InvokeFunctionUrl", "principal": "*", "function_url_auth_type": "NONE"}),
		exists("aws_lambda_permission.function", vals{"id": "function", "function_name": "job", "action": "lambda:InvokeFunction", "principal": "*", "invoked_via_function_url": true})}
	judgeElsewhere(t, []elsewhereCase{
		{name: "a role under a path given everything by its name", prior: under, planned: with(under, adminOf("orders-role")), route: "introduced: job -> orders-role -> account-admin (effective)"},
	})
}

// dataProfile is an instance profile a data source reads, with the role it holds.
func dataProfile(name, role string) res {
	return exists("data.aws_iam_instance_profile."+name, vals{"id": "AIPA0" + name, "name": name, "path": "/", "arn": "arn:aws:iam::" + account + ":instance-profile/" + name,
		"role_arn": "arn:aws:iam::" + account + ":role/" + role, "role_name": role, "role_id": "AROA0" + role})
}

// A plan made for some targets says nothing of the other resources, which it leaves as they
// are: what it changes is judged with them there.
func TestAPlanForSomeTargetsLeavesTheRestAsItWas(t *testing.T) {
	// targeted is the plan as Terraform writes it for the targets given: the changes and the
	// planned values are theirs alone, the state and the configuration are whole.
	targeted := func(plan string, addrs ...string) string {
		return edited(t, plan, func(doc map[string]any) {
			keep := func(l any) []any {
				return slices.DeleteFunc(l.([]any), func(r any) bool { return !slices.Contains(addrs, r.(map[string]any)["address"].(string)) })
			}
			root := doc["planned_values"].(map[string]any)["root_module"].(map[string]any)
			root["resources"], doc["resource_changes"], doc["complete"] = keep(root["resources"]), keep(doc["resource_changes"]), false
		})
	}
	rule := func(cidr string) res {
		return creates("aws_security_group_rule.ssh", vals{"type": "ingress", "security_group_id": "sg-0a1", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{cidr}}, vals{"id": true}, nil)
	}
	plan := func(cidr string) string {
		return targeted(planOf(t, closedWeb(true), with(closedWeb(true), rule(cidr))), "aws_security_group_rule.ssh")
	}
	if r := verdict(t, plan("0.0.0.0/0")); !has(routes(r), webRoute) {
		t.Errorf("a rule that opens the group: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, webRoute)
	}
	if r := verdict(t, plan("10.0.0.0/8")); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("a rule that opens nothing: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
	// What the configuration writes now of a resource that is not a target is not planned:
	// its new value is not what it will have.
	other := targeted(planOf(t, closedWeb(true), with(updated(closedWeb(true), "aws_security_group.web", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}), rule("10.0.0.0/8"))), "aws_security_group_rule.ssh")
	if r := verdict(t, other); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("a change left out of the targets: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

// A resource replaced with the old one kept (lifecycle { destroy = false }) leaves the old
// one running, out of the configuration.
func TestAnInstanceReplacedAndNotDestroyedKeepsRunning(t *testing.T) {
	prior := with(closedWeb(true), closedGroupThere())
	planned := with(without(updated(prior, "aws_security_group.web", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}), "aws_instance.web"),
		newWeb(vals{"vpc_security_group_ids": []any{"sg-0c1"}, "tags": vals{"Name": "web-2"}}))
	replaced := func(actions ...any) string {
		return edited(t, planOf(t, prior, planned), func(doc map[string]any) {
			changes := doc["resource_changes"].([]any)
			doc["resource_changes"] = slices.DeleteFunc(changes, func(c any) bool { // planOf destroys the one it leaves out
				return c.(map[string]any)["address"] == "aws_instance.web" && c.(map[string]any)["change"].(map[string]any)["actions"].([]any)[0] == "delete"
			})
			for _, c := range changes {
				if c := c.(map[string]any); c["address"] == "aws_instance.web" {
					c["change"].(map[string]any)["actions"] = actions
				}
			}
		})
	}
	if r := verdict(t, replaced("create", "forget")); !has(routes(r), webRoute) {
		t.Errorf("kept: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, webRoute)
	}
	if r := verdict(t, replaced("delete", "create")); len(r.Blocking) != 0 || strings.Contains(r.Incomplete, "aws_instance.web") {
		t.Errorf("destroyed: routes %v, incomplete %q: want none", routes(r), r.Incomplete)
	}
}

// What AWS makes with a VPC cannot be deleted: taken out of the configuration, its default
// group, route table and network ACL stay as they are, and what they let in still gets in.
func TestADefaultTakenOutOfTheConfigurationStaysAsItIs(t *testing.T) {
	tier := func(of string, group []any, gateway string, acl []any) []res {
		as := func(typ, name string, v vals) res {
			if v["vpc_id"] = "vpc-0a1"; typ == of {
				typ = strings.Replace(typ, "aws_", "aws_default_", 1)
				v["default_route_table_id"], v["default_network_acl_id"] = v["id"], v["id"]
			}
			return exists(typ+"."+name, v)
		}
		return with(without(openWeb(false), "aws_security_group.web", "aws_route_table.main"),
			as("aws_security_group", "web", vals{"id": "sg-0a1", "name": "web", "ingress": group}),
			as("aws_route_table", "main", vals{"id": "rtb-0a1", "route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": gateway}}}),
			as("aws_network_acl", "main", vals{"id": "acl-0a1", "subnet_ids": []any{"subnet-0a1"}, "ingress": acl, "egress": []any{}}))
	}
	entry := func(action string) []any {
		return []any{vals{"rule_no": 100, "protocol": "-1", "action": action, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "from_port": 0, "to_port": 0}}
	}
	anyone, network := []any{ingress(22, "0.0.0.0/0")}, []any{ingress(22, "10.0.0.0/8")}
	var cases []elsewhereCase
	for of, closed := range map[string][]res{
		"aws_security_group": tier("aws_security_group", network, "igw-0a1", entry("allow")),
		"aws_route_table":    tier("aws_route_table", anyone, "nat-0a1", entry("allow")),
		"aws_network_acl":    tier("aws_network_acl", anyone, "igw-0a1", entry("deny")),
	} {
		open := tier(of, anyone, "igw-0a1", entry("allow"))
		out := func(l []res) []res {
			return with(slices.DeleteFunc(slices.Clone(l), func(r res) bool { return strings.HasPrefix(r.addr, "aws_default_") }), adminAttached)
		}
		cases = append(cases, elsewhereCase{name: "open, " + of, prior: open, planned: out(open), route: webRoute},
			elsewhereCase{name: "closed, " + of, prior: closed, planned: out(closed)})
	}
	judgeElsewhere(t, cases)
}

// What an interrupted replacement left behind is listed under the address of the resource
// that took its place, with a key: the plan destroys it, and leaves the resource.
func TestAnObjectLeftBehindIsNotTheResource(t *testing.T) {
	left := func(prior, planned []res, old vals) string {
		return edited(t, planOf(t, prior, planned), func(doc map[string]any) {
			root := doc["prior_state"].(map[string]any)["values"].(map[string]any)["root_module"].(map[string]any)
			behind := resourceJSON(exists("aws_security_group.web", old))
			behind["deposed_key"] = "0a1b2c3d"
			root["resources"] = append(root["resources"].([]any), behind)
			doc["resource_changes"] = append(doc["resource_changes"].([]any), map[string]any{"address": "aws_security_group.web", "deposed": "0a1b2c3d",
				"change": map[string]any{"actions": []any{"delete"}, "after_unknown": map[string]any{}}})
		})
	}
	old := vals{"id": "sg-0old", "name": "web-old", "ingress": []any{}}
	opened := updated(closedWeb(true), "aws_security_group.web", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}})
	if r := verdict(t, left(closedWeb(true), opened, old)); !has(routes(r), webRoute) {
		t.Errorf("a group opened: routes %v, incomplete %q: want %q", routes(r), r.Incomplete, webRoute)
	}
	if r := verdict(t, left(closedWeb(true), closedWeb(true), old)); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("nothing changed: routes %v, incomplete %q", routes(r), r.Incomplete)
	}
}

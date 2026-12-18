package terraform_test

// A reference by count.index or each.key is written in a plan as the whole resource:
// aws_security_group.g[count.index].id becomes aws_security_group.g and count.index, the
// index and the attribute gone. When the plan creates the instances, the value is known
// only after apply, and the reader can follow the reference to every instance but not to
// the one it is. A reader that needs one - the group a rule lets in, the subnet an
// association covers - notes it, so that a run finding no route through it is unknown
// rather than clean. Each case is one configuration planned twice: with what it refers to
// already in the account, where the route through it is found, and with it created by the
// same plan and named by count.index, where the gate must not call the plan clean.
//
// The attribute is gone even where there is one instance: read as the resource's id, a
// function's role would be the role's name, which names no role, and the route through it
// would be lost. Such a reference is read as the attribute the field holds, and finds the
// route the literal index does. A list a reader restricts with - the subnets of a network
// ACL, the policies of a role - can hold more, read through such references, than it will,
// and a restriction applied to too much closes a route that stays open: a list the plan
// does not name member by member is noted where the restriction could close one.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
)

const ec2Trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
const lambdaTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
const ecsTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
const adminARN = "arn:aws:iam::aws:policy/AdministratorAccess"
const adminDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`

type refs = map[string][]string
type vals = map[string]any

// byCount is what Terraform writes for target[count.index].attr: the resource and
// count.index.
func byCount(target string) []string { return []string{target, "count.index"} }

// refTo is what it writes for target.attr.
func refTo(target, attr string) []string { return []string{target + "." + attr, target} }

// refToIndex is what it writes for target[i].attr.
func refToIndex(target string, i int, attr string) []string {
	return []string{fmt.Sprintf("%s[%d].%s", target, i, attr), fmt.Sprintf("%s[%d]", target, i), target}
}

// creates, exists and updates are a resource the plan creates, one it leaves as it is,
// and one it changes.
func creates(addr string, values, unknown vals, r refs) res {
	if unknown == nil {
		unknown = vals{}
	}
	return res{addr: addr, actions: []string{"create"}, values: values, unknown: unknown, refs: r}
}

func exists(addr string, values vals) res { return res{addr: addr, values: values} }

func updates(addr string, values, unknown vals, r refs) res {
	return res{addr: addr, actions: []string{"update"}, values: values, unknown: unknown, refs: r}
}

// replace swaps the resource at r's address for r.
func replace(l []res, r res) []res {
	out := make([]res, 0, len(l))
	for _, x := range l {
		if x.addr == r.addr {
			x = r
		}
		out = append(out, x)
	}
	return out
}

func roleRes(addr, name, trust string) res {
	return exists(addr, vals{"name": name, "path": "/", "arn": "arn:aws:iam::" + account + ":role/" + name, "assume_role_policy": trust})
}

func adminAttach(addr, role string) res {
	return exists(addr, vals{"id": role + "-admin", "role": role, "policy_arn": adminARN})
}

// webValues is web-1 as webTier has it, with the values given changed.
func webValues(change vals) vals {
	v := vals{"id": "i-0a1", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"},
		"iam_instance_profile": "web", "private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "associate_public_ip_address": true,
		"tags": vals{"Name": "web-1"}}
	for k, x := range change {
		v[k] = x
	}
	return v
}

type ambiguity struct {
	name             string
	known, ambiguous func(t *testing.T) string
	live             func(t *testing.T) []byte
	seedUsers        bool
}

// settledCase is an ambiguity, the route its settled plan has, and the note its ambiguous
// one leaves.
type settledCase struct {
	ambiguity
	route, note string
}

func pair(n int, f func(i int) res) []res {
	var out []res
	for i := 0; i < n; i++ {
		out = append(out, f(i))
	}
	return out
}

// ---------------------------------------------------------------------------------------
// Network.

func appTier() []res {
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
	return append(prior,
		exists("aws_security_group.app", vals{"id": "sg-0app", "name": "app", "ingress": []any{}}),
		roleRes("aws_iam_role.app", "app", ec2Trust),
		adminAttach("aws_iam_role_policy_attachment.app_admin", "app"),
		exists("aws_iam_instance_profile.app", vals{"name": "app", "arn": "arn:aws:iam::" + account + ":instance-profile/app", "role": "app"}),
		exists("aws_instance.app", vals{"id": "i-0app", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0app"},
			"iam_instance_profile": "app", "private_ip": "10.0.1.20", "tags": vals{"Name": "app-1"}}),
	)
}

func ruleInto(typ string, i int, source any) res {
	addr := fmt.Sprintf("%s.r[%d]", typ, i)
	var r res
	srcAttr := "source_security_group_id"
	if typ == "aws_security_group_rule" {
		r = creates(addr, vals{"type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp", "security_group_id": "sg-0app",
			"cidr_blocks": nil, "ipv6_cidr_blocks": nil, "self": false}, vals{"id": true}, nil)
	} else {
		srcAttr = "referenced_security_group_id"
		r = creates(addr, vals{"from_port": 22, "to_port": 22, "ip_protocol": "tcp", "security_group_id": "sg-0app"},
			vals{"id": true, "arn": true, "security_group_rule_id": true}, nil)
	}
	if source != nil {
		r.values[srcAttr] = source
	} else {
		r.unknown[srcAttr] = true
		r.refs = refs{srcAttr: byCount("aws_security_group.g")}
	}
	return r
}

// groupSource: rules letting a group into app's, one per group by count.index; web-1 joins
// g[0].
func groupSource(typ string) ambiguity {
	return ambiguity{name: typ + ": source group",
		known: func(t *testing.T) string {
			prior := with(appTier(), exists("aws_security_group.g[0]", vals{"id": "sg-0g0", "name": "g-0", "ingress": []any{}}),
				exists("aws_security_group.g[1]", vals{"id": "sg-0g1", "name": "g-1", "ingress": []any{}}))
			web := updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": []any{"sg-0a1", "sg-0g0"}}), nil, nil)
			return planOf(t, prior, with(replace(prior, web), ruleInto(typ, 0, "sg-0g0"), ruleInto(typ, 1, "sg-0g1")))
		},
		ambiguous: func(t *testing.T) string {
			prior := appTier()
			web := updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": []any{"sg-0a1", nil}}),
				vals{"vpc_security_group_ids": []any{false, true}}, refs{"vpc_security_group_ids": refToIndex("aws_security_group.g", 0, "id")})
			return planOf(t, prior, with(replace(prior, web),
				creates("aws_security_group.g[0]", vals{"name": "g-0", "ingress": []any{}}, vals{"id": true}, nil),
				creates("aws_security_group.g[1]", vals{"name": "g-1", "ingress": []any{}}, vals{"id": true}, nil),
				ruleInto(typ, 0, nil), ruleInto(typ, 1, nil)))
		},
	}
}

// profileRole: profiles whose role is r[count.index]; web-1 moves to p-1, whose role is
// administrator.
func profileRole() ambiguity {
	web := updates("aws_instance.web", webValues(vals{"iam_instance_profile": "p-1"}), nil, nil)
	return ambiguity{name: "aws_iam_instance_profile: role",
		known: func(t *testing.T) string {
			prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false),
				roleRes("aws_iam_role.r[0]", "ops-0", ec2Trust), roleRes("aws_iam_role.r[1]", "ops-1", ec2Trust),
				adminAttach("aws_iam_role_policy_attachment.ops", "ops-1"))
			return planOf(t, prior, with(replace(prior, web),
				creates("aws_iam_instance_profile.p[0]", vals{"name": "p-0", "role": "ops-0"}, vals{"arn": true, "id": true}, nil),
				creates("aws_iam_instance_profile.p[1]", vals{"name": "p-1", "role": "ops-1"}, vals{"arn": true, "id": true}, nil)))
		},
		ambiguous: func(t *testing.T) string {
			prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
			planned := with(replace(prior, web), pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_iam_role.r[%d]", i), vals{"name_prefix": "ops-", "path": "/", "assume_role_policy": ec2Trust},
					vals{"name": true, "arn": true, "id": true, "unique_id": true}, nil)
			})...)
			planned = with(planned, creates("aws_iam_role_policy_attachment.ops", vals{"policy_arn": adminARN}, vals{"id": true, "role": true},
				refs{"role": refToIndex("aws_iam_role.r", 1, "name")}))
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_iam_instance_profile.p[%d]", i), vals{"name": fmt.Sprintf("p-%d", i)},
					vals{"role": true, "arn": true, "id": true}, refs{"role": byCount("aws_iam_role.r")})
			})...)
			return planOf(t, prior, planned)
		},
	}
}

// instanceProfile: instances w[i] launched with profile p[count.index]; p-0 carries the
// role ops, which is administrator.
func instanceProfile() ambiguity {
	prior := func() []res {
		return with(webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false), roleRes("aws_iam_role.ops", "ops", ec2Trust),
			adminAttach("aws_iam_role_policy_attachment.ops", "ops"))
	}
	inst := func(i int, profile any) res {
		v := vals{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}, "associate_public_ip_address": true,
			"tags": vals{"Name": fmt.Sprintf("w-%d", i)}}
		u := vals{"id": true, "public_ip": true, "private_ip": true}
		var r refs
		if profile != nil {
			v["iam_instance_profile"] = profile
		} else {
			u["iam_instance_profile"] = true
			r = refs{"iam_instance_profile": byCount("aws_iam_instance_profile.p")}
		}
		return creates(fmt.Sprintf("aws_instance.w[%d]", i), v, u, r)
	}
	roles := []string{"ops", "web"}
	return ambiguity{name: "aws_instance: iam_instance_profile",
		known: func(t *testing.T) string {
			pr := with(prior(), pair(2, func(i int) res {
				return exists(fmt.Sprintf("aws_iam_instance_profile.p[%d]", i), vals{"name": fmt.Sprintf("p-%d", i),
					"arn": fmt.Sprintf("arn:aws:iam::%s:instance-profile/p-%d", account, i), "role": roles[i]})
			})...)
			return planOf(t, pr, with(pr, inst(0, "p-0"), inst(1, "p-1")))
		},
		ambiguous: func(t *testing.T) string {
			pr := prior()
			return planOf(t, pr, with(with(pr, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_iam_instance_profile.p[%d]", i), vals{"name_prefix": "p-", "role": roles[i]},
					vals{"name": true, "arn": true, "id": true}, nil)
			})...), inst(0, nil), inst(1, nil)))
		},
	}
}

// eipBase: a subnet routed to the internet that hands out no public addresses, a group open
// to SSH, and the profile web, whose role is administrator. No instance yet.
func eipBase() []res {
	return []res{
		exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"},
			vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}}),
		exists("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0a1"}),
		exists("aws_subnet.web", vals{"id": "subnet-0a1", "map_public_ip_on_launch": false}),
		exists("aws_security_group.web", vals{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}),
		roleRes("aws_iam_role.web", "web", ec2Trust),
		exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
		adminAttach("aws_iam_role_policy_attachment.admin", "web"),
	}
}

func eipInstance(i int, created bool) res {
	v := vals{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}, "tags": vals{"Name": fmt.Sprintf("w-%d", i)}}
	if i == 0 {
		v["iam_instance_profile"] = "web"
	}
	addr := fmt.Sprintf("aws_instance.w[%d]", i)
	if created {
		return creates(addr, v, vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true}, nil)
	}
	v["id"], v["private_ip"], v["public_ip"], v["associate_public_ip_address"] = fmt.Sprintf("i-0w%d", i), fmt.Sprintf("10.0.1.%d", 30+i), "", false
	v["primary_network_interface_id"] = fmt.Sprintf("eni-0w%d", i)
	return exists(addr, v)
}

// elasticIP: an Elastic IP for each instance by count.index, bound to the instance or to its
// network interface; w-0 holds the role web.
func elasticIP(typ, attr string) ambiguity {
	bound := "i-0w%d"
	if strings.HasPrefix(attr, "network_interface") {
		bound = "eni-0w%d"
	}
	eip := func(i int, inst any) res {
		v := vals{"domain": "vpc"}
		if typ == "aws_eip_association" {
			v = vals{"allocation_id": fmt.Sprintf("eipalloc-0%d", i)}
		}
		u := vals{"id": true, "public_ip": true}
		var r refs
		if inst != nil {
			v[attr] = inst
		} else {
			u[attr] = true
			r = refs{attr: byCount("aws_instance.w")}
		}
		return creates(fmt.Sprintf("%s.e[%d]", typ, i), v, u, r)
	}
	return ambiguity{name: typ + ": " + attr,
		known: func(t *testing.T) string {
			prior := with(eipBase(), eipInstance(0, false), eipInstance(1, false))
			return planOf(t, prior, with(prior, eip(0, fmt.Sprintf(bound, 0)), eip(1, fmt.Sprintf(bound, 1))))
		},
		ambiguous: func(t *testing.T) string {
			prior := eipBase()
			return planOf(t, prior, with(prior, eipInstance(0, true), eipInstance(1, true), eip(0, nil), eip(1, nil)))
		},
	}
}

// closedBase is eipBase with a group that lets nothing in, and closedInstance eipInstance
// in it: reached only through another of its interfaces.
func closedBase() []res {
	return with(eipBase(), exists("aws_security_group.closed", vals{"id": "sg-0c1", "name": "closed", "ingress": []any{}}))
}

func closedInstance(i int, created bool) res {
	r := eipInstance(i, created)
	r.values["vpc_security_group_ids"] = []any{"sg-0c1"}
	return r
}

// eipInterface is a network interface for each instance, n, in web's subnet and the open
// group, with the attachment block given, if any - created by the plan, its attachment is
// the provider's to read back unless written; eipInterfaceIn names it and its group: c is
// in the closed one.
func eipInterface(i int, created bool, attachment []any) res {
	return eipInterfaceIn("n", "sg-0a1", i, created, attachment)
}

func eipInterfaceIn(name, group string, i int, created bool, attachment []any) res {
	v := vals{"subnet_id": "subnet-0a1", "security_groups": []any{group}}
	u := vals{"id": true, "attachment": true}
	if attachment != nil {
		v["attachment"] = attachment
		u["attachment"] = []any{vals{"attachment_id": true}}
	}
	addr := fmt.Sprintf("aws_network_interface.%s[%d]", name, i)
	if created {
		return creates(addr, v, u, nil)
	}
	v["id"] = fmt.Sprintf("eni-0%s%d", name, i)
	return exists(addr, v)
}

// eipOnInterface is an Elastic IP for each interface, bound to the one given, or to the one
// the plan creates at its index.
func eipOnInterface(i int, iface any) res {
	if iface != nil {
		return creates(fmt.Sprintf("aws_eip.e[%d]", i), vals{"domain": "vpc", "network_interface": iface}, vals{"id": true, "public_ip": true}, nil)
	}
	return creates(fmt.Sprintf("aws_eip.e[%d]", i), vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "network_interface": true},
		refs{"network_interface": refToIndex("aws_network_interface.n", i, "id")})
}

// interfaceAttachment: instances in the closed group, each with a second interface in the
// open one, attached by an aws_network_interface_attachment that names, by count.index,
// the instance or the interface; an Elastic IP bound to each interface. w-0 holds the role
// web.
func interfaceAttachment(attr string) ambiguity {
	attachment := func(i int, ambiguous bool) res { return nicAttachment(attr, i, ambiguous) }
	return ambiguity{name: "aws_network_interface_attachment: " + attr,
		known: func(t *testing.T) string {
			prior := with(closedBase(), closedInstance(0, false), closedInstance(1, false), eipInterface(0, false, nil), eipInterface(1, false, nil))
			return planOf(t, prior, with(prior, attachment(0, false), attachment(1, false), eipOnInterface(0, "eni-0n0"), eipOnInterface(1, "eni-0n1")))
		},
		ambiguous: func(t *testing.T) string {
			if attr == "instance_id" {
				prior := with(closedBase(), eipInterface(0, false, nil), eipInterface(1, false, nil))
				return planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), attachment(0, true), attachment(1, true),
					eipOnInterface(0, "eni-0n0"), eipOnInterface(1, "eni-0n1")))
			}
			prior := with(closedBase(), closedInstance(0, false), closedInstance(1, false))
			return planOf(t, prior, with(prior, eipInterface(0, true, nil), eipInterface(1, true, nil), attachment(0, true), attachment(1, true),
				eipOnInterface(0, nil), eipOnInterface(1, nil)))
		},
	}
}

// nicAttachment attaches interface n's to instance w's at index i, naming by count.index,
// where ambiguous, what attr holds.
func nicAttachment(attr string, i int, ambiguous bool) res {
	v := vals{"instance_id": fmt.Sprintf("i-0w%d", i), "network_interface_id": fmt.Sprintf("eni-0n%d", i), "device_index": 1}
	u, r := vals{"id": true}, refs(nil)
	if ambiguous {
		target := map[string]string{"instance_id": "aws_instance.w", "network_interface_id": "aws_network_interface.n"}[attr]
		delete(v, attr)
		u[attr], r = true, refs{attr: byCount(target)}
	}
	return creates(fmt.Sprintf("aws_network_interface_attachment.a[%d]", i), v, u, r)
}

// v6Base is closedBase routed to the internet on IPv6 too, with a group open to SSH on IPv6
// alone; v6Interface is eipInterface in that group, with an IPv6 address: asked for by a
// count, created; held, in the account.
func v6Base() []res {
	table := exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"},
		vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}, vals{"cidr_block": "", "ipv6_cidr_block": "::/0", "gateway_id": "igw-0a1"}}})
	ssh6 := vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{"::/0"},
		"security_groups": []any{}, "self": false}
	return with(replace(closedBase(), table), exists("aws_security_group.v6", vals{"id": "sg-0b1", "name": "v6", "ingress": []any{ssh6}}))
}

func v6Interface(i int, created bool, attachment []any) res {
	r := eipInterfaceIn("n", "sg-0b1", i, created, attachment)
	r.values["ipv6_address_count"] = 1
	if created {
		r.unknown["ipv6_addresses"], r.unknown["ipv6_address_list"] = true, true
	} else {
		r.values["ipv6_addresses"] = []any{fmt.Sprintf("2001:db8::%d", 10+i)}
	}
	return r
}

// v6Attachment is interfaceAttachment with an IPv6 address on each interface, in the group
// open on IPv6, in place of an Elastic IP.
func v6Attachment(attr string) ambiguity {
	attachment := func(i int, ambiguous bool) res { return nicAttachment(attr, i, ambiguous) }
	return ambiguity{name: "aws_network_interface_attachment: " + attr + ", an IPv6 address",
		known: func(t *testing.T) string {
			prior := with(v6Base(), closedInstance(0, false), closedInstance(1, false), v6Interface(0, false, nil), v6Interface(1, false, nil))
			return planOf(t, prior, with(prior, attachment(0, false), attachment(1, false)))
		},
		ambiguous: func(t *testing.T) string {
			if attr == "instance_id" {
				prior := with(v6Base(), v6Interface(0, false, nil), v6Interface(1, false, nil))
				return planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), attachment(0, true), attachment(1, true)))
			}
			prior := with(v6Base(), closedInstance(0, false), closedInstance(1, false))
			return planOf(t, prior, with(prior, v6Interface(0, true, nil), v6Interface(1, true, nil), attachment(0, true), attachment(1, true)))
		},
	}
}

// v6InlineAttachment is inlineAttachment with an IPv6 address on each interface, in the
// group open on IPv6, in place of an Elastic IP.
func v6InlineAttachment() ambiguity {
	return ambiguity{name: "aws_network_interface: attachment instance, an IPv6 address",
		known: func(t *testing.T) string {
			prior := with(v6Base(), closedInstance(0, false), closedInstance(1, false))
			return planOf(t, prior, with(prior, v6Interface(0, true, []any{vals{"instance": "i-0w0", "device_index": 1}}),
				v6Interface(1, true, []any{vals{"instance": "i-0w1", "device_index": 1}})))
		},
		ambiguous: func(t *testing.T) string {
			prior := v6Base()
			iface := func(i int) res {
				r := v6Interface(i, true, []any{vals{"device_index": 1}})
				r.unknown["attachment"] = []any{vals{"instance": true, "attachment_id": true}}
				return r
			}
			plan := planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), iface(0), iface(1)))
			return blockRefs(t, plan, "aws_network_interface.n", "attachment", refs{"instance": byCount("aws_instance.w")})
		},
	}
}

// groupAttachment: instances in the closed group, each with an Elastic IP, and the open
// group added to each one's own interface by an aws_network_interface_sg_attachment that
// names it - by count.index, through the instance it is the own interface of, which
// Terraform writes as the whole resource. w-0 holds the role web.
func groupAttachment() ambiguity {
	attachment := func(i int, ambiguous bool) res {
		addr := fmt.Sprintf("aws_network_interface_sg_attachment.g[%d]", i)
		if ambiguous {
			return creates(addr, vals{"security_group_id": "sg-0a1"}, vals{"id": true, "network_interface_id": true},
				refs{"network_interface_id": byCount("aws_instance.w")})
		}
		return creates(addr, vals{"security_group_id": "sg-0a1", "network_interface_id": fmt.Sprintf("eni-0w%d", i)}, vals{"id": true}, nil)
	}
	eip := func(i int, created bool) res {
		if created {
			return creates(fmt.Sprintf("aws_eip.e[%d]", i), vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "instance": true},
				refs{"instance": refToIndex("aws_instance.w", i, "id")})
		}
		return creates(fmt.Sprintf("aws_eip.e[%d]", i), vals{"domain": "vpc", "instance": fmt.Sprintf("i-0w%d", i)}, vals{"id": true, "public_ip": true}, nil)
	}
	return ambiguity{name: "aws_network_interface_sg_attachment: network_interface_id",
		known: func(t *testing.T) string {
			prior := with(closedBase(), closedInstance(0, false), closedInstance(1, false))
			return planOf(t, prior, with(prior, eip(0, false), eip(1, false), attachment(0, false), attachment(1, false)))
		},
		ambiguous: func(t *testing.T) string {
			prior := closedBase()
			return planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), eip(0, true), eip(1, true),
				attachment(0, true), attachment(1, true)))
		},
	}
}

// inlineAttachment: instances in the closed group, each with a second interface in the
// open one, attached by its own attachment block, which names the instance by count.index;
// an Elastic IP bound to each interface.
func inlineAttachment() ambiguity {
	return ambiguity{name: "aws_network_interface: attachment instance",
		known: func(t *testing.T) string {
			prior := with(closedBase(), closedInstance(0, false), closedInstance(1, false))
			return planOf(t, prior, with(prior, eipInterface(0, true, []any{vals{"instance": "i-0w0", "device_index": 1}}),
				eipInterface(1, true, []any{vals{"instance": "i-0w1", "device_index": 1}}), eipOnInterface(0, nil), eipOnInterface(1, nil)))
		},
		ambiguous: func(t *testing.T) string {
			prior := closedBase()
			iface := func(i int) res {
				r := eipInterface(i, true, []any{vals{"device_index": 1}})
				r.unknown["attachment"] = []any{vals{"instance": true, "attachment_id": true}}
				return r
			}
			plan := planOf(t, prior, with(prior, closedInstance(0, true), closedInstance(1, true), iface(0), iface(1),
				eipOnInterface(0, nil), eipOnInterface(1, nil)))
			return blockRefs(t, plan, "aws_network_interface.n", "attachment", refs{"instance": byCount("aws_instance.w")})
		},
	}
}

// launchedWith: instances launched with interfaces created apart from them. Settled, the
// interfaces already exist, and the instance's groups alone decide. Not settled, the plan
// creates them and names each by
// count.index. With network_interface, each instance has two: the first in the closed
// group, by its identifier, and the second in the open one; with
// primary_network_interface, the one in the open group.
func launchedWith(block string) ambiguity {
	launch := func(i int, ifaces ...any) res {
		v := vals{"tags": vals{"Name": fmt.Sprintf("w-%d", i)}}
		if i == 0 {
			v["iam_instance_profile"] = "web"
		}
		u := vals{"id": true, "public_ip": true, "private_ip": true, "associate_public_ip_address": true, "subnet_id": true,
			"vpc_security_group_ids": true, "primary_network_interface_id": true}
		var blocks, unknown []any
		for d, iface := range ifaces {
			b, bu := vals{"network_interface_id": iface}, vals{}
			if block == "network_interface" {
				b["device_index"] = d
			}
			if iface == nil {
				delete(b, "network_interface_id")
				bu["network_interface_id"] = true
			}
			blocks, unknown = append(blocks, b), append(unknown, bu)
		}
		v[block], u[block] = blocks, unknown
		return creates(fmt.Sprintf("aws_instance.w[%d]", i), v, u, nil)
	}
	return ambiguity{name: "aws_instance: " + block,
		known: func(t *testing.T) string {
			prior := with(closedBase(), eipInterface(0, false, nil), eipInterface(1, false, nil))
			if block == "primary_network_interface" {
				return planOf(t, prior, with(prior, launch(0, "eni-0n0"), launch(1, "eni-0n1")))
			}
			prior = with(prior, eipInterfaceIn("c", "sg-0c1", 0, false, nil), eipInterfaceIn("c", "sg-0c1", 1, false, nil))
			return planOf(t, prior, with(prior, launch(0, "eni-0c0", "eni-0n0"), launch(1, "eni-0c1", "eni-0n1")))
		},
		ambiguous: func(t *testing.T) string {
			byIndex := map[string]any{"references": asAny(byCount("aws_network_interface.n"))}
			if block == "primary_network_interface" {
				prior := closedBase()
				plan := planOf(t, prior, with(prior, eipInterface(0, true, nil), eipInterface(1, true, nil), launch(0, nil), launch(1, nil)))
				return configBlocks(t, plan, "aws_instance.w", block, vals{"network_interface_id": byIndex})
			}
			prior := with(closedBase(), eipInterfaceIn("c", "sg-0c1", 0, false, nil), eipInterfaceIn("c", "sg-0c1", 1, false, nil))
			plan := planOf(t, prior, with(prior, eipInterface(0, true, nil), eipInterface(1, true, nil), launch(0, "eni-0c0", nil), launch(1, "eni-0c1", nil)))
			return configBlocks(t, plan, "aws_instance.w", block,
				vals{"device_index": vals{"constant_value": 0}, "network_interface_id": vals{"references": []any{"local.closed", "count.index"}}},
				vals{"device_index": vals{"constant_value": 1}, "network_interface_id": byIndex})
		},
	}
}

// routeTable: route tables per zone, a default route in each by count.index; web-1's
// subnet moves to the first.
func routeTable() ambiguity {
	route := func(i int, table any) res {
		v := vals{"destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}
		u := vals{"id": true}
		var r refs
		if table != nil {
			v["route_table_id"] = table
		} else {
			u["route_table_id"] = true
			r = refs{"route_table_id": byCount("aws_route_table.rt")}
		}
		return creates(fmt.Sprintf("aws_route.d[%d]", i), v, u, r)
	}
	local := []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}
	return ambiguity{name: "aws_route: route_table_id",
		known: func(t *testing.T) string {
			prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "", true),
				exists("aws_route_table.rt[0]", vals{"id": "rtb-0r0", "route": local}), exists("aws_route_table.rt[1]", vals{"id": "rtb-0r1", "route": local}))
			assoc := updates("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0a1", "route_table_id": "rtb-0r0"}, nil, nil)
			return planOf(t, prior, with(replace(prior, assoc), route(0, "rtb-0r0"), route(1, "rtb-0r1")))
		},
		ambiguous: func(t *testing.T) string {
			prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "", true)
			assoc := updates("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0a1"},
				vals{"route_table_id": true}, refs{"route_table_id": refToIndex("aws_route_table.rt", 0, "id")})
			return planOf(t, prior, with(replace(prior, assoc),
				creates("aws_route_table.rt[0]", vals{"route": []any{}}, vals{"id": true}, nil),
				creates("aws_route_table.rt[1]", vals{"route": []any{}}, vals{"id": true}, nil),
				route(0, nil), route(1, nil)))
		},
	}
}

// routeGateway: an internet gateway per VPC, and a default route to each by count.index;
// the first is in web-1's table.
func routeGateway() ambiguity {
	route := func(i int, gw any) res {
		v := vals{"destination_cidr_block": "0.0.0.0/0", "route_table_id": []string{"rtb-0a1", "rtb-0other"}[i]}
		u := vals{"id": true}
		var r refs
		if gw != nil {
			v["gateway_id"] = gw
		} else {
			u["gateway_id"] = true
			r = refs{"gateway_id": byCount("aws_internet_gateway.g")}
		}
		return creates(fmt.Sprintf("aws_route.d[%d]", i), v, u, r)
	}
	return ambiguity{name: "aws_route: gateway_id",
		known: func(t *testing.T) string {
			prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "", true),
				exists("aws_internet_gateway.g[0]", vals{"id": "igw-0g0"}), exists("aws_internet_gateway.g[1]", vals{"id": "igw-0g1"}))
			return planOf(t, prior, with(prior, route(0, "igw-0g0"), route(1, "igw-0g1")))
		},
		ambiguous: func(t *testing.T) string {
			prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "", true)
			return planOf(t, prior, with(prior,
				creates("aws_internet_gateway.g[0]", vals{}, vals{"id": true}, nil), creates("aws_internet_gateway.g[1]", vals{}, vals{"id": true}, nil),
				route(0, nil), route(1, nil)))
		},
	}
}

// inlineRoute: route tables by count.index, each with a default route written into it to
// the internet gateway of its index; web-1's subnet moves to the first.
func inlineRoute() ambiguity {
	table := func(i int, gw any) res {
		if gw != nil {
			return creates(fmt.Sprintf("aws_route_table.rt[%d]", i), vals{"route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": gw}}}, vals{"id": true}, nil)
		}
		return creates(fmt.Sprintf("aws_route_table.rt[%d]", i), vals{"route": []any{vals{"cidr_block": "0.0.0.0/0"}}},
			vals{"id": true, "route": []any{vals{"gateway_id": true}}}, refs{"route": byCount("aws_internet_gateway.g")})
	}
	assoc := updates("aws_route_table_association.web", vals{"id": "rtbassoc-1", "subnet_id": "subnet-0a1"},
		vals{"route_table_id": true}, refs{"route_table_id": refToIndex("aws_route_table.rt", 0, "id")})
	return ambiguity{name: "aws_route_table: route gateway_id",
		known: func(t *testing.T) string {
			prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "", true),
				exists("aws_internet_gateway.g[0]", vals{"id": "igw-0g0"}), exists("aws_internet_gateway.g[1]", vals{"id": "igw-0g1"}))
			return planOf(t, prior, with(replace(prior, assoc), table(0, "igw-0g0"), table(1, "igw-0g1")))
		},
		ambiguous: func(t *testing.T) string {
			prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "", true)
			return planOf(t, prior, with(replace(prior, assoc),
				creates("aws_internet_gateway.g[0]", vals{}, vals{"id": true}, nil), creates("aws_internet_gateway.g[1]", vals{}, vals{"id": true}, nil),
				table(0, nil), table(1, nil)))
		},
	}
}

// webStack is the IAM side of a web tier created by the plan: the role web, administrator,
// its profile, and a group open to SSH.
func webStack(sgRefs refs) []res {
	return []res{
		creates("aws_security_group.web", vals{"name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}, vals{"id": true, "vpc_id": true}, sgRefs),
		creates("aws_iam_role.web", vals{"name": "web", "path": "/", "assume_role_policy": ec2Trust}, vals{"arn": true, "id": true}, nil),
		creates("aws_iam_instance_profile.web", vals{"name": "web", "role": "web"}, vals{"arn": true, "id": true}, nil),
		creates("aws_iam_role_policy_attachment.admin", vals{"role": "web", "policy_arn": adminARN}, vals{"id": true}, nil),
	}
}

// webCreated is web-1 launched by the plan into the subnet the references name.
func webCreated(subnet refs) res {
	r := refs{"vpc_security_group_ids": refTo("aws_security_group.web", "id")}
	for k, v := range subnet {
		r[k] = v
	}
	u := vals{"id": true, "public_ip": true, "private_ip": true, "vpc_security_group_ids": true}
	v := vals{"iam_instance_profile": "web", "tags": vals{"Name": "web-1"}}
	if _, ok := subnet["subnet_id"]; ok {
		u["subnet_id"] = true
	}
	return creates("aws_instance.web", v, u, r)
}

// subnetAssociation: a new VPC, its public subnets associated with the public route table
// by count.index, as a configuration that creates a subnet per zone usually writes it.
// web-1 is in the first.
func subnetAssociation() ambiguity {
	return ambiguity{name: "aws_route_table_association: subnet_id",
		known: func(t *testing.T) string {
			prior := []res{
				exists("aws_vpc.v", vals{"id": "vpc-0v", "cidr_block": "10.0.0.0/16"}),
				exists("aws_internet_gateway.gw", vals{"id": "igw-0gw", "vpc_id": "vpc-0v"}),
				exists("aws_route_table.public", vals{"id": "rtb-0pub", "vpc_id": "vpc-0v", "route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0gw"}}}),
				exists("aws_subnet.s[0]", vals{"id": "subnet-0s0", "vpc_id": "vpc-0v", "map_public_ip_on_launch": true}),
				exists("aws_subnet.s[1]", vals{"id": "subnet-0s1", "vpc_id": "vpc-0v", "map_public_ip_on_launch": true}),
			}
			planned := with(prior, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_route_table_association.a[%d]", i), vals{"subnet_id": fmt.Sprintf("subnet-0s%d", i), "route_table_id": "rtb-0pub"}, vals{"id": true}, nil)
			})...)
			planned = with(planned, webStack(nil)...)
			web := webCreated(nil)
			web.values["subnet_id"] = "subnet-0s0"
			return planOf(t, prior, with(planned, web))
		},
		ambiguous: func(t *testing.T) string {
			vpc := refs{"vpc_id": refTo("aws_vpc.v", "id")}
			planned := []res{
				creates("aws_vpc.v", vals{"cidr_block": "10.0.0.0/16"}, vals{"id": true, "default_route_table_id": true, "main_route_table_id": true}, nil),
				creates("aws_internet_gateway.gw", vals{}, vals{"id": true, "vpc_id": true}, vpc),
				creates("aws_route_table.public", vals{"route": []any{vals{"cidr_block": "0.0.0.0/0"}}}, vals{"id": true, "vpc_id": true, "route": []any{vals{"gateway_id": true}}},
					refs{"vpc_id": refTo("aws_vpc.v", "id"), "route": refTo("aws_internet_gateway.gw", "id")}),
			}
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_subnet.s[%d]", i), vals{"map_public_ip_on_launch": true}, vals{"id": true, "vpc_id": true}, vpc)
			})...)
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_route_table_association.a[%d]", i), vals{}, vals{"id": true, "subnet_id": true, "route_table_id": true},
					refs{"subnet_id": byCount("aws_subnet.s"), "route_table_id": refTo("aws_route_table.public", "id")})
			})...)
			planned = with(planned, webStack(vpc)...)
			return planOf(t, nil, with(planned, webCreated(refs{"subnet_id": refToIndex("aws_subnet.s", 0, "id")})))
		},
	}
}

// defaultRouteTable: a VPC's main table adopted by count.index, given a default route;
// web-1's subnet has no association of its own.
func defaultRouteTable() ambiguity {
	table := func(i int, id any) res {
		v := vals{"route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}}
		u := vals{"id": true, "vpc_id": true}
		var r refs
		if id != nil {
			v["default_route_table_id"] = id
		} else {
			u["default_route_table_id"] = true
			r = refs{"default_route_table_id": byCount("aws_vpc.v")}
		}
		return creates(fmt.Sprintf("aws_default_route_table.d[%d]", i), v, u, r)
	}
	return ambiguity{name: "aws_default_route_table: default_route_table_id",
		known: func(t *testing.T) string {
			prior := []res{
				exists("aws_vpc.v[0]", vals{"id": "vpc-0v0", "default_route_table_id": "rtb-0m0"}),
				exists("aws_vpc.v[1]", vals{"id": "vpc-0v1", "default_route_table_id": "rtb-0m1"}),
				exists("aws_subnet.web", vals{"id": "subnet-0a1", "vpc_id": "vpc-0v0", "map_public_ip_on_launch": true}),
			}
			web := webCreated(nil)
			web.values["subnet_id"] = "subnet-0a1"
			return planOf(t, prior, with(with(with(prior, table(0, "rtb-0m0"), table(1, "rtb-0m1")), webStack(nil)...), web))
		},
		ambiguous: func(t *testing.T) string {
			planned := pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_vpc.v[%d]", i), vals{"cidr_block": "10.0.0.0/16"}, vals{"id": true, "default_route_table_id": true}, nil)
			})
			planned = with(planned, table(0, nil), table(1, nil),
				creates("aws_subnet.web", vals{"map_public_ip_on_launch": true}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refToIndex("aws_vpc.v", 0, "id")}))
			planned = with(planned, webStack(nil)...)
			return planOf(t, nil, with(planned, webCreated(refs{"subnet_id": refTo("aws_subnet.web", "id")})))
		},
	}
}

// mainAssociation: each VPC's main table set by count.index; the first VPC's has a default
// route.
func mainAssociation() ambiguity {
	tableRoutes := func(i int) []any {
		if i == 0 {
			return []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}
		}
		return []any{}
	}
	assoc := func(i int, vpc, rt any) res {
		if vpc != nil {
			return creates(fmt.Sprintf("aws_main_route_table_association.m[%d]", i), vals{"vpc_id": vpc, "route_table_id": rt}, vals{"id": true}, nil)
		}
		return creates(fmt.Sprintf("aws_main_route_table_association.m[%d]", i), vals{}, vals{"id": true, "vpc_id": true, "route_table_id": true},
			refs{"vpc_id": byCount("aws_vpc.v"), "route_table_id": byCount("aws_route_table.t")})
	}
	return ambiguity{name: "aws_main_route_table_association",
		known: func(t *testing.T) string {
			prior := []res{
				exists("aws_vpc.v[0]", vals{"id": "vpc-0v0"}), exists("aws_vpc.v[1]", vals{"id": "vpc-0v1"}),
				exists("aws_route_table.t[0]", vals{"id": "rtb-0t0", "route": tableRoutes(0)}), exists("aws_route_table.t[1]", vals{"id": "rtb-0t1", "route": tableRoutes(1)}),
				exists("aws_subnet.web", vals{"id": "subnet-0a1", "vpc_id": "vpc-0v0", "map_public_ip_on_launch": true}),
			}
			web := webCreated(nil)
			web.values["subnet_id"] = "subnet-0a1"
			return planOf(t, prior, with(with(with(prior, assoc(0, "vpc-0v0", "rtb-0t0"), assoc(1, "vpc-0v1", "rtb-0t1")), webStack(nil)...), web))
		},
		ambiguous: func(t *testing.T) string {
			planned := pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_vpc.v[%d]", i), vals{"cidr_block": "10.0.0.0/16"}, vals{"id": true, "default_route_table_id": true}, nil)
			})
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_route_table.t[%d]", i), vals{"route": tableRoutes(i)}, vals{"id": true}, nil)
			})...)
			planned = with(planned, assoc(0, nil, nil), assoc(1, nil, nil),
				creates("aws_subnet.web", vals{"map_public_ip_on_launch": true}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refToIndex("aws_vpc.v", 0, "id")}))
			planned = with(planned, webStack(nil)...)
			return planOf(t, nil, with(planned, webCreated(refs{"subnet_id": refTo("aws_subnet.web", "id")})))
		},
	}
}

// aclAssociation: network ACLs by count.index - the first lets everything in - and an
// association per subnet by count.index; laid over the account, whose ACL lets in only
// 443.
func aclAssociation() ambiguity {
	acls := func() []res {
		entries := [][]any{{vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}}, {}}
		return pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_network_acl.n[%d]", i), vals{"ingress": entries[i], "egress": []any{}}, vals{"id": true}, nil)
		})
	}
	subnets := []string{"subnet-0live", "subnet-0other"}
	return ambiguity{name: "aws_network_acl_association (laid over the account)",
		known: func(t *testing.T) string {
			planned := with(with(adminRole(), acls()...), creates("aws_network_acl_association.a[0]", vals{"subnet_id": subnets[0]},
				vals{"id": true, "network_acl_id": true}, refs{"network_acl_id": refToIndex("aws_network_acl.n", 0, "id")}))
			return planOf(t, adminRole(), planned)
		},
		ambiguous: func(t *testing.T) string {
			planned := with(with(adminRole(), acls()...), pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_network_acl_association.a[%d]", i), vals{"subnet_id": subnets[i]},
					vals{"id": true, "network_acl_id": true}, refs{"network_acl_id": byCount("aws_network_acl.n")})
			})...)
			return planOf(t, adminRole(), planned)
		},
		live: func(t *testing.T) []byte { return sharedWeb(t, []any{perm(22, "0.0.0.0/0")}, true, 443) },
	}
}

// aclBase is web's group, role and profile, and a route table to the internet gateway:
// the cases below add the subnets, the ACLs over them, and web-1.
func aclBase() []res {
	return []res{
		exists("aws_route_table.main", vals{"id": "rtb-0a1", "route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}}),
		exists("aws_security_group.web", vals{"id": "sg-0a1", "name": "web", "ingress": []any{ingress(22, "0.0.0.0/0")}}),
		roleRes("aws_iam_role.web", "web", ec2Trust),
		exists("aws_iam_instance_profile.web", vals{"name": "web", "arn": "arn:aws:iam::" + account + ":instance-profile/web", "role": "web"}),
		adminAttach("aws_iam_role_policy_attachment.admin", "web"),
	}
}

// newSubnets are two public subnets the plan creates by count, each associated with the
// route table by its literal index.
func newSubnets() []res {
	out := pair(2, func(i int) res {
		return creates(fmt.Sprintf("aws_subnet.s[%d]", i), vals{"map_public_ip_on_launch": true}, vals{"id": true}, nil)
	})
	return append(out, pair(2, func(i int) res {
		return creates(fmt.Sprintf("aws_route_table_association.a[%d]", i), vals{"route_table_id": "rtb-0a1"}, vals{"id": true, "subnet_id": true},
			refs{"subnet_id": refToIndex("aws_subnet.s", i, "id")})
	})...)
}

// aclWeb is web-1, created in a subnet: one known, or one the plan creates (subnetRef).
func aclWeb(subnet string, subnetRef []string) res {
	v := vals{"vpc_security_group_ids": []any{"sg-0a1"}, "iam_instance_profile": "web", "tags": vals{"Name": "web-1"}}
	u := vals{"id": true, "public_ip": true, "private_ip": true}
	var r refs
	if subnetRef != nil {
		u["subnet_id"], r = true, refs{"subnet_id": subnetRef}
	} else {
		v["subnet_id"] = subnet
	}
	return creates("aws_instance.web", v, u, r)
}

// only443 is an ACL's ingress that lets in 443 alone, from the whole internet.
func only443() []any {
	return []any{vals{"rule_no": 100, "action": "allow", "protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}}
}

// aclSubnets: two network ACLs by count.index, each over the subnet of its index - the
// first lets everything in, the second only 443 - and web-1 in the first subnet.
func aclSubnets() ambiguity {
	entries := [][]any{
		{vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}},
		only443(),
	}
	return ambiguity{name: "aws_network_acl: subnet_ids",
		known: func(t *testing.T) string {
			prior := with(aclBase(), pair(2, func(i int) res {
				return exists(fmt.Sprintf("aws_subnet.s[%d]", i), vals{"id": fmt.Sprintf("subnet-0s%d", i), "map_public_ip_on_launch": true})
			})...)
			prior = with(prior, pair(2, func(i int) res {
				return exists(fmt.Sprintf("aws_route_table_association.a[%d]", i), vals{"id": fmt.Sprintf("a%d", i), "subnet_id": fmt.Sprintf("subnet-0s%d", i), "route_table_id": "rtb-0a1"})
			})...)
			planned := with(prior, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_network_acl.n[%d]", i), vals{"ingress": entries[i], "egress": []any{}, "subnet_ids": []any{fmt.Sprintf("subnet-0s%d", i)}},
					vals{"id": true}, refs{"subnet_ids": byCount("aws_subnet.s")})
			})...)
			return planOf(t, prior, with(planned, aclWeb("subnet-0s0", nil)))
		},
		ambiguous: func(t *testing.T) string {
			planned := with(with(aclBase(), newSubnets()...), pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_network_acl.n[%d]", i), vals{"ingress": entries[i], "egress": []any{}}, vals{"id": true, "subnet_ids": true},
					refs{"subnet_ids": byCount("aws_subnet.s")})
			})...)
			return planOf(t, aclBase(), with(planned, aclWeb("", refToIndex("aws_subnet.s", 0, "id"))))
		},
	}
}

// aclSlice: one ACL that lets in only 443, over the second of two subnets the plan
// creates, and web-1 in the first. Named by the literal index, the ACL is the second
// subnet's; as a slice of the subnets' splat, which is written as the whole resource, it
// reads as both subnets'.
func aclSlice() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		acl := creates("aws_network_acl.n", vals{"ingress": only443(), "egress": []any{}}, vals{"id": true, "subnet_ids": true},
			refs{"subnet_ids": refToIndex("aws_subnet.s", 1, "id")})
		if ambiguous {
			acl.refs = refs{"subnet_ids": {"aws_subnet.s"}}
		}
		planned := with(with(aclBase(), newSubnets()...), acl, aclWeb("", refToIndex("aws_subnet.s", 0, "id")))
		return planOf(t, aclBase(), planned)
	}
	return ambiguity{name: "aws_network_acl: subnet_ids (a slice)",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ---------------------------------------------------------------------------------------
// Load balancers and ECS.

const tgARN0 = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":targetgroup/tg-0/0aa"
const tgARN1 = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":targetgroup/tg-1/0bb"

var tgARNs = []string{tgARN0, tgARN1}

// lbEdge: web-1 (administrator, letting in 8080 from the VPC only) and an internet-facing
// load balancer in its subnet whose group is open on 80 and 81.
func lbEdge() []res {
	return with(webTier([]any{ingress(8080, "10.0.0.0/8")}, "igw-0a1", true),
		exists("aws_security_group.lb", vals{"id": "sg-0lb", "name": "edge", "ingress": []any{ingress(80, "0.0.0.0/0"), ingress(81, "0.0.0.0/0")}}),
		exists("aws_lb.edge", vals{"arn": edgeLB, "id": edgeLB, "name": "edge", "internal": false, "load_balancer_type": "application",
			"security_groups": []any{"sg-0lb"}, "subnets": []any{"subnet-0a1"}}))
}

func tgKnown(i int) res {
	return exists(fmt.Sprintf("aws_lb_target_group.tg[%d]", i), vals{"arn": tgARNs[i], "id": tgARNs[i], "name": fmt.Sprintf("tg-%d", i),
		"target_type": "instance", "protocol": "HTTP", "port": 8080})
}

func tgCreated(i int) res {
	return creates(fmt.Sprintf("aws_lb_target_group.tg[%d]", i), vals{"name": fmt.Sprintf("tg-%d", i), "target_type": "instance", "protocol": "HTTP", "port": 8080},
		vals{"arn": true, "id": true}, nil)
}

func listenerTo(addr string, port int, tg any, r refs) res {
	action := vals{"type": "forward"}
	u := vals{"arn": true, "id": true}
	if tg != nil {
		action["target_group_arn"] = tg
	} else {
		u["default_action"] = []any{vals{"target_group_arn": true}}
	}
	return creates(addr, vals{"load_balancer_arn": edgeLB, "port": port, "protocol": "HTTP", "default_action": []any{action}}, u, r)
}

// listenerForwardECS: listeners by count.index, each forwarding to the target group of its
// index; an ECS service registers its tasks, which hold the role web, in the first.
func listenerForwardECS() ambiguity {
	td := taskDef("aws_ecs_task_definition.app", "app", webRoleARN, nil)
	return ambiguity{name: "aws_lb_listener: forward target_group_arn (ECS targets)",
		known: func(t *testing.T) string {
			prior := with(lbEdge(), ipTG(tgKnown(0)), ipTG(tgKnown(1)))
			return planOf(t, prior, with(prior, td, service("aws_ecs_service.s", "api", "app", tgARN0, false, nil),
				listenerTo("aws_lb_listener.l[0]", 80, tgARN0, nil), listenerTo("aws_lb_listener.l[1]", 81, tgARN1, nil)))
		},
		ambiguous: func(t *testing.T) string {
			prior := lbEdge()
			l := func(i int) res {
				return listenerTo(fmt.Sprintf("aws_lb_listener.l[%d]", i), 80+i, nil, refs{"default_action": byCount("aws_lb_target_group.tg")})
			}
			return planOf(t, prior, with(prior, td, ipTG(tgCreated(0)), ipTG(tgCreated(1)),
				service("aws_ecs_service.s", "api", "app", true, false, refs{"load_balancer": refToIndex("aws_lb_target_group.tg", 0, "arn")}), l(0), l(1)))
		},
	}
}

func taskDef(addr, family string, role any, r refs) res {
	v := vals{"family": family}
	u := vals{"arn": true, "id": true, "revision": true}
	if role != nil {
		v["task_role_arn"] = role
	} else {
		u["task_role_arn"] = true
	}
	return creates(addr, v, u, r)
}

func service(addr, name string, td any, tg any, public bool, r refs) res {
	v := vals{"name": name, "cluster": "arn:aws:ecs:eu-north-1:" + account + ":cluster/main",
		"network_configuration": []any{vals{"subnets": []any{"subnet-0a1"}, "security_groups": []any{"sg-0a1"}, "assign_public_ip": public}}}
	u := vals{"id": true}
	if td != nil {
		v["task_definition"] = td
	} else {
		u["task_definition"] = true
	}
	switch tg := tg.(type) {
	case string:
		v["load_balancer"] = []any{vals{"target_group_arn": tg, "container_name": "app", "container_port": 8080}}
	case bool:
		v["load_balancer"] = []any{vals{"container_name": "app", "container_port": 8080}}
		u["load_balancer"] = []any{vals{"target_group_arn": true}}
	}
	return creates(addr, v, u, r)
}

const webRoleARN = "arn:aws:iam::" + account + ":role/web"

// taskRole: task definitions by count.index, each holding the role of its index; the first
// role is administrator. One service runs the first task definition, with a public
// address.
func taskRole() ambiguity {
	open := func() []res { return webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false) }
	svc := service("aws_ecs_service.s", "api", nil, nil, true, refs{"task_definition": refToIndex("aws_ecs_task_definition.t", 0, "arn")})
	return ambiguity{name: "aws_ecs_task_definition: task_role_arn",
		known: func(t *testing.T) string {
			prior := with(open(), roleRes("aws_iam_role.r[0]", "ops-0", ecsTrust), roleRes("aws_iam_role.r[1]", "ops-1", ecsTrust),
				adminAttach("aws_iam_role_policy_attachment.ops", "ops-0"))
			return planOf(t, prior, with(prior, taskDef("aws_ecs_task_definition.t[0]", "app-0", "arn:aws:iam::"+account+":role/ops-0", nil),
				taskDef("aws_ecs_task_definition.t[1]", "app-1", "arn:aws:iam::"+account+":role/ops-1", nil), svc))
		},
		ambiguous: func(t *testing.T) string {
			prior := open()
			planned := with(prior, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_iam_role.r[%d]", i), vals{"name_prefix": "ops-", "path": "/", "assume_role_policy": ecsTrust},
					vals{"name": true, "arn": true, "id": true, "unique_id": true}, nil)
			})...)
			planned = with(planned, creates("aws_iam_role_policy_attachment.ops", vals{"policy_arn": adminARN}, vals{"id": true, "role": true},
				refs{"role": refToIndex("aws_iam_role.r", 0, "name")}))
			planned = with(planned, pair(2, func(i int) res {
				return taskDef(fmt.Sprintf("aws_ecs_task_definition.t[%d]", i), fmt.Sprintf("app-%d", i), nil, refs{"task_role_arn": byCount("aws_iam_role.r")})
			})...)
			return planOf(t, prior, with(planned, svc))
		},
	}
}

// ipTG is a target group of ECS tasks, which register by address.
func ipTG(r res) res { r.values["target_type"] = "ip"; return r }

// serviceTargetGroup: services by count.index, each registered in the target group of its
// index; an internet-facing load balancer forwards to the first. Their tasks hold the role
// web.
func serviceTargetGroup() ambiguity {
	td := taskDef("aws_ecs_task_definition.app", "app", webRoleARN, nil)
	return ambiguity{name: "aws_ecs_service: load_balancer target_group_arn",
		known: func(t *testing.T) string {
			prior := with(lbEdge(), ipTG(tgKnown(0)), ipTG(tgKnown(1)))
			planned := with(prior, td, listenerTo("aws_lb_listener.l0", 80, tgARN0, nil))
			planned = with(planned, pair(2, func(i int) res {
				return service(fmt.Sprintf("aws_ecs_service.s[%d]", i), fmt.Sprintf("api-%d", i), "app", tgARNs[i], false, nil)
			})...)
			return planOf(t, prior, planned)
		},
		ambiguous: func(t *testing.T) string {
			prior := lbEdge()
			planned := with(prior, td, ipTG(tgCreated(0)), ipTG(tgCreated(1)),
				listenerTo("aws_lb_listener.l0", 80, nil, refs{"default_action": refToIndex("aws_lb_target_group.tg", 0, "arn")}))
			planned = with(planned, pair(2, func(i int) res {
				return service(fmt.Sprintf("aws_ecs_service.s[%d]", i), fmt.Sprintf("api-%d", i), "app", true, false, refs{"load_balancer": byCount("aws_lb_target_group.tg")})
			})...)
			return planOf(t, prior, planned)
		},
	}
}

// serviceTaskDefinition: services by count.index, each running the task definition of its
// index, with a public address; the first task definition holds the role web.
func serviceTaskDefinition() ambiguity {
	open := func() []res { return webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", true) }
	roles := []string{webRoleARN, "arn:aws:iam::" + account + ":role/batch"}
	return ambiguity{name: "aws_ecs_service: task_definition",
		known: func(t *testing.T) string {
			prior := open()
			planned := prior
			for i := 0; i < 2; i++ {
				arn := fmt.Sprintf("arn:aws:ecs:eu-north-1:%s:task-definition/app-%d:1", account, i)
				td := exists(fmt.Sprintf("aws_ecs_task_definition.t[%d]", i), vals{"family": fmt.Sprintf("app-%d", i), "task_role_arn": roles[i], "arn": arn})
				prior, planned = with(prior, td), with(planned, td)
			}
			planned = with(planned, pair(2, func(i int) res {
				return service(fmt.Sprintf("aws_ecs_service.s[%d]", i), fmt.Sprintf("api-%d", i), fmt.Sprintf("arn:aws:ecs:eu-north-1:%s:task-definition/app-%d:1", account, i), nil, true, nil)
			})...)
			return planOf(t, prior, planned)
		},
		ambiguous: func(t *testing.T) string {
			prior := open()
			planned := with(prior, pair(2, func(i int) res {
				return taskDef(fmt.Sprintf("aws_ecs_task_definition.t[%d]", i), fmt.Sprintf("app-%d", i), roles[i], nil)
			})...)
			planned = with(planned, pair(2, func(i int) res {
				return service(fmt.Sprintf("aws_ecs_service.s[%d]", i), fmt.Sprintf("api-%d", i), nil, nil, true, refs{"task_definition": byCount("aws_ecs_task_definition.t")})
			})...)
			return planOf(t, prior, planned)
		},
	}
}

// ---------------------------------------------------------------------------------------
// Lambda.

const fnTrustPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"*"}]}`

// functionURL: function URLs by count.index over functions the plan creates, written by
// the function's ARN; the permissions name each function. The role fn can make itself
// administrator.
func functionURL() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		role := roleRes("aws_iam_role.fn", "fn", lambdaTrust)
		grant := exists("aws_iam_role_policy.fn", vals{"name": "deploy", "role": "fn", "policy": fnTrustPolicy})
		prior := []res{role, grant}
		planned := with(prior, pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_lambda_function.f[%d]", i), vals{"function_name": fmt.Sprintf("orders-%d", i), "role": "arn:aws:iam::" + account + ":role/fn"},
				vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil)
		})...)
		planned = with(planned, pair(2, func(i int) res {
			if ambiguous {
				return creates(fmt.Sprintf("aws_lambda_function_url.u[%d]", i), vals{"authorization_type": "NONE"}, vals{"function_name": true, "function_url": true, "id": true},
					refs{"function_name": byCount("aws_lambda_function.f")})
			}
			return creates(fmt.Sprintf("aws_lambda_function_url.u[%d]", i), vals{"function_name": fmt.Sprintf("orders-%d", i), "authorization_type": "NONE"}, vals{"function_url": true, "id": true}, nil)
		})...)
		for i := 0; i < 2; i++ {
			for _, a := range []string{"lambda:InvokeFunctionUrl", "lambda:InvokeFunction"} {
				sid := strings.TrimPrefix(a, "lambda:")
				planned = with(planned, creates(fmt.Sprintf("aws_lambda_permission.%s[%d]", sid, i), vals{"function_name": fmt.Sprintf("orders-%d", i),
					"principal": "*", "action": a, "statement_id": sid, "function_url_auth_type": "NONE"}, vals{"id": true}, nil))
			}
		}
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_lambda_function_url: function_name",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ---------------------------------------------------------------------------------------
// API Gateway (REST).

const restID = "rest0api"

func ordersFn() []res {
	fnARN := "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	return with(adminRole(), exists("aws_lambda_function.orders", vals{"function_name": "orders", "arn": fnARN, "role": webRoleARN,
		"invoke_arn": "arn:aws:apigateway:eu-north-1:lambda:path/2015-03-31/functions/" + fnARN + "/invocations"}))
}

func ordersInvoke() string {
	return "arn:aws:apigateway:eu-north-1:lambda:path/2015-03-31/functions/arn:aws:lambda:eu-north-1:" + account + ":function:orders/invocations"
}

func restAPIRes() res {
	return exists("aws_api_gateway_rest_api.api", vals{"id": restID, "name": "orders-rest", "root_resource_id": "root0",
		"endpoint_configuration": []any{vals{"types": []any{"REGIONAL"}}}})
}

func restResource(i int, created bool) res {
	addr := fmt.Sprintf("aws_api_gateway_resource.r[%d]", i)
	if created {
		return creates(addr, vals{"rest_api_id": restID, "parent_id": "root0", "path_part": fmt.Sprintf("p%d", i)}, vals{"id": true, "path": true}, nil)
	}
	return exists(addr, vals{"id": fmt.Sprintf("res%d", i), "rest_api_id": restID, "parent_id": "root0", "path_part": fmt.Sprintf("p%d", i), "path": fmt.Sprintf("/p%d", i)})
}

func method(addr string, api, resource any, auth string, r refs) res {
	v := vals{"http_method": "GET", "authorization": auth, "api_key_required": false}
	u := vals{"id": true}
	for k, x := range map[string]any{"rest_api_id": api, "resource_id": resource} {
		if x != nil {
			v[k] = x
		} else {
			u[k] = true
		}
	}
	return creates(addr, v, u, r)
}

func integration(addr string, api, resource, uri any, r refs) res {
	v := vals{"http_method": "GET", "type": "AWS_PROXY", "integration_http_method": "POST"}
	u := vals{"id": true}
	for k, x := range map[string]any{"rest_api_id": api, "resource_id": resource, "uri": uri} {
		if x != nil {
			v[k] = x
		} else {
			u[k] = true
		}
	}
	return creates(addr, v, u, r)
}

func restStage(addr string, api any, r refs) res {
	v := vals{"stage_name": "prod", "deployment_id": "dep0"}
	u := vals{"id": true, "invoke_url": true}
	if api != nil {
		v["rest_api_id"] = api
	} else {
		u["rest_api_id"] = true
	}
	return creates(addr, v, u, r)
}

// restURI: integrations by count.index, each calling the function of its index, which the
// plan creates; the first function holds the role web.
func restURI() ambiguity {
	roles := []string{webRoleARN, "arn:aws:iam::" + account + ":role/batch"}
	build := func(t *testing.T, ambiguous bool) string {
		prior := with(adminRole(), restAPIRes(), restResource(0, false), restResource(1, false), exists("aws_api_gateway_stage.prod", vals{"rest_api_id": restID, "stage_name": "prod"}))
		planned := with(prior, pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_lambda_function.f[%d]", i), vals{"function_name": fmt.Sprintf("orders-%d", i), "role": roles[i]},
				vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil)
		})...)
		planned = with(planned, pair(2, func(i int) res {
			return method(fmt.Sprintf("aws_api_gateway_method.m[%d]", i), restID, fmt.Sprintf("res%d", i), "NONE", nil)
		})...)
		planned = with(planned, pair(2, func(i int) res {
			if ambiguous {
				return integration(fmt.Sprintf("aws_api_gateway_integration.g[%d]", i), restID, fmt.Sprintf("res%d", i), nil, refs{"uri": byCount("aws_lambda_function.f")})
			}
			return integration(fmt.Sprintf("aws_api_gateway_integration.g[%d]", i), restID, fmt.Sprintf("res%d", i), nil, refs{"uri": refToIndex("aws_lambda_function.f", i, "invoke_arn")})
		})...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_api_gateway_integration: uri",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// restMethodResource: two resources by count.index, a method on each - the first open, the
// second behind IAM - and an integration on each, all calling orders (role web).
func restMethodResource() ambiguity {
	auth := []string{"NONE", "AWS_IAM"}
	build := func(t *testing.T, ambiguous bool) string {
		prior := with(ordersFn(), restAPIRes(), exists("aws_api_gateway_stage.prod", vals{"rest_api_id": restID, "stage_name": "prod"}))
		planned := prior
		if ambiguous {
			planned = with(planned, restResource(0, true), restResource(1, true))
		} else {
			prior = with(prior, restResource(0, false), restResource(1, false))
			planned = with(planned, restResource(0, false), restResource(1, false))
		}
		planned = with(planned, pair(2, func(i int) res {
			if ambiguous {
				return method(fmt.Sprintf("aws_api_gateway_method.m[%d]", i), restID, nil, auth[i], refs{"resource_id": byCount("aws_api_gateway_resource.r")})
			}
			return method(fmt.Sprintf("aws_api_gateway_method.m[%d]", i), restID, fmt.Sprintf("res%d", i), auth[i], nil)
		})...)
		planned = with(planned, pair(2, func(i int) res {
			if ambiguous {
				return integration(fmt.Sprintf("aws_api_gateway_integration.g[%d]", i), restID, nil, ordersInvoke(), refs{"resource_id": byCount("aws_api_gateway_resource.r")})
			}
			return integration(fmt.Sprintf("aws_api_gateway_integration.g[%d]", i), restID, fmt.Sprintf("res%d", i), ordersInvoke(), nil)
		})...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_api_gateway_method: resource_id",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// restStageAPI: two APIs by count.index, the first with an open method calling orders; a
// stage on each by count.index.
func restStageAPI() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		prior := ordersFn()
		planned := prior
		apiID := []any{"rest0", "rest1"}
		if ambiguous {
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_api_gateway_rest_api.a[%d]", i), vals{"name": fmt.Sprintf("api-%d", i), "endpoint_configuration": []any{vals{"types": []any{"REGIONAL"}}}},
					vals{"id": true, "root_resource_id": true, "execution_arn": true}, nil)
			})...)
			planned = with(planned,
				method("aws_api_gateway_method.m", nil, nil, "NONE", refs{"rest_api_id": refToIndex("aws_api_gateway_rest_api.a", 0, "id"), "resource_id": refToIndex("aws_api_gateway_rest_api.a", 0, "root_resource_id")}),
				integration("aws_api_gateway_integration.g", nil, nil, ordersInvoke(), refs{"rest_api_id": refToIndex("aws_api_gateway_rest_api.a", 0, "id"), "resource_id": refToIndex("aws_api_gateway_rest_api.a", 0, "root_resource_id")}))
			planned = with(planned, pair(2, func(i int) res {
				return restStage(fmt.Sprintf("aws_api_gateway_stage.s[%d]", i), nil, refs{"rest_api_id": byCount("aws_api_gateway_rest_api.a")})
			})...)
			return planOf(t, prior, planned)
		}
		for i := 0; i < 2; i++ {
			a := exists(fmt.Sprintf("aws_api_gateway_rest_api.a[%d]", i), vals{"id": apiID[i], "name": fmt.Sprintf("api-%d", i), "root_resource_id": fmt.Sprintf("root%d", i),
				"endpoint_configuration": []any{vals{"types": []any{"REGIONAL"}}}})
			prior, planned = with(prior, a), with(planned, a)
		}
		planned = with(planned, method("aws_api_gateway_method.m", "rest0", "root0", "NONE", nil), integration("aws_api_gateway_integration.g", "rest0", "root0", ordersInvoke(), nil))
		planned = with(planned, pair(2, func(i int) res { return restStage(fmt.Sprintf("aws_api_gateway_stage.s[%d]", i), apiID[i], nil) })...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_api_gateway_stage: rest_api_id",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// restIntegrationKey: an open method on a resource the API has, and its integration
// written by count.index over two resources the plan creates - the integration is the
// first's.
func restIntegrationKey() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		prior := with(ordersFn(), restAPIRes(), exists("aws_api_gateway_stage.prod", vals{"rest_api_id": restID, "stage_name": "prod"}))
		planned := with(prior, restResource(0, false), restResource(1, false))
		prior = with(prior, restResource(0, false), restResource(1, false))
		planned = with(planned, method("aws_api_gateway_method.m", restID, "res0", "NONE", nil))
		if ambiguous {
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_api_gateway_resource.n[%d]", i), vals{"rest_api_id": restID, "parent_id": "root0", "path_part": fmt.Sprintf("n%d", i)}, vals{"id": true, "path": true}, nil)
			})...)
			planned = with(planned, method("aws_api_gateway_method.n", restID, nil, "NONE", refs{"resource_id": refToIndex("aws_api_gateway_resource.n", 0, "id")}))
			planned = with(planned, pair(2, func(i int) res {
				return integration(fmt.Sprintf("aws_api_gateway_integration.g[%d]", i), restID, nil, ordersInvoke(), refs{"resource_id": byCount("aws_api_gateway_resource.n")})
			})...)
			return planOf(t, prior, planned)
		}
		planned = with(planned, pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_api_gateway_resource.n[%d]", i), vals{"rest_api_id": restID, "parent_id": "root0", "path_part": fmt.Sprintf("n%d", i)}, vals{"id": true, "path": true}, nil)
		})...)
		planned = with(planned, method("aws_api_gateway_method.n", restID, nil, "NONE", refs{"resource_id": refToIndex("aws_api_gateway_resource.n", 0, "id")}))
		planned = with(planned, integration("aws_api_gateway_integration.g[0]", restID, nil, ordersInvoke(), refs{"resource_id": refToIndex("aws_api_gateway_resource.n", 0, "id")}))
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_api_gateway_integration: resource_id (method key)",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ---------------------------------------------------------------------------------------
// API Gateway (HTTP).

func fnPair(created bool) []res {
	roles := []string{webRoleARN, "arn:aws:iam::" + account + ":role/batch"}
	return pair(2, func(i int) res {
		addr := fmt.Sprintf("aws_lambda_function.f[%d]", i)
		if created {
			return creates(addr, vals{"function_name": fmt.Sprintf("orders-%d", i), "role": roles[i]}, vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil)
		}
		arn := fmt.Sprintf("arn:aws:lambda:eu-north-1:%s:function:orders-%d", account, i)
		return exists(addr, vals{"function_name": fmt.Sprintf("orders-%d", i), "role": roles[i], "arn": arn,
			"invoke_arn": "arn:aws:apigateway:eu-north-1:lambda:path/2015-03-31/functions/" + arn + "/invocations"})
	})
}

// quickCreate: quick-create HTTP APIs by count.index, each targeting the function of its
// index; the first holds the role web.
func quickCreate() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		prior := adminRole()
		planned := prior
		if ambiguous {
			planned = with(planned, fnPair(true)...)
		} else {
			prior = with(prior, fnPair(false)...)
			planned = with(planned, fnPair(false)...)
		}
		planned = with(planned, pair(2, func(i int) res {
			addr := fmt.Sprintf("aws_apigatewayv2_api.q[%d]", i)
			if ambiguous {
				return creates(addr, vals{"name": fmt.Sprintf("q-%d", i), "protocol_type": "HTTP"}, vals{"id": true, "target": true, "api_endpoint": true},
					refs{"target": byCount("aws_lambda_function.f")})
			}
			return creates(addr, vals{"name": fmt.Sprintf("q-%d", i), "protocol_type": "HTTP", "target": fmt.Sprintf("arn:aws:lambda:eu-north-1:%s:function:orders-%d", account, i)},
				vals{"id": true, "api_endpoint": true}, nil)
		})...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_apigatewayv2_api: target (quick create)",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

func v2Integration(addr string, api any, uri any, r refs) res {
	v := vals{"integration_type": "AWS_PROXY", "connection_type": "INTERNET", "payload_format_version": "2.0"}
	u := vals{"id": true}
	for k, x := range map[string]any{"api_id": api, "integration_uri": uri} {
		if x != nil {
			v[k] = x
		} else {
			u[k] = true
		}
	}
	return creates(addr, v, u, r)
}

func v2Route(addr string, api any, target any, r refs) res {
	v := vals{"route_key": "GET /orders", "authorization_type": "NONE"}
	u := vals{"id": true}
	for k, x := range map[string]any{"api_id": api, "target": target} {
		if x != nil {
			v[k] = x
		} else {
			u[k] = true
		}
	}
	return creates(addr, v, u, r)
}

func v2Stage(addr string, api any, r refs) res {
	v := vals{"name": "$default", "auto_deploy": true}
	u := vals{"id": true, "invoke_url": true}
	if api != nil {
		v["api_id"] = api
	} else {
		u["api_id"] = true
	}
	return creates(addr, v, u, r)
}

// httpAPIPart: two HTTP APIs by count.index, each with an integration, a route and a
// stage; the part given names its API by count.index, the others by a literal index. The
// first API's integration calls orders, whose role is web.
func httpAPIPart(part string) ambiguity {
	uri := []string{"arn:aws:lambda:eu-north-1:" + account + ":function:orders", "https://status.example.com"}
	build := func(t *testing.T, ambiguous bool) string {
		prior := ordersFn()
		planned := prior
		apiID := []string{"h0api", "h1api"}
		if ambiguous {
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_apigatewayv2_api.h[%d]", i), vals{"name": fmt.Sprintf("h-%d", i), "protocol_type": "HTTP"}, vals{"id": true, "api_endpoint": true}, nil)
			})...)
		} else {
			for i := 0; i < 2; i++ {
				a := exists(fmt.Sprintf("aws_apigatewayv2_api.h[%d]", i), vals{"id": apiID[i], "name": fmt.Sprintf("h-%d", i), "protocol_type": "HTTP"})
				prior, planned = with(prior, a), with(planned, a)
			}
		}
		apiOf := func(i int, ambiguousHere bool) (any, []string) {
			switch {
			case !ambiguous:
				return apiID[i], nil
			case ambiguousHere:
				return nil, byCount("aws_apigatewayv2_api.h")
			}
			return nil, refToIndex("aws_apigatewayv2_api.h", i, "id")
		}
		for i := 0; i < 2; i++ {
			api, ar := apiOf(i, part == "integration")
			var r refs
			if ar != nil {
				r = refs{"api_id": ar}
			}
			in := v2Integration(fmt.Sprintf("aws_apigatewayv2_integration.i[%d]", i), api, uri[i], r)
			if !ambiguous {
				in.values["id"] = fmt.Sprintf("integ%d", i)
				in.unknown = vals{}
			}
			planned = with(planned, in)
			api, ar = apiOf(i, false)
			r = nil
			if ar != nil {
				r = refs{"api_id": ar, "target": refToIndex("aws_apigatewayv2_integration.i", i, "id")}
			}
			var target any
			if !ambiguous {
				target = fmt.Sprintf("integrations/integ%d", i)
			}
			planned = with(planned, v2Route(fmt.Sprintf("aws_apigatewayv2_route.r[%d]", i), api, target, r))
			api, ar = apiOf(i, part == "stage")
			r = nil
			if ar != nil {
				r = refs{"api_id": ar}
			}
			planned = with(planned, v2Stage(fmt.Sprintf("aws_apigatewayv2_stage.s[%d]", i), api, r))
		}
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_apigatewayv2_" + part + ": api_id",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// httpIntegrationURI: an integration on an existing API by count.index, each calling the
// function of its index, which the plan creates; the first holds the role web.
func httpIntegrationURI() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		prior := with(adminRole(), exists("aws_apigatewayv2_api.http", vals{"id": "httpapi0", "name": "http-api", "protocol_type": "HTTP"}),
			exists("aws_apigatewayv2_stage.default", vals{"api_id": "httpapi0", "name": "$default", "auto_deploy": true}))
		planned := with(prior, fnPair(true)...)
		planned = with(planned, pair(2, func(i int) res {
			r := refs{"integration_uri": refToIndex("aws_lambda_function.f", i, "arn")}
			if ambiguous {
				r = refs{"integration_uri": byCount("aws_lambda_function.f")}
			}
			return v2Integration(fmt.Sprintf("aws_apigatewayv2_integration.i[%d]", i), "httpapi0", nil, r)
		})...)
		planned = with(planned, pair(2, func(i int) res {
			return v2Route(fmt.Sprintf("aws_apigatewayv2_route.r[%d]", i), "httpapi0", nil, refs{"target": refToIndex("aws_apigatewayv2_integration.i", i, "id")})
		})...)
		for i := range planned {
			if strings.HasPrefix(planned[i].addr, "aws_apigatewayv2_route.r[1]") {
				planned[i].values["route_key"] = "GET /status"
			}
		}
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_apigatewayv2_integration: integration_uri",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ---------------------------------------------------------------------------------------
// IAM: policies that deny, applied through a list.

const denyDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`

// managedPolicies: two roles by count.index, each holding the policy of its index - the
// first denies everything, the second is administrator - and web-1 holding the second
// role. Known, the policies exist and each role lists its own; created by the same plan,
// each role's list is written as the whole resource and count.index, and reads as both.
func managedPolicies() ambiguity {
	docs := []string{denyDoc, adminDoc}
	arn := func(i int) string { return fmt.Sprintf("arn:aws:iam::%s:policy/p-%d", account, i) }
	build := func(t *testing.T, ambiguous bool) string {
		prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
		if ambiguous {
			planned = with(planned, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_iam_policy.p[%d]", i), vals{"name": fmt.Sprintf("p-%d", i), "path": "/", "policy": docs[i]},
					vals{"arn": true, "id": true, "policy_id": true}, nil)
			})...)
		} else {
			policies := pair(2, func(i int) res {
				return exists(fmt.Sprintf("aws_iam_policy.p[%d]", i), vals{"name": fmt.Sprintf("p-%d", i), "path": "/", "policy": docs[i], "arn": arn(i), "id": arn(i)})
			})
			prior, planned = with(prior, policies...), with(planned, policies...)
		}
		planned = with(planned, pair(2, func(i int) res {
			v := vals{"name": fmt.Sprintf("ops-%d", i), "path": "/", "assume_role_policy": ec2Trust}
			u := vals{"arn": true, "id": true, "unique_id": true}
			if ambiguous {
				u["managed_policy_arns"] = true
			} else {
				v["managed_policy_arns"] = []any{arn(i)}
			}
			return creates(fmt.Sprintf("aws_iam_role.r[%d]", i), v, u, refs{"managed_policy_arns": byCount("aws_iam_policy.p")})
		})...)
		return planOf(t, prior, with(planned, creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/", "role": "ops-1"},
			vals{"arn": true, "id": true, "unique_id": true}, nil)))
	}
	return ambiguity{name: "aws_iam_role: managed_policy_arns",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// policyAttachmentRoles: a policy that denies everything, attached to the first of two
// administrator roles the plan creates, and web-1 holding the second. Named by the
// literal index, the deny is the first role's; as a slice of the roles' splat, which is
// written as the whole resource, it reads as both roles'.
func policyAttachmentRoles() ambiguity {
	denyARN := "arn:aws:iam::" + account + ":policy/deny"
	build := func(t *testing.T, ambiguous bool) string {
		prior := with(webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false),
			exists("aws_iam_policy.deny", vals{"name": "deny", "path": "/", "policy": denyDoc, "arn": denyARN, "id": denyARN}))
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
		planned = with(planned, pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_iam_role.r[%d]", i), vals{"name_prefix": "ops-", "path": "/", "assume_role_policy": ec2Trust,
				"managed_policy_arns": []any{adminARN}}, vals{"arn": true, "id": true, "unique_id": true, "name": true}, refs{"managed_policy_arns": {}})
		})...)
		r := refs{"roles": refToIndex("aws_iam_role.r", 0, "name")}
		if ambiguous {
			r = refs{"roles": {"aws_iam_role.r"}}
		}
		planned = with(planned, creates("aws_iam_policy_attachment.deny", vals{"name": "deny", "policy_arn": denyARN}, vals{"id": true, "roles": true}, r),
			creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/"}, vals{"arn": true, "id": true, "role": true, "unique_id": true},
				refs{"role": refToIndex("aws_iam_role.r", 1, "name")}))
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_iam_policy_attachment: roles",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ---------------------------------------------------------------------------------------
// IAM users (a seed only with SEED_IAM_USERS) and S3.

// userPolicy: users by count.index; an administrator policy - inline, or attached - on
// each user by count.index, written by the user's id.
func userPolicy(typ string) ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		var prior, planned []res
		for i := 0; i < 2; i++ {
			name := []string{"alice", "bob"}[i]
			if ambiguous {
				planned = with(planned, creates(fmt.Sprintf("aws_iam_user.u[%d]", i), vals{"name": name, "path": "/"}, vals{"arn": true, "id": true, "unique_id": true}, nil))
			} else {
				u := exists(fmt.Sprintf("aws_iam_user.u[%d]", i), vals{"name": name, "path": "/", "id": name, "arn": "arn:aws:iam::" + account + ":user/" + name})
				prior, planned = with(prior, u), with(planned, u)
			}
		}
		planned = with(planned, pair(2, func(i int) res {
			addr := fmt.Sprintf("%s.p[%d]", typ, i)
			v := vals{"policy_arn": adminARN}
			if typ == "aws_iam_user_policy" {
				v = vals{"name": "admin", "policy": adminDoc}
			}
			if ambiguous {
				return creates(addr, v, vals{"id": true, "user": true}, refs{"user": byCount("aws_iam_user.u")})
			}
			v["user"] = []string{"alice", "bob"}[i]
			return creates(addr, v, vals{"id": true}, nil)
		})...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: typ + ": user", seedUsers: true,
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// bucketACL: buckets by count.index, the first a crown jewel; a public-read ACL on each by
// count.index, written by the bucket's id.
func bucketACL() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		var prior, planned []res
		for i := 0; i < 2; i++ {
			name := fmt.Sprintf("acme-%d", i)
			tags := vals{}
			if i == 0 {
				tags["crown-jewel"] = "true"
			}
			if ambiguous {
				planned = with(planned, creates(fmt.Sprintf("aws_s3_bucket.b[%d]", i), vals{"bucket": name, "tags": tags}, vals{"arn": true, "id": true}, nil))
			} else {
				b := exists(fmt.Sprintf("aws_s3_bucket.b[%d]", i), vals{"bucket": name, "id": name, "arn": "arn:aws:s3:::" + name, "tags": tags})
				prior, planned = with(prior, b), with(planned, b)
			}
		}
		planned = with(planned, pair(2, func(i int) res {
			addr := fmt.Sprintf("aws_s3_bucket_acl.a[%d]", i)
			if ambiguous {
				return creates(addr, vals{"acl": "public-read"}, vals{"id": true, "bucket": true}, refs{"bucket": byCount("aws_s3_bucket.b")})
			}
			return creates(addr, vals{"acl": "public-read", "bucket": fmt.Sprintf("acme-%d", i)}, vals{"id": true}, nil)
		})...)
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_s3_bucket_acl: bucket",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// ingressCIDR: an ingress rule on web's group whose IPv4 range is known only after apply;
// the sibling aws_security_group_rule reader notes it.
func ingressCIDR() ambiguity {
	build := func(t *testing.T, ambiguous bool) string {
		prior := webTier(nil, "igw-0a1", true)
		v := vals{"from_port": 22, "to_port": 22, "ip_protocol": "tcp", "security_group_id": "sg-0a1"}
		u := vals{"id": true, "arn": true, "security_group_rule_id": true}
		var r refs
		if ambiguous {
			u["cidr_ipv4"] = true
			r = refs{"cidr_ipv4": refTo("aws_eip.office", "public_ip")}
		} else {
			v["cidr_ipv4"] = "0.0.0.0/0"
		}
		planned := with(prior, creates("aws_eip.office", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true}, nil),
			creates("aws_vpc_security_group_ingress_rule.ssh", v, u, r))
		return planOf(t, prior, planned)
	}
	return ambiguity{name: "aws_vpc_security_group_ingress_rule: cidr_ipv4 (consistency)",
		known:     func(t *testing.T) string { return build(t, false) },
		ambiguous: func(t *testing.T) string { return build(t, true) },
	}
}

// routeTargets: routes by count.index, each to the integration of its index; the first
// calls a status page, the second orders, whose role is web.
func routeTargets() ambiguity {
	uris := []string{"https://status.example.com", "arn:aws:lambda:eu-north-1:" + account + ":function:orders"}
	types := []string{"HTTP_PROXY", "AWS_PROXY"}
	keys := []string{"GET /status", "GET /orders"}
	api := with(ordersFn(), exists("aws_apigatewayv2_api.http", vals{"id": "httpapi0", "name": "http-api", "protocol_type": "HTTP"}),
		exists("aws_apigatewayv2_stage.default", vals{"api_id": "httpapi0", "name": "$default", "auto_deploy": true}))
	integration := func(i int) vals {
		return vals{"api_id": "httpapi0", "integration_type": types[i], "integration_uri": uris[i], "connection_type": "INTERNET"}
	}
	route := func(i int, target any, r refs) res {
		v, u := vals{"api_id": "httpapi0", "route_key": keys[i], "authorization_type": "NONE"}, vals{"id": true}
		if target != nil {
			v["target"] = target
		} else {
			u["target"] = true
		}
		return creates(fmt.Sprintf("aws_apigatewayv2_route.r[%d]", i), v, u, r)
	}
	return ambiguity{name: "aws_apigatewayv2_route: target",
		known: func(t *testing.T) string {
			prior := api
			for i := 0; i < 2; i++ {
				v := integration(i)
				v["id"] = fmt.Sprintf("integ%d", i)
				prior = with(prior, exists(fmt.Sprintf("aws_apigatewayv2_integration.i[%d]", i), v))
			}
			return planOf(t, prior, with(prior, pair(2, func(i int) res { return route(i, fmt.Sprintf("integrations/integ%d", i), nil) })...))
		},
		ambiguous: func(t *testing.T) string {
			planned := with(api, pair(2, func(i int) res {
				return creates(fmt.Sprintf("aws_apigatewayv2_integration.i[%d]", i), integration(i), vals{"id": true}, nil)
			})...)
			return planOf(t, api, with(planned, pair(2, func(i int) res {
				return route(i, nil, refs{"target": byCount("aws_apigatewayv2_integration.i")})
			})...))
		},
	}
}

// Each reader that needs one resource, given a reference to several, and each list a
// reader restricts with, given references that can name more than it will hold: with what
// they name settled the route is found, and named by count.index or a slice the plan is not
// called clean.
func TestAReferenceToOneOfSeveralInstancesLeavesTheVerdictUnknown(t *testing.T) {
	for _, c := range referenceCases() {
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
			if r := judge(c.known(t)); !has(routes(r), c.route) {
				t.Errorf("settled: routes = %v, incomplete %q; want %q", routes(r), r.Incomplete, c.route)
			}
			if r := judge(c.ambiguous(t)); len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, c.note) {
				t.Errorf("by count.index: routes = %v, incomplete %q; want no route and %q", routes(r), r.Incomplete, c.note)
			}
		})
	}
}

// referenceCases are the readers that need one resource and the lists they restrict with:
// each a plan whose references settle what they name, which has a route, and one whose
// references do not. TestAValueMadeUnknownNeverPasses starts from the settled ones.
func referenceCases() []settledCase {
	const web = "introduced: web-1 -> web -> account-admin (effective)"
	return []settledCase{
		{groupSource("aws_security_group_rule"), "introduced: web-1 -> app-1 -> app -> account-admin (effective)",
			"aws_security_group_rule.r[0]: the group it lets in is known only after apply"},
		{groupSource("aws_vpc_security_group_ingress_rule"), "introduced: web-1 -> app-1 -> app -> account-admin (effective)",
			"aws_vpc_security_group_ingress_rule.r[0]: the group it lets in is known only after apply"},
		{ingressCIDR(), web, "aws_vpc_security_group_ingress_rule.ssh: the addresses it admits are known only after apply"},
		{profileRole(), "introduced: web-1 -> ops-1 -> account-admin (effective)", "aws_iam_instance_profile.p[0]: the role it holds is known only after apply"},
		{instanceProfile(), "introduced: w-0 -> ops -> account-admin (effective)", "aws_instance.w[0]: its instance profile is known only after apply"},
		{elasticIP("aws_eip", "instance"), "introduced: w-0 -> web -> account-admin (effective)", "aws_eip.e[0]: the instance it addresses is known only after apply"},
		{elasticIP("aws_eip_association", "instance_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_eip_association.e[0]: the instance it addresses is known only after apply"},
		{elasticIP("aws_eip", "network_interface"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_eip.e[0]: the network interface it addresses is known only after apply"},
		{elasticIP("aws_eip_association", "network_interface_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_eip_association.e[0]: the network interface it addresses is known only after apply"},
		{interfaceAttachment("instance_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"},
		{interfaceAttachment("network_interface_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"},
		{inlineAttachment(), "introduced: w-0 -> web -> account-admin (effective)", "aws_network_interface.n[0]: the instance it is attached to is known only after apply"},
		{v6Attachment("instance_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"},
		{v6Attachment("network_interface_id"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply"},
		{v6InlineAttachment(), "introduced: w-0 -> web -> account-admin (effective)", "aws_network_interface.n[0]: the instance it is attached to is known only after apply"},
		{groupAttachment(), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_network_interface_sg_attachment.g[0]: the network interface it adds a security group to, or the group, is known only after apply"},
		{launchedWith("network_interface"), "introduced: w-0 -> web -> account-admin (effective)", "aws_instance.w[0]: its security groups are known only after apply"},
		{launchedWith("primary_network_interface"), "introduced: w-0 -> web -> account-admin (effective)",
			"aws_instance.w[0]: its security groups are known only after apply"},
		{routeTable(), web, "aws_route.d[0]: the route table it adds to is known only after apply"},
		{routeGateway(), web, "aws_route.d[0]: where it leads is known only after apply"},
		{inlineRoute(), web, "aws_route_table.rt[0]: where a route of it leads is known only after apply"},
		{subnetAssociation(), web, "aws_route_table_association.a[0]: the subnet it associates, or with which route table, is known only after apply"},
		{defaultRouteTable(), web, "aws_default_route_table.d[0]: the route table it adopts is known only after apply"},
		{mainAssociation(), web, "aws_main_route_table_association.m[0]: the VPC, or the route table it makes main, is known only after apply"},
		{aclAssociation(), web, "aws_network_acl_association.a[0]: the subnet it associates, or with which network ACL, is known only after apply"},
		{aclSubnets(), web, "aws_network_acl.n[1]: the subnets it applies to are known only after apply"},
		{aclSlice(), web, "aws_network_acl.n: the subnets it applies to are known only after apply"},
		{listenerForwardECS(), "introduced: edge -> api -> web -> account-admin (effective)",
			"aws_lb_listener.l[0]: a target group it forwards to is known only after apply"},
		{taskRole(), "introduced: api -> ops-0 -> account-admin (effective)", "aws_ecs_service.s: the role its tasks hold is known only after apply"},
		{serviceTargetGroup(), "introduced: edge -> api-0 -> web -> account-admin (effective)",
			"aws_ecs_service.s[0]: a target group it registers in is known only after apply"},
		{serviceTaskDefinition(), "introduced: api-0 -> web -> account-admin (effective)", "aws_ecs_service.s[0]: its task definition is known only after apply"},
		{functionURL(), "introduced: orders-0 -> fn -> account-admin (effective)", "aws_lambda_function_url.u[0]: the function it opens is known only after apply"},
		{restURI(), "introduced: orders-rest -> orders-0 -> web -> account-admin (effective)",
			"aws_api_gateway_integration.g[0]: what it calls is known only after apply"},
		{restMethodResource(), "introduced: orders-rest -> orders -> web -> account-admin (effective)",
			"aws_api_gateway_method.m[0]: the resource it is on is known only after apply"},
		{restIntegrationKey(), "introduced: orders-rest -> orders -> web -> account-admin (effective)",
			"aws_api_gateway_integration.g[0]: the method it integrates is known only after apply"},
		{restStageAPI(), "introduced: api-0 -> orders -> web -> account-admin (effective)",
			"aws_api_gateway_stage.s[0]: the API it deploys is known only after apply"},
		{routeTargets(), "introduced: http-api -> orders -> web -> account-admin (effective)",
			"aws_apigatewayv2_route.r[0]: the integration it routes to is known only after apply"},
		{quickCreate(), "introduced: q-0 -> orders-0 -> web -> account-admin (effective)",
			"aws_apigatewayv2_api.q[0]: what its default route calls is known only after apply"},
		{httpAPIPart("integration"), "introduced: h-0 -> orders -> web -> account-admin (effective)",
			"aws_apigatewayv2_integration.i[0]: the API it belongs to is known only after apply"},
		{httpIntegrationURI(), "introduced: http-api -> orders-0 -> web -> account-admin (effective)",
			"aws_apigatewayv2_integration.i[0]: what it calls is known only after apply"},
		{httpAPIPart("stage"), "introduced: h-0 -> orders -> web -> account-admin (effective)",
			"aws_apigatewayv2_stage.s[0]: the API it deploys is known only after apply"},
		{userPolicy("aws_iam_user_policy"), "introduced: alice -> account-admin (effective)",
			"aws_iam_user_policy.p[0]: the user it is written on is known only after apply"},
		{userPolicy("aws_iam_user_policy_attachment"), "introduced: alice -> account-admin (effective)",
			"aws_iam_user_policy_attachment.p[0]: what it attaches, or to which user, is known only after apply"},
		{managedPolicies(), "introduced: web-1 -> ops-1 -> account-admin (effective)", "aws_iam_role.r[0]: its managed policies are known only after apply"},
		{policyAttachmentRoles(), "introduced: web-1 -> planned:aws_iam_role.r[1] -> account-admin (effective)",
			"aws_iam_policy_attachment.deny: the roles or users it attaches to are known only after apply"},
		{bucketACL(), "introduced: acme-0", "aws_s3_bucket_acl.a[0]: the bucket it applies to is known only after apply"},
	}
}

// ---------------------------------------------------------------------------------------
// One instance by count.index: the reference names it, but not its attribute.

// oneInstance is a reference to target[0].attr as Terraform writes it, with the literal
// index or with count.index: then the resource alone and count.index, the attribute gone.
func oneInstance(target, attr string, byCountIndex bool) []string {
	if byCountIndex {
		return byCount(target)
	}
	return refToIndex(target, 0, attr)
}

// functionRole: a function and its role, one of each by count; the role is administrator
// and the function is open to anyone through its URL. The function holds the role's ARN.
func functionRole(t *testing.T, byCountIndex bool) string {
	planned := []res{
		creates("aws_iam_role.r[0]", vals{"name": "ops-0", "path": "/", "assume_role_policy": lambdaTrust}, vals{"arn": true, "id": true, "unique_id": true}, nil),
		creates("aws_iam_role_policy_attachment.ops", vals{"policy_arn": adminARN}, vals{"id": true, "role": true}, refs{"role": refToIndex("aws_iam_role.r", 0, "name")}),
		creates("aws_lambda_function.f[0]", vals{"function_name": "orders-0"}, vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true, "role": true},
			refs{"role": oneInstance("aws_iam_role.r", "arn", byCountIndex)}),
		creates("aws_lambda_function_url.u", vals{"function_name": "orders-0", "authorization_type": "NONE"}, vals{"function_url": true, "id": true}, nil),
	}
	for _, sid := range []string{"InvokeFunctionUrl", "InvokeFunction"} {
		planned = append(planned, creates("aws_lambda_permission."+sid, vals{"function_name": "orders-0", "principal": "*", "action": "lambda:" + sid,
			"statement_id": sid, "function_url_auth_type": "NONE"}, vals{"id": true}, nil))
	}
	return planOf(t, nil, planned)
}

// functionTarget: a function registered, by count, in a target group of functions that an
// internet-facing load balancer forwards to. The registration holds the function's ARN.
func functionTarget(t *testing.T, byCountIndex bool) string {
	prior := with(lbEdge(), exists("aws_lb_target_group.fn", vals{"arn": tgARN0, "id": tgARN0, "name": "tg-0", "target_type": "lambda"}))
	planned := with(prior,
		creates("aws_lambda_function.f[0]", vals{"function_name": "orders-0", "role": webRoleARN}, vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil),
		listenerTo("aws_lb_listener.l", 80, tgARN0, nil),
		creates("aws_lb_target_group_attachment.a[0]", vals{"target_group_arn": tgARN0}, vals{"id": true, "target_id": true},
			refs{"target_id": oneInstance("aws_lambda_function.f", "arn", byCountIndex)}))
	return planOf(t, prior, planned)
}

// newVPC is a VPC the plan creates by count, one of it.
func newVPC() res {
	return creates("aws_vpc.v[0]", vals{"cidr_block": "10.1.0.0/16"},
		vals{"id": true, "arn": true, "default_security_group_id": true, "main_route_table_id": true, "default_route_table_id": true, "default_network_acl_id": true}, nil)
}

// defaultGroupRule: web-1 joins the default group of a new VPC, and a rule by count opens
// SSH on it. The rule holds the VPC's default group, not the VPC.
func defaultGroupRule(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{}, "igw-0a1", true)
	planned := replace(prior, updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": nil}), vals{"vpc_security_group_ids": true},
		refs{"vpc_security_group_ids": refToIndex("aws_vpc.v", 0, "default_security_group_id")}))
	planned = with(planned, newVPC(), creates("aws_security_group_rule.ssh[0]", vals{"type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp",
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": nil, "self": false}, vals{"id": true, "security_group_id": true, "security_group_rule_id": true},
		refs{"security_group_id": oneInstance("aws_vpc.v", "default_security_group_id", byCountIndex)}))
	return planOf(t, prior, planned)
}

// defaultGroupMember: web-1 joins, by count, the default group of a new VPC, which a rule
// opens to SSH. The instance holds the default group, not the VPC.
func defaultGroupMember(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{}, "igw-0a1", true)
	planned := replace(prior, updates("aws_instance.web", webValues(vals{"vpc_security_group_ids": nil}), vals{"vpc_security_group_ids": true},
		refs{"vpc_security_group_ids": oneInstance("aws_vpc.v", "default_security_group_id", byCountIndex)}))
	planned = with(planned, newVPC(), creates("aws_security_group_rule.ssh", vals{"type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp",
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": nil, "self": false}, vals{"id": true, "security_group_id": true, "security_group_rule_id": true},
		refs{"security_group_id": refToIndex("aws_vpc.v", 0, "default_security_group_id")}))
	return planOf(t, prior, planned)
}

// newVPCSubnet moves web-1 into a public subnet of the new VPC, with no route table of its
// own: the VPC's main table routes it.
func newVPCSubnet(prior []res) []res {
	planned := replace(prior, updates("aws_instance.web", webValues(vals{"subnet_id": nil, "public_ip": nil}), vals{"subnet_id": true, "public_ip": true},
		refs{"subnet_id": refTo("aws_subnet.n", "id")}))
	return with(planned, newVPC(), creates("aws_subnet.n", vals{"cidr_block": "10.1.1.0/24", "map_public_ip_on_launch": true},
		vals{"id": true, "arn": true, "vpc_id": true}, refs{"vpc_id": refToIndex("aws_vpc.v", 0, "id")}))
}

// mainTableRoute: a route by count to the internet gateway, added to the main table of a
// new VPC that web-1 moves into. The route holds the VPC's main table, not the VPC.
func mainTableRoute(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "", true)
	planned := with(newVPCSubnet(prior), creates("aws_route.r[0]", vals{"destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"},
		vals{"id": true, "route_table_id": true}, refs{"route_table_id": oneInstance("aws_vpc.v", "main_route_table_id", byCountIndex)}))
	return planOf(t, prior, planned)
}

// defaultTable: the same main table adopted, by count, with a route to the internet
// gateway. The adoption holds the VPC's default table, not the VPC.
func defaultTable(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "", true)
	planned := with(newVPCSubnet(prior), creates("aws_default_route_table.d[0]", vals{"route": []any{vals{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0a1"}}},
		vals{"id": true, "default_route_table_id": true, "vpc_id": true}, refs{"default_route_table_id": oneInstance("aws_vpc.v", "default_route_table_id", byCountIndex)}))
	return planOf(t, prior, planned)
}

// accessEntry: an EKS access entry, by count, making cluster administrator a role web-1
// holds. The entry holds the role's ARN.
func accessEntry(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
	planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": nil}), vals{"iam_instance_profile": true},
		refs{"iam_instance_profile": refTo("aws_iam_instance_profile.dep", "name")}))
	planned = with(planned, creates("aws_iam_role.r[0]", vals{"name": "deployer", "path": "/", "assume_role_policy": ec2Trust}, vals{"arn": true, "id": true, "unique_id": true}, nil),
		creates("aws_iam_instance_profile.dep", vals{"name": "dep", "path": "/"}, vals{"arn": true, "id": true, "role": true, "unique_id": true},
			refs{"role": refToIndex("aws_iam_role.r", 0, "name")}),
		exists("aws_eks_cluster.prod", vals{"name": "prod", "arn": "arn:aws:eks:eu-north-1:" + account + ":cluster/prod", "id": "prod"}))
	pr := refs{"principal_arn": oneInstance("aws_iam_role.r", "arn", byCountIndex)}
	planned = with(planned, creates("aws_eks_access_entry.e[0]", vals{"cluster_name": "prod", "type": "STANDARD"}, vals{"id": true, "principal_arn": true, "access_entry_arn": true}, pr),
		creates("aws_eks_access_policy_association.a[0]", vals{"cluster_name": "prod", "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
			"access_scope": []any{vals{"type": "cluster"}}}, vals{"id": true, "principal_arn": true}, pr))
	return planOf(t, prior, planned)
}

// oneFunction is a function the plan creates by count, one of it, holding the role web.
func oneFunction() res {
	return creates("aws_lambda_function.f[0]", vals{"function_name": "orders-0", "role": webRoleARN},
		vals{"arn": true, "invoke_arn": true, "id": true, "qualified_arn": true}, nil)
}

// restIntegration: an open method of a REST API, integrated by count with a function the
// plan creates. The integration holds the function's invoke ARN.
func restIntegration(t *testing.T, byCountIndex bool) string {
	prior := with(adminRole(), restAPIRes(), restResource(0, false), exists("aws_api_gateway_stage.prod", vals{"rest_api_id": restID, "stage_name": "prod"}))
	planned := with(prior, oneFunction(), method("aws_api_gateway_method.m[0]", restID, "res0", "NONE", nil),
		integration("aws_api_gateway_integration.g[0]", restID, "res0", nil, refs{"uri": oneInstance("aws_lambda_function.f", "invoke_arn", byCountIndex)}))
	return planOf(t, prior, planned)
}

// httpIntegration: an open route of an HTTP API, integrated by count with a function the
// plan creates. The integration holds the function's ARN.
func httpIntegration(t *testing.T, byCountIndex bool) string {
	prior := with(adminRole(), exists("aws_apigatewayv2_api.http", vals{"id": "httpapi0", "name": "http-api", "protocol_type": "HTTP"}),
		exists("aws_apigatewayv2_stage.default", vals{"api_id": "httpapi0", "name": "$default", "auto_deploy": true}))
	planned := with(prior, oneFunction(),
		v2Integration("aws_apigatewayv2_integration.i[0]", "httpapi0", nil, refs{"integration_uri": oneInstance("aws_lambda_function.f", "arn", byCountIndex)}),
		v2Route("aws_apigatewayv2_route.r[0]", "httpapi0", nil, refs{"target": refToIndex("aws_apigatewayv2_integration.i", 0, "id")}))
	return planOf(t, prior, planned)
}

// quickCreated: a quick-create HTTP API, by count, targeting a function the plan creates.
// The API holds the function's ARN.
func quickCreated(t *testing.T, byCountIndex bool) string {
	planned := with(adminRole(), oneFunction(), creates("aws_apigatewayv2_api.q[0]", vals{"name": "q-0", "protocol_type": "HTTP"},
		vals{"id": true, "target": true, "api_endpoint": true}, refs{"target": oneInstance("aws_lambda_function.f", "arn", byCountIndex)}))
	return planOf(t, adminRole(), planned)
}

// taskRoleOf: a task definition, by count, holding an administrator role the plan creates,
// run by a service with a public address. The task definition holds the role's ARN.
func taskRoleOf(t *testing.T, byCountIndex bool) string {
	prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
	planned := with(prior, creates("aws_iam_role.r[0]", vals{"name": "ops-0", "path": "/", "assume_role_policy": ecsTrust}, vals{"arn": true, "id": true, "unique_id": true}, nil),
		creates("aws_iam_role_policy_attachment.ops", vals{"policy_arn": adminARN}, vals{"id": true, "role": true}, refs{"role": refToIndex("aws_iam_role.r", 0, "name")}),
		taskDef("aws_ecs_task_definition.t[0]", "app-0", nil, refs{"task_role_arn": oneInstance("aws_iam_role.r", "arn", byCountIndex)}),
		service("aws_ecs_service.s", "api", nil, nil, true, refs{"task_definition": refToIndex("aws_ecs_task_definition.t", 0, "arn")}))
	return planOf(t, prior, planned)
}

// groupOnOwnInterface: an instance, by count, in the closed group with an Elastic IP, and
// the open group added to its own interface. The attachment holds the interface's id; by
// count.index, it reads as the instance's, whose own interface it is.
func groupOnOwnInterface(t *testing.T, byCountIndex bool) string {
	prior := closedBase()
	instance := closedInstance(0, true)
	instance.unknown["primary_network_interface_id"] = true
	planned := with(prior, instance,
		creates("aws_eip.e", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "instance": true}, refs{"instance": refToIndex("aws_instance.w", 0, "id")}),
		creates("aws_network_interface_sg_attachment.g", vals{"security_group_id": "sg-0a1"}, vals{"id": true, "network_interface_id": true},
			refs{"network_interface_id": oneInstance("aws_instance.w", "primary_network_interface_id", byCountIndex)}))
	return planOf(t, prior, planned)
}

// A reference by count.index to the only instance of a resource names that instance, but
// not the attribute it reads: read as the resource's id, a function's role is the role's
// name and the route through the role is lost. Each case is planned with the literal index
// and by count.index, and both find the route.
func TestAReferenceByCountIndexToTheOnlyInstanceFindsTheRoute(t *testing.T) {
	const web = "introduced: web-1 -> web -> account-admin (effective)"
	for _, c := range []struct {
		name  string
		build func(t *testing.T, byCountIndex bool) string
		route string
	}{
		{"aws_lambda_function: role", functionRole, "introduced: orders-0 -> ops-0 -> account-admin (effective)"},
		{"aws_lb_target_group_attachment: target_id", functionTarget, "introduced: edge -> orders-0 -> web -> account-admin (effective)"},
		{"aws_security_group_rule: security_group_id", defaultGroupRule, web},
		{"aws_instance: vpc_security_group_ids", defaultGroupMember, web},
		{"aws_route: route_table_id", mainTableRoute, web},
		{"aws_default_route_table: default_route_table_id", defaultTable, web},
		{"aws_eks_access_entry: principal_arn", accessEntry, "introduced: web-1 -> deployer -> cluster-admin (effective, prod)"},
		{"aws_api_gateway_integration: uri", restIntegration, "introduced: orders-rest -> orders-0 -> web -> account-admin (effective)"},
		{"aws_apigatewayv2_integration: integration_uri", httpIntegration, "introduced: http-api -> orders-0 -> web -> account-admin (effective)"},
		{"aws_apigatewayv2_api: target (quick create)", quickCreated, "introduced: q-0 -> orders-0 -> web -> account-admin (effective)"},
		{"aws_ecs_task_definition: task_role_arn", taskRoleOf, "introduced: api -> ops-0 -> account-admin (effective)"},
		{"aws_network_interface_sg_attachment: network_interface_id", groupOnOwnInterface, "introduced: w-0 -> web -> account-admin (effective)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, byCountIndex := range []bool{false, true} {
				if r := verdict(t, c.build(t, byCountIndex)); !has(routes(r), c.route) || r.Incomplete != "" {
					t.Errorf("count.index %v: routes = %v, incomplete %q; want %q, nothing unknown", byCountIndex, routes(r), r.Incomplete, c.route)
				}
			}
		})
	}
}

// A list a reader restricts with is noted only where it could hide a route. A network ACL
// that lets the whole internet in on every port, or a policy that denies nothing, closes
// no route however many subnets or roles it is read to cover; and a list whose members the
// configuration names one at a time - [aws_subnet.a.id, aws_subnet.b.id] - holds what it
// says, so the restriction is applied where it is named, and a route it closes is closed.
func TestARestrictionIsNotedOnlyWhereItCouldHideARoute(t *testing.T) {
	const web = "introduced: web-1 -> web -> account-admin (effective)"
	letAllIn := []any{
		vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""},
		vals{"rule_no": 101, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "", "ipv6_cidr_block": "::/0"},
	}
	// An ACL over subnets the plan creates, web-1 in the first.
	acl := func(entries []any, subnets []string) func(t *testing.T) string {
		return func(t *testing.T) string {
			planned := with(with(aclBase(), newSubnets()...), creates("aws_network_acl.n", vals{"ingress": entries, "egress": []any{}},
				vals{"id": true, "subnet_ids": true}, refs{"subnet_ids": subnets}), aclWeb("", refToIndex("aws_subnet.s", 0, "id")))
			return planOf(t, aclBase(), planned)
		}
	}
	both := append(refToIndex("aws_subnet.s", 0, "id"), refToIndex("aws_subnet.s", 1, "id")...)
	// An administrator policy attached to roles the plan creates, read as both; web-1 holds
	// the second.
	allowAttached := func(t *testing.T) string {
		prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
		planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
		planned = with(planned, pair(2, func(i int) res {
			return creates(fmt.Sprintf("aws_iam_role.r[%d]", i), vals{"name_prefix": "ops-", "path": "/", "assume_role_policy": ec2Trust},
				vals{"arn": true, "id": true, "unique_id": true, "name": true}, nil)
		})...)
		planned = with(planned, creates("aws_iam_policy_attachment.admin", vals{"name": "admin", "policy_arn": adminARN}, vals{"id": true, "roles": true},
			refs{"roles": {"aws_iam_role.r"}}),
			creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/"}, vals{"arn": true, "id": true, "role": true, "unique_id": true},
				refs{"role": refToIndex("aws_iam_role.r", 1, "name")}))
		return planOf(t, prior, planned)
	}
	// A role web-1 holds, with the policies the plan creates that are named in its list.
	named := func(policies ...string) func(t *testing.T) string {
		return func(t *testing.T) string {
			prior := webTier([]any{ingress(22, "0.0.0.0/0")}, "igw-0a1", false)
			planned := replace(prior, updates("aws_instance.web", webValues(vals{"iam_instance_profile": "ops"}), vals{}, nil))
			planned = with(planned,
				creates("aws_iam_policy.deny", vals{"name": "deny", "path": "/", "policy": denyDoc}, vals{"arn": true, "id": true, "policy_id": true}, nil),
				creates("aws_iam_policy.admin", vals{"name": "admin", "path": "/", "policy": adminDoc}, vals{"arn": true, "id": true, "policy_id": true}, nil))
			var r []string
			for _, p := range policies {
				r = append(r, refTo("aws_iam_policy."+p, "arn")...)
			}
			planned = with(planned, creates("aws_iam_role.ops", vals{"name": "ops-0", "path": "/", "assume_role_policy": ec2Trust},
				vals{"arn": true, "id": true, "unique_id": true, "managed_policy_arns": true}, refs{"managed_policy_arns": r}),
				creates("aws_iam_instance_profile.ops", vals{"name": "ops", "path": "/", "role": "ops-0"}, vals{"arn": true, "id": true, "unique_id": true}, nil))
			return planOf(t, prior, planned)
		}
	}
	for _, c := range []struct {
		name  string
		plan  func(t *testing.T) string
		route string // "" for none
	}{
		{"an ACL that lets everything in, over a slice", acl(letAllIn, []string{"aws_subnet.s"}), web},
		{"an ACL over both subnets, named one at a time", acl(only443(), both), ""},
		{"an ACL over the second subnet, named", acl(only443(), refToIndex("aws_subnet.s", 1, "id")), web},
		{"an allow attached to a slice of roles", allowAttached, "introduced: web-1 -> planned:aws_iam_role.r[1] -> account-admin (effective)"},
		{"a deny and an allow, named one at a time", named("deny", "admin"), ""},
		{"an allow, named", named("admin"), "introduced: web-1 -> ops-0 -> account-admin (effective)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := verdict(t, c.plan(t))
			if got := routes(r); r.Incomplete != "" || (c.route == "" && len(got) != 0) || (c.route != "" && !has(got, c.route)) {
				t.Errorf("routes = %v, incomplete %q; want %q, nothing unknown", got, r.Incomplete, c.route)
			}
		})
	}
}

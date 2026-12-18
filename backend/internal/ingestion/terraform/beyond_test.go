package terraform_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
)

// noAdmin is closedBase without the attachment that gives role web administrator access.
func noAdmin() []res {
	return slices.DeleteFunc(closedBase(), func(r res) bool { return r.addr == "aws_iam_role_policy_attachment.admin" })
}

// A route the plan does not describe - through a network interface it does not describe -
// reaches an instance. Where the plan changes what lies beyond that instance, the route leads
// somewhere new though it is as it was, and it is noted again: what the instance's role may
// do, the profile it holds, a store it reaches now marked as one to keep. Where the plan
// changes nothing beyond it - a name - or the instance is outside the plan, it is not.
func TestARouteOutsideThePlanIsNotedWhereThePlanChangesWhatLiesBeyondIt(t *testing.T) {
	const again = "and the plan changes where a route through it leads"
	bound := func(inst string) res {
		return exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9",
			"network_interface": "eni-0123456789abcdef0", "instance": inst})
	}
	admin := creates("aws_iam_role_policy_attachment.admin", vals{"role": "web", "policy_arn": adminARN}, vals{"id": true}, nil)
	inline := creates("aws_iam_role_policy.all", vals{"role": "web",
		"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}, vals{"id": true}, nil)
	db := func(jewel bool) []res {
		tags := vals{"Name": "db"}
		if jewel {
			tags["crown-jewel"] = "true"
		}
		return []res{
			exists("aws_security_group.db", vals{"id": "sg-0db", "name": "db", "ingress": []any{vals{"from_port": 5432, "to_port": 5432,
				"protocol": "tcp", "cidr_blocks": []any{}, "ipv6_cidr_blocks": []any{}, "security_groups": []any{"sg-0c1"}, "self": false}}}),
			exists("aws_instance.db", vals{"id": "i-0db", "subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0db"},
				"private_ip": "10.0.1.99", "public_ip": "", "associate_public_ip_address": false, "tags": tags}),
		}
	}
	unprofiled := closedInstance(0, false)
	delete(unprofiled.values, "iam_instance_profile")
	given := closedInstance(0, false)
	given.actions = []string{"update"}
	renamed := closedInstance(0, false)
	renamed.values["tags"], renamed.actions = vals{"Name": "w-0-renamed"}, []string{"update"}

	withJewel := with(noAdmin(), closedInstance(0, false), bound("i-0w0"))
	for _, c := range []struct {
		name           string
		prior, planned []res
		noted          bool
	}{
		{"administrator access given to its role", with(noAdmin(), closedInstance(0, false), bound("i-0w0")),
			with(noAdmin(), closedInstance(0, false), bound("i-0w0"), admin), true},
		{"a policy written into its role", with(noAdmin(), closedInstance(0, false), bound("i-0w0")),
			with(noAdmin(), closedInstance(0, false), bound("i-0w0"), inline), true},
		{"a profile given to it", with(closedBase(), unprofiled, bound("i-0w0")),
			with(closedBase(), given, bound("i-0w0")), true},
		{"a store it reaches marked as one to keep", with(withJewel, db(false)...), with(withJewel, db(true)...), true},
		{"its name changed", with(closedBase(), closedInstance(0, false), bound("i-0w0")),
			with(closedBase(), renamed, bound("i-0w0")), false},
		{"an instance outside the plan", with(noAdmin(), closedInstance(0, false), bound("i-0123456789abcdef1")),
			with(noAdmin(), closedInstance(0, false), bound("i-0123456789abcdef1"), admin), false},
		{"nothing changed", with(closedBase(), closedInstance(0, false), bound("i-0w0")),
			with(closedBase(), closedInstance(0, false), bound("i-0w0")), false},
	} {
		r := verdict(t, planOf(t, c.prior, c.planned))
		if got := strings.Contains(r.Incomplete, "aws_eip.e: the network interface eni-0123456789abcdef0 it is bound to is outside the plan") &&
			strings.Contains(r.Incomplete, again); got != c.noted {
			t.Errorf("%s: routes %v, incomplete %q: noted %v, want %v", c.name, routes(r), r.Incomplete, got, c.noted)
		}
	}

	// Bound to an interface the plan does not describe and attached to no instance it reads
	// back, the address may be any running instance's: noted where the plan changes what lies
	// beyond one of them, not where it only creates one.
	loose := bound("")
	w1 := closedInstance(1, false)
	delete(w1.values, "iam_instance_profile")
	w1given := closedInstance(1, false)
	w1given.values["iam_instance_profile"], w1given.actions = "web", []string{"update"}
	if r := verdict(t, planOf(t, with(closedBase(), w1, loose), with(closedBase(), w1given, loose))); !strings.Contains(r.Incomplete, again) {
		t.Errorf("any running instance: routes %v, incomplete %q: want it noted again", routes(r), r.Incomplete)
	}
	created := closedInstance(2, true)
	created.values["iam_instance_profile"] = "web"
	if r := verdict(t, planOf(t, with(closedBase(), loose), with(closedBase(), loose, created))); r.Incomplete != "" {
		t.Errorf("an instance the plan creates: incomplete %q", r.Incomplete)
	}

	// Attached by the plan, through an interface it does not describe: the instance's own note.
	attached := exists("aws_network_interface_attachment.a", vals{"id": "eni-attach-0a", "network_interface_id": "eni-0123456789abcdef0",
		"instance_id": "i-0w0", "device_index": 1})
	prior := with(noAdmin(), closedInstance(0, false), attached, bound("i-0w0"))
	r := verdict(t, planOf(t, prior, with(prior, admin)))
	if !strings.Contains(r.Incomplete, "aws_instance.w[0]: its network interface eni-0123456789abcdef0, which an Elastic IP is bound to, is outside the plan") ||
		!strings.Contains(r.Incomplete, again) {
		t.Errorf("attached by the plan: routes %v, incomplete %q: want it noted again", routes(r), r.Incomplete)
	}
}

// An Elastic IP bound to an instance outside the plan - by its id, a variable or a data
// source - is that instance's address: where it leads is not the plan's to say. Bound to one
// of the plan's, it is judged; one bound before the plan, and left so, is not noted.
func TestAnElasticIPBoundToAnInstanceOutsideThePlanIsNoted(t *testing.T) {
	const outside = ": it binds an Elastic IP to the instance i-0123456789abcdef0, which is outside the plan"
	legacy := exists("data.aws_instance.legacy", vals{"id": "i-0123456789abcdef0", "instance_id": "i-0123456789abcdef0"})
	for _, c := range []struct {
		name, addr string
		more       []res
	}{
		{"an Elastic IP", "aws_eip.e", []res{creates("aws_eip.e", vals{"domain": "vpc", "instance": "i-0123456789abcdef0"}, vals{"id": true, "public_ip": true}, nil)}},
		{"an association", "aws_eip_association.a", []res{
			exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9"}),
			creates("aws_eip_association.a", vals{"allocation_id": "eipalloc-0e", "instance_id": "i-0123456789abcdef0"}, vals{"id": true}, nil)}},
		{"a data source", "aws_eip.e", []res{legacy, creates("aws_eip.e", vals{"domain": "vpc", "instance": "i-0123456789abcdef0"},
			vals{"id": true, "public_ip": true}, refs{"instance": refTo("data.aws_instance.legacy", "id")})}},
	} {
		prior := with(closedBase(), closedInstance(0, false))
		if c.more[0].actions == nil {
			prior = with(prior, c.more[0])
		}
		if r := verdict(t, planOf(t, prior, with(with(closedBase(), closedInstance(0, false)), c.more...))); !strings.Contains(r.Incomplete, c.addr+outside) {
			t.Errorf("%s: routes %v, incomplete %q: want it noted", c.name, routes(r), r.Incomplete)
		}
	}
	// Bound to an instance of the plan.
	own := creates("aws_eip.e", vals{"domain": "vpc", "instance": "i-0w0"}, vals{"id": true, "public_ip": true}, nil)
	if r := verdict(t, planOf(t, with(closedBase(), closedInstance(0, false)), with(closedBase(), closedInstance(0, false), own))); r.Incomplete != "" {
		t.Errorf("an instance of the plan: incomplete %q", r.Incomplete)
	}
	// Bound before the plan, and left so.
	kept := exists("aws_eip.e", vals{"id": "eipalloc-0e", "domain": "vpc", "public_ip": "203.0.113.9", "instance": "i-0123456789abcdef0"})
	prior := with(closedBase(), closedInstance(0, false), kept)
	if r := verdict(t, planOf(t, prior, prior)); r.Incomplete != "" {
		t.Errorf("left as it was: incomplete %q", r.Incomplete)
	}
}

// An interface the configuration manages is described by what the plan does to it: a data
// source for the same interface shows it as it was before the plan, and a group the plan
// opens on the interface is judged.
func TestAnInterfaceTheConfigurationManagesIsReadAsThePlanLeavesIt(t *testing.T) {
	const want = "introduced: w-0 -> web -> account-admin (effective)"
	attachment := []any{vals{"instance": "i-0w0", "device_index": 1, "attachment_id": "eni-attach-0"}}
	was := eipInterfaceIn("n", "sg-0c1", 0, false, attachment)
	opened := eipInterfaceIn("n", "sg-0a1", 0, false, attachment)
	opened.actions = []string{"update"}
	shown := exists("data.aws_network_interface.n", vals{"id": "eni-0n0", "subnet_id": "subnet-0a1", "security_groups": []any{"sg-0c1"},
		"attachment": []any{vals{"instance_id": "i-0w0", "device_index": 1}}, "association": []any{}})
	e := exists("aws_eip.e[0]", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0n0"})
	for _, ds := range [][]res{nil, {shown}} {
		prior := with(with(closedBase(), closedInstance(0, false), was, e), ds...)
		planned := with(with(closedBase(), closedInstance(0, false), opened, e), ds...)
		if r := verdict(t, planOf(t, prior, planned)); !has(routes(r), want) {
			t.Errorf("with %d data source(s): routes %v, incomplete %q: want %q", len(ds), routes(r), r.Incomplete, want)
		}
	}
}

// An association, or a group added to an interface apart from it, that names its interface
// through an attachment, by count.index or each.key, names the whole attachment, which reads
// as the attachment's id: it is the interface the attachment attaches.
func TestWhatNamesAnInterfaceThroughAnAttachmentIsThatInterfaces(t *testing.T) {
	const want = "introduced: w-0 -> web -> account-admin (effective)"
	attach := func(group string) []res {
		return []res{eipInterfaceIn("n", group, 0, true, nil), creates("aws_network_interface_attachment.a[0]", vals{"instance_id": "i-0w0", "device_index": 1},
			vals{"id": true, "network_interface_id": true}, refs{"network_interface_id": refTo("aws_network_interface.n[0]", "id")})}
	}
	for _, key := range []string{"count.index", "each.key"} {
		eip := creates("aws_eip.e", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true}, nil)
		assoc := creates("aws_eip_association.e[0]", vals{}, vals{"id": true, "allocation_id": true, "network_interface_id": true},
			refs{"allocation_id": refTo("aws_eip.e", "id"), "network_interface_id": {"aws_network_interface_attachment.a", key}})
		group := creates("aws_network_interface_sg_attachment.g[0]", vals{"security_group_id": "sg-0a1"}, vals{"id": true, "network_interface_id": true},
			refs{"network_interface_id": {"aws_network_interface_attachment.a", key}})
		prior := with(closedBase(), closedInstance(0, false))
		for _, c := range []struct {
			name string
			more []res
		}{
			{"an association", with(attach("sg-0a1"), eip, assoc)},
			{"a group", with(attach("sg-0c1"), eipOnInterface(0, nil), group)},
		} {
			if r := verdict(t, planOf(t, prior, with(prior, c.more...))); !has(routes(r), want) {
				t.Errorf("%s, by %s: routes %v, incomplete %q: want %q", c.name, key, routes(r), r.Incomplete, want)
			}
		}
	}
}

// An instance the plan changes in place keeps an address it has: the provider marks it
// known only after apply where the change stops the instance, and an Elastic IP bound to it,
// made outside the plan, stays bound. One the plan replaces does not keep it, and one that had
// none has none.
func TestAnInstanceChangedInPlaceKeepsItsAddress(t *testing.T) {
	const want = "introduced: w-0 -> web -> account-admin (effective)"
	instance := func(public string, given bool, actions ...string) res {
		r := eipInstance(0, false)
		r.values["public_ip"] = public
		if !given {
			delete(r.values, "iam_instance_profile")
		}
		if actions != nil {
			r.actions = actions
			delete(r.values, "public_ip")
			r.unknown = vals{"public_ip": true}
			if slices.Contains(actions, "create") {
				r.unknown["id"], r.unknown["private_ip"], r.unknown["primary_network_interface_id"] = true, true, true
				delete(r.values, "id")
				delete(r.values, "private_ip")
				delete(r.values, "primary_network_interface_id")
			}
		}
		return r
	}
	for _, c := range []struct {
		name           string
		prior, planned res
		blocked        bool
	}{
		{"changed in place", instance("203.0.113.30", false), instance("", true, "update"), true},
		{"replaced", instance("203.0.113.30", false), instance("", true, "create", "delete"), false},
		{"with no address", instance("", false), instance("", true, "update"), false},
	} {
		r := verdict(t, planOf(t, with(eipBase(), c.prior), with(eipBase(), c.planned)))
		if got := has(routes(r), want); got != c.blocked {
			t.Errorf("%s: routes %v, incomplete %q: route %v, want %v", c.name, routes(r), r.Incomplete, got, c.blocked)
		}
	}
}

// An interface the plan describes that gives no address, attached to an instance outside the
// plan, is a way into that instance from the plan's own: noted where it is attached, or where
// its groups change - not where only its tags do. One that gives an address is noted once,
// with the address.
func TestAnInterfaceOfThePlanAttachedToAnInstanceOutsideItIsNoted(t *testing.T) {
	const outside = "aws_network_interface.c[0]: it is attached to the instance i-0123456789abcdef0, which is outside the plan, so what reaches that instance through it is not known"
	held := []any{vals{"instance": "i-0123456789abcdef0", "device_index": 1, "attachment_id": "eni-attach-0"}}
	closed := eipInterfaceIn("c", "sg-0c1", 0, false, held)
	opened := eipInterfaceIn("c", "sg-0a1", 0, false, held)
	opened.actions = []string{"update"}
	tagged := eipInterfaceIn("c", "sg-0c1", 0, false, held)
	tagged.values["tags"], tagged.actions = vals{"rev": "2"}, []string{"update"}
	free := eipInterfaceIn("c", "sg-0c1", 0, false, nil)
	attach := creates("aws_network_interface_attachment.legacy", vals{"instance_id": "i-0123456789abcdef0", "network_interface_id": "eni-0c0", "device_index": 1},
		vals{"id": true}, nil)
	created := eipInterfaceIn("c", "sg-0c1", 0, true, held)
	bound := creates("aws_eip.c", vals{"domain": "vpc"}, vals{"id": true, "public_ip": true, "network_interface": true},
		refs{"network_interface": refToIndex("aws_network_interface.c", 0, "id")})
	r := verdict(t, planOf(t, closedBase(), with(closedBase(), created, bound)))
	if !strings.Contains(r.Incomplete, "aws_eip.c: the network interface ") ||
		!strings.Contains(r.Incomplete, " it is bound to is attached to the instance i-0123456789abcdef0") || strings.Contains(r.Incomplete, outside) {
		t.Errorf("with an Elastic IP: incomplete %q: want the address noted, and the interface not again", r.Incomplete)
	}
	for _, c := range []struct {
		name           string
		prior, planned []res
		noted          bool
	}{
		{"its groups opened", with(closedBase(), closed), with(closedBase(), opened), true},
		{"attached by the plan", with(closedBase(), free), with(closedBase(), free, attach), true},
		{"its tags changed", with(closedBase(), closed), with(closedBase(), tagged), false},
		{"left as it was", with(closedBase(), closed), with(closedBase(), closed), false},
	} {
		r := verdict(t, planOf(t, c.prior, c.planned))
		if got := strings.Contains(r.Incomplete, outside); got != c.noted {
			t.Errorf("%s: routes %v, incomplete %q: noted %v, want %v", c.name, routes(r), r.Incomplete, got, c.noted)
		}
	}
}

// An interface the plan manages that gives an address - an Elastic IP, an IPv6 address - and
// that it attaches to no instance may be attached to one outside it: where the address leads,
// if anywhere, is not the plan's to say. Attached to one of the plan's, or giving no address,
// it is not noted; nor is one left as it was, whatever the plan changes elsewhere: attached
// to nothing, nothing lies beyond it.
func TestAnInterfaceWithAnAddressAttachedToNoInstanceIsNoted(t *testing.T) {
	const alone = ": it has a public or IPv6 address and the plan attaches it to no instance"
	attach := creates("aws_network_interface_attachment.a", vals{"instance_id": "i-0w0", "network_interface_id": "eni-0n0", "device_index": 1},
		vals{"id": true}, nil)
	for _, c := range []struct {
		name           string
		prior, planned []res
		noted          bool
	}{
		{"an Elastic IP", closedBase(), with(closedBase(), eipInterface(0, true, nil), eipOnInterface(0, nil)), true},
		{"an IPv6 address", v6Base(), with(v6Base(), v6Interface(0, true, nil)), true},
		{"no address", closedBase(), with(closedBase(), eipInterface(0, true, nil)), false},
		{"attached to an instance of the plan", with(closedBase(), closedInstance(0, false), eipInterface(0, false, nil)),
			with(closedBase(), closedInstance(0, false), eipInterface(0, false, nil), eipOnInterface(0, "eni-0n0"), attach), false},
		{"left as it was", with(noAdmin(), closedInstance(0, false), eipInterface(0, false, nil),
			exists("aws_eip.e[0]", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0n0"})),
			with(closedBase(), closedInstance(0, false), eipInterface(0, false, nil),
				exists("aws_eip.e[0]", vals{"id": "eipalloc-0e0", "domain": "vpc", "public_ip": "198.51.100.20", "network_interface": "eni-0n0"})), false},
	} {
		r := verdict(t, planOf(t, c.prior, c.planned))
		if got := strings.Contains(r.Incomplete, "aws_network_interface.n[0]"+alone); got != c.noted {
			t.Errorf("%s: routes %v, incomplete %q: noted %v, want %v", c.name, routes(r), r.Incomplete, got, c.noted)
		}
	}
	// One that an attachment the plan does not settle may attach - one of two, by count.index -
	// is noted with the attachment, not as attached to nothing.
	loose := creates("aws_network_interface_attachment.a[0]", vals{"instance_id": "i-0w0", "device_index": 1}, vals{"id": true, "network_interface_id": true},
		refs{"network_interface_id": {"aws_network_interface.n", "count.index"}})
	prior := with(closedBase(), closedInstance(0, false))
	r := verdict(t, planOf(t, prior, with(prior, eipInterface(0, true, nil), eipOnInterface(0, nil), eipInterface(1, true, nil), eipOnInterface(1, nil), loose)))
	if !strings.Contains(r.Incomplete, "aws_network_interface_attachment.a[0]: the network interface it attaches, or the instance, is known only after apply") ||
		strings.Contains(r.Incomplete, alone) {
		t.Errorf("attached by an attachment the plan does not settle: incomplete %q: want the attachment noted, and no interface as attached to nothing", r.Incomplete)
	}
}

// A live read settles what the account holds and the plan does not describe - a group, a
// subnet, a route table, a network ACL, a load balancer, a target group, an API, the rules of
// a group or the task definition a resource of the plan uses - and not a network interface
// the plan does not describe, or an instance outside it: the advice on an unknown verdict
// goes by which. Each note outside names its kind first, as outside writes them (whyAs), and
// the notes on interfaces are told apart from them.
func TestALiveReadSettlesWhatTheAccountHolds(t *testing.T) {
	for _, note := range []string{
		"security group sg-0a1 is opened to the internet on tcp/22, and what the plan does not describe - an instance, a load balancer - may use it",
		"route table rtb-0a1 is given a route to the internet, and subnets the plan does not describe may use it",
		"subnet subnet-0a1 is routed to the internet, and instances the plan does not describe may be in it",
		"network ACL acl-0a1 lets in more from the internet (tcp/22), and subnets the plan does not describe may use it",
		"load balancer web gets a listener or a target group, and the plan does not describe its scheme, subnets or security groups",
		"target group arn:aws:elasticloadbalancing:eu-north-1:111122223333:targetgroup/web/1 gains target i-0w0, and the load balancer that forwards to it is not in the plan",
		"API a1b2c3 gets a route that asks for nothing (GET /x), and the plan does not describe its stages or resource policy",
		"aws_instance.w[0]: its security group sg-0x has rules the configuration does not hold",
		"ECS service web: its security group sg-0x has rules the configuration does not hold",
		"aws_ecs_service.web: its task definition web is outside the plan, so the role its tasks hold is not known",
	} {
		if !terraform.LiveReadSettles(note) {
			t.Errorf("a live read settles %q", note)
		}
	}
	// The notes on interfaces, as the gate writes them on plans that bring each.
	var notes []string
	for _, plan := range []string{
		planOf(t, with(closedBase(), closedInstance(0, false)), with(closedBase(), closedInstance(0, false),
			creates("aws_eip.e", vals{"domain": "vpc", "instance": "i-0123456789abcdef0"}, vals{"id": true, "public_ip": true}, nil))),
		planOf(t, closedBase(), with(closedBase(), eipInterface(0, true, nil), eipOnInterface(0, nil))),
		planOf(t, closedBase(), with(closedBase(), creates("aws_eip.e", vals{"domain": "vpc", "network_interface": "eni-0123456789abcdef0"},
			vals{"id": true, "public_ip": true}, nil))),
	} {
		notes = append(notes, outsideNotes(t, plan)...)
	}
	if len(notes) < 3 {
		t.Fatalf("only %d note(s) on interfaces: %q", len(notes), notes)
	}
	for _, note := range notes {
		if terraform.LiveReadSettles(note) {
			t.Errorf("a live read does not settle %q", note)
		}
	}

	// Every note outside names first a kind a live read settles: what the reader writes with
	// whyAs, a kind given as a constant, is held to LiveReadSettles.
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "live.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	kinds := 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "whyAs" || len(call.Args) == 0 {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			t.Errorf("%s: whyAs names a kind that is not a constant", fset.Position(call.Pos()))
			return true
		}
		kind, _ := strconv.Unquote(lit.Value)
		kinds++
		if !terraform.LiveReadSettles(kind + " x is y") {
			t.Errorf("%s: whyAs names %q, which LiveReadSettles does not know", fset.Position(call.Pos()), kind)
		}
		return true
	})
	if kinds < 6 {
		t.Errorf("only %d kind(s) found: the test no longer finds whyAs", kinds)
	}
}

// outsideNotes are the notes outside the plan the gate reads off a plan.
func outsideNotes(t *testing.T, plan string) []string {
	t.Helper()
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee"})
	if err != nil {
		t.Fatal(err)
	}
	return ch.Outside
}

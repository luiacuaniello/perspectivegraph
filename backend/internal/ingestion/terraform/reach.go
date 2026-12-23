package terraform

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// What a state does not hold of the network in front of an asset - the rules of a security
// group, the routes of a route table, the rules of a network ACL, what a prefix list holds,
// the listeners of a load balancer - lets the internet in or does not, and which of them do
// is not known. Each way of filling them in is a world, and the plan opens the asset if in
// one of them the internet gets to it after the plan and did not before: an instance moved
// from a group nobody describes to an open one, in a subnet whose routes nobody describes
// either, was open only if both were, and is if the second is. Where in every world it was
// as open before, the plan opens nothing.

// world is what is taken for open of what a state names and does not hold: at most one
// thing of each kind, which is all that one way in goes through. Empty, each is as the
// state holds it.
type world struct {
	group string // a security group and the addresses it lets in (anyV4, anyV6), or a prefix list
	table string // a route table and the addresses it routes there (anyV4, or both), or elsewhereTable and them of a subnet associated with another
	acl   string // a network ACL, or it and firstEntry, or anyV4 where it lets in nothing else
	front string // a load balancer, or its listeners (anyListener)
}

const (
	anyV4          = "\x00v4"
	anyV6          = "\x00v6"
	both           = "\x00"
	elsewhereTable = "main\x00"
	anyListener    = "listeners"
	// firstEntry says that what lets the internet in comes before the entries the state holds
	// of an ACL, not after: what one of those denies gets in too.
	firstEntry = "\x00first"
)

// least are the worlds that take for open nothing they could do without.
func least(worlds map[world]bool) []world {
	var out []world
	for w := range worlds {
		needed := true
		for some := 1; some < 1<<4; some++ {
			x := w
			for i, thing := range []*string{&x.group, &x.table, &x.acl, &x.front} {
				if some&(1<<i) != 0 {
					*thing = ""
				}
			}
			needed = needed && (x == w || !worlds[x])
		}
		if needed {
			out = append(out, w)
		}
	}
	return out
}

// way is one way in to an asset: a subnet it is in, and the groups in front of it there. put
// adds to a view, under an id of its own, an asset with that way in alone, through a subnet
// and groups given, and gives its node.
type way struct {
	subnet string
	groups []string
	put    func(v *netBundle, id, subnet string, groups []string, front string) string
}

// front is an asset the internet may get to by the network.
type front struct {
	node string
	ways []way
	// arn, name and silent are a load balancer's: silent, the state holds no listener of it.
	arn, name string
	silent    bool
}

// question is whether, and on which ports, the internet gets to an asset in a world.
type question struct {
	front
	world
}

// unheld is what one state names of the network and does not hold in full.
type unheld struct {
	d                               *doubts
	groups, tables, acls, balancers map[string]bool
	// lists are the prefix lists each group lets in whose addresses the state does not hold.
	lists map[string]map[string]ingestion.PortSet
	// tableOf and aclOf are what each subnet uses, as the state reads it.
	tableOf, aclOf map[string]string
	told           map[string]bool
	fronts         map[string]front
	order          []string
	// net is what a question is asked of: the state's groups, tables, ACLs and subnets, and
	// beside each it does not hold one that is open, by an id of its own.
	net netBundle
}

// unheld reads what a state does not hold in full; before is the network the plan starts
// from, where the state is the one it leads to.
func (d *doubts) unheld(before netBundle) *unheld {
	v := d.b.view
	u := &unheld{d: d, groups: map[string]bool{}, tables: map[string]bool{}, acls: map[string]bool{}, balancers: map[string]bool{},
		lists: map[string]map[string]ingestion.PortSet{}, tableOf: map[string]string{}, aclOf: map[string]string{}, told: v.told(), fronts: map[string]front{}}
	note := func(loose map[string]bool, ids ...string) {
		for _, id := range ids {
			if id != "" && !d.whole(id) {
				loose[id] = true
			}
		}
	}
	for _, sn := range v.Subnets {
		u.tableOf[sn.SubnetID], u.aclOf[sn.SubnetID] = sn.RouteTableID, sn.NetworkACLID
		note(u.tables, sn.RouteTableID)
		note(u.acls, sn.NetworkACLID)
	}
	for g, a := range admitted(v) {
		if len(a.lists) > 0 {
			u.lists[g] = a.lists
		}
	}
	for _, f := range d.fronts() {
		u.fronts[f.node] = f
		u.order = append(u.order, f.node)
		note(u.balancers, f.arn)
		for _, w := range f.ways {
			note(u.groups, w.groups...)
		}
	}

	u.net = netBundle{Subnets: slices.Clip(v.Subnets)}
	for _, g := range v.SecurityGroups {
		held := sgRecord{GroupID: g.GroupID, IpPermissions: slices.Clone(g.IpPermissions)}
		for i := range held.IpPermissions {
			held.IpPermissions[i].UserIdGroupPairs = nil // what gets in from other groups is no question here
		}
		u.net.SecurityGroups = append(u.net.SecurityGroups, held)
		for _, l := range slices.Sorted(maps.Keys(u.lists[g.GroupID])) {
			open := sgRecord{GroupID: g.GroupID + "\x00" + l}
			for _, perm := range g.IpPermissions {
				if slices.ContainsFunc(perm.PrefixListIds, func(x prefixListRef) bool { return x.PrefixListID == l }) {
					open.IpPermissions = append(open.IpPermissions, ipPermission{IpProtocol: perm.IpProtocol, FromPort: perm.FromPort, ToPort: perm.ToPort,
						IpRanges: anywhere.IpRanges, Ipv6Ranges: anywhere.Ipv6Ranges})
				}
			}
			u.net.SecurityGroups = append(u.net.SecurityGroups, open)
		}
	}
	for g := range u.groups {
		u.net.SecurityGroups = append(u.net.SecurityGroups,
			sgRecord{GroupID: g + anyV4, IpPermissions: []ipPermission{{IpProtocol: "-1", IpRanges: anywhere.IpRanges}}},
			sgRecord{GroupID: g + anyV6, IpPermissions: []ipPermission{{IpProtocol: "-1", Ipv6Ranges: anywhere.Ipv6Ranges}}})
	}
	routes, had, entries := map[string][]route{}, map[string][]route{}, map[string][]naclEntry{}
	for _, t := range v.RouteTables {
		routes[t.RouteTableID] = t.Routes
	}
	for _, t := range before.RouteTables {
		had[t.RouteTableID] = t.Routes
	}
	for _, a := range v.NetworkACLs {
		entries[a.NetworkACLID] = a.Entries
	}
	u.net.RouteTables, u.net.NetworkACLs = slices.Clip(v.RouteTables), slices.Clip(v.NetworkACLs)
	for t := range u.tables {
		more := otherDefaults(slices.Concat(routes[t], had[t]))
		u.net.RouteTables = append(u.net.RouteTables, rtRecord{RouteTableID: t + both, Routes: slices.Concat(routes[t], more)},
			rtRecord{RouteTableID: t + anyV4, Routes: slices.Concat(routes[t], onlyV4(more))})
	}
	u.net.RouteTables = append(u.net.RouteTables, rtRecord{RouteTableID: elsewhereTable + anyV4, Routes: onlyV4(otherDefaults(nil))})
	for a := range u.acls {
		first := slices.DeleteFunc(slices.Clone(entries[a]), func(e naclEntry) bool { return e.RuleNumber > 1 }) // nothing comes before entry 1
		v4 := andAll(naclRecord{NetworkACLID: a + anyV4, Entries: entries[a]})
		v4.Entries = slices.DeleteFunc(v4.Entries, func(e naclEntry) bool { return e.CidrBlock == "" })
		u.net.NetworkACLs = append(u.net.NetworkACLs, andAll(naclRecord{NetworkACLID: a + "\x00", Entries: entries[a]}), andAll(naclRecord{NetworkACLID: a + firstEntry, Entries: first}), v4)
	}
	return u
}

func onlyV4(routes []route) []route {
	return slices.DeleteFunc(slices.Clone(routes), func(r route) bool { return r.DestinationCidrBlock == "" })
}

// fronts are the instances, services and load balancers of a state, by each way in to them.
func (d *doubts) fronts() []front {
	var out []front
	for _, inst := range d.b.view.Instances {
		f := front{node: d.p.vm(inst.InstanceID)}
		var own []eniRecord // the interfaces reached by the instance's own subnet and groups
		for _, ni := range inst.NetworkInterfaces {
			if ni.Groups == nil {
				own = append(own, ni)
				continue
			}
			f.ways = append(f.ways, way{ni.SubnetID, groupIDs(*ni.Groups), func(v *netBundle, id, subnet string, groups []string, _ string) string {
				in := groupPairs(groups)
				ni.SubnetID, ni.Groups = subnet, &in
				v.Instances = append(v.Instances, instRecord{InstanceID: id, NetworkInterfaces: []eniRecord{ni}})
				return d.p.vm(id)
			}})
		}
		f.ways = append(f.ways, way{inst.SubnetID, groupIDs(inst.SecurityGroups), func(v *netBundle, id, subnet string, groups []string, _ string) string {
			v.Instances = append(v.Instances, instRecord{InstanceID: id, SubnetID: subnet, SecurityGroups: groupPairs(groups), NetworkInterfaces: own,
				PrivateIPAddress: inst.PrivateIPAddress, PublicIPAddress: inst.PublicIPAddress, IPv6Address: inst.IPv6Address})
			return d.p.vm(id)
		}})
		out = append(out, f)
	}
	for _, svc := range d.b.view.ECSServices {
		f := front{node: ontology.NewID(ontology.LabelContainer, svc.ServiceArn)}
		for _, sn := range orNone(svc.Subnets) {
			f.ways = append(f.ways, way{sn, svc.SecurityGroups, func(v *netBundle, id, subnet string, groups []string, _ string) string {
				v.ECSServices = append(v.ECSServices, ecsRecord{ServiceArn: id, AssignPublicIP: svc.AssignPublicIP, SecurityGroups: groups, Subnets: []string{subnet}})
				return ontology.NewID(ontology.LabelContainer, id)
			}})
		}
		out = append(out, f)
	}
	for _, lb := range d.b.view.LoadBalancers {
		f := front{node: d.p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName), arn: lb.LoadBalancerArn, name: lb.LoadBalancerName, silent: len(lb.Listeners) == 0}
		var subnets []string
		for _, z := range lb.AvailabilityZones {
			subnets = append(subnets, z.SubnetID)
		}
		for _, sn := range orNone(subnets) {
			f.ways = append(f.ways, way{sn, lb.SecurityGroups, func(v *netBundle, id, subnet string, groups []string, front string) string {
				q := lbRecord{LoadBalancerName: id, Type: lb.Type, Scheme: lb.Scheme, IPAddressType: lb.IPAddressType, Listeners: lb.Listeners,
					SecurityGroups: groups, AvailabilityZones: []lbZone{{subnet}}}
				if front != "" && front != anyListener {
					q.Scheme, q.IPAddressType, q.SecurityGroups, q.AvailabilityZones = "internet-facing", "dualstack", nil, nil
				}
				if front == anyListener || front != "" && f.silent {
					q.Listeners = []listener{{Protocol: "TCP_UDP"}}
				}
				v.LoadBalancers = append(v.LoadBalancers, q)
				return d.p.lbNode("", id)
			}})
		}
		out = append(out, f)
	}
	return out
}

// orNone are the subnets of an asset, or the one with no name of one that says none, which
// the feed judges by its groups alone.
func orNone(subnets []string) []string {
	if len(subnets) == 0 {
		return []string{""}
	}
	return subnets
}

func groupIDs(pairs []groupPair) []string {
	var out []string
	for _, g := range pairs {
		out = append(out, g.GroupID)
	}
	return out
}

func groupPairs(ids []string) []groupPair {
	out := []groupPair{}
	for _, id := range ids {
		out = append(out, groupPair{GroupID: id})
	}
	return out
}

// assumed reports whether a subnet reads as using its VPC's main route table for want of an
// association the configuration holds: it may have one made elsewhere, unless the account
// read live says.
func (u *unheld) assumed(subnet string) bool { return u.d.b.net.assumed[subnet] && !u.d.inLive[subnet] }

// behindNLB are the subnets of the instances that a network load balancer forwards to. It
// keeps the address a request comes from, so the ACL there sees the internet's own, wherever
// the subnet's route table leads.
func (b netBundle) behindNLB() map[string]bool {
	in, out, groups := map[string]string{}, map[string]bool{}, slices.Clone(b.looseGroups)
	for _, inst := range b.Instances {
		in[inst.InstanceID] = inst.SubnetID
	}
	for _, lb := range b.LoadBalancers {
		groups = append(groups, lb.TargetGroups...)
	}
	for _, g := range groups {
		if g.Protocol == "" || strings.HasPrefix(g.Protocol, "HTTP") || g.Protocol == "GENEVE" {
			continue
		}
		for _, t := range g.Targets {
			if sn := in[t.ID]; sn != "" {
				out[sn] = true
			}
		}
	}
	return out
}

// told are the subnets a network says how the internet gets into: by a route table it names,
// and, where it names a network ACL, by entries of that. In the others an asset reads as open
// for want of them.
func (b netBundle) told() map[string]bool {
	acls, out := map[string]bool{"": true}, map[string]bool{}
	for _, a := range b.NetworkACLs {
		acls[a.NetworkACLID] = true
	}
	for _, sn := range b.Subnets {
		out[sn.SubnetID] = sn.RouteTableID != "" && acls[sn.NetworkACLID]
	}
	return out
}

// known are, of the ways in to an asset before the plan, those that say whether the internet
// got to it: through a subnet the state tells of, or one the asset stays in, which is judged
// alike after the plan.
func (u *unheld) known(f, after front) front {
	f.ways = slices.DeleteFunc(slices.Clone(f.ways), func(w way) bool {
		return !u.told[w.subnet] && !slices.ContainsFunc(after.ways, func(x way) bool { return x.subnet == w.subnet })
	})
	return f
}

// worlds are those in which an asset may be open through what the state does not hold.
func (u *unheld) worlds(f front) []world {
	seen := map[world]bool{{}: true} // the state as it is, which says it is closed
	var out []world
	for _, w := range f.ways {
		groups, tables, acls, fronts := []string{""}, []string{""}, []string{""}, []string{""}
		for _, g := range w.groups {
			if u.groups[g] {
				groups = append(groups, g+anyV4, g+anyV6)
			}
			groups = append(groups, slices.Sorted(maps.Keys(u.lists[g]))...)
		}
		// Most tables that lead to the internet do over IPv4 alone, and one that does over both
		// tells nothing of an asset that had an IPv6 address and is given a public one.
		if t := u.tableOf[w.subnet]; u.tables[t] {
			tables = append(tables, t+both, t+anyV4)
		}
		if u.assumed(w.subnet) {
			tables = append(tables, elsewhereTable+w.subnet+both, elsewhereTable+w.subnet+anyV4)
		}
		if a := u.aclOf[w.subnet]; u.acls[a] {
			acls = append(acls, a, a+firstEntry)
		}
		switch {
		case u.balancers[f.arn]:
			fronts = append(fronts, f.arn)
		case f.silent && shared(f.arn, u.d.inLive):
			fronts = append(fronts, anyListener)
		}
		for _, g := range groups {
			for _, t := range tables {
				for _, a := range acls {
					for _, fr := range fronts {
						if x := (world{g, t, a, fr}); !seen[x] {
							seen[x] = true
							out = append(out, x)
						}
					}
				}
			}
		}
	}
	return out
}

// overV4 are, of an asset that reads as open for want of the routes or the rules of a subnet
// it stays in, the worlds in which those let the internet in over IPv4 alone, as most do:
// where it had an IPv6 address and is given a public one, it is open only from then on.
func (u *unheld) overV4(f, before front) []world {
	var out []world
	for _, w := range f.ways {
		if w.subnet == "" || u.told[w.subnet] || !slices.ContainsFunc(before.ways, func(x way) bool { return x.subnet == w.subnet }) {
			continue
		}
		x := world{acl: u.aclOf[w.subnet] + anyV4}
		if u.tableOf[w.subnet] == "" {
			x = world{table: elsewhereTable + w.subnet + anyV4}
		}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// ask gives, for each question, the ports the network feed says the internet gets to the
// asset on. What a world takes for open and the state holds is as the state holds it.
//
// What an asset is reached on is what it is through each way in and each group there. So
// it is asked by parts, one asset each - the groups it has, as they are held, and the one
// taken for open, by each way in - and a part of many worlds is asked for once.
func (u *unheld) ask(qs []question) ([]ingestion.PortSet, error) {
	out := make([]ingestion.PortSet, len(qs))
	if len(qs) == 0 {
		return out, nil
	}
	type part struct {
		node                 string
		way                  int
		subnet, group, front string
	}
	v, asked, subnets, of := u.net, map[part]string{}, map[string]bool{}, make([][]string, len(qs))
	for i, q := range qs {
		fr := q.world.front
		if fr == anyListener && !shared(q.arn, u.d.inLive) || fr != anyListener && !u.balancers[fr] {
			fr = ""
		}
		for j, w := range q.ways {
			add := func(group string, groups []string) {
				k := part{q.node, j, u.through(&v, subnets, w.subnet, q.world), group, fr}
				if _, ok := asked[k]; !ok {
					u.d.p.step(16 * len(groups))
					asked[k] = w.put(&v, "q"+strconv.Itoa(len(asked)), k.subnet, groups, fr)
				}
				of[i] = append(of[i], asked[k])
			}
			add("", w.groups)
			if groups := u.taken(w.groups, q.group); len(groups) > 0 {
				add(q.group, groups)
			}
		}
		if u.d.p.overBudget() {
			return nil, u.d.p.refusal()
		}
	}
	reached := map[string]ingestion.PortSet{}
	feed := cloudnet.New()
	feed.Reached = func(node string, ports ingestion.PortSet) { reached[node] = ports }
	if _, _, err := u.d.read(feed, v); err != nil {
		return nil, err
	}
	for i, nodes := range of {
		for _, n := range nodes {
			out[i] = out[i].Union(reached[n])
		}
	}
	return out, nil
}

// through is a subnet as it is in a world: itself, or one beside it with its route table or
// its network ACL taken for open, added to the view the first time.
func (u *unheld) through(v *netBundle, there map[string]bool, subnet string, w world) string {
	table, acl := u.tableOf[subnet], u.aclOf[subnet]
	switch w.table {
	case table + both, table + anyV4:
		if u.tables[table] {
			table = w.table
		}
	case elsewhereTable + subnet + both:
		if u.assumed(subnet) {
			table = "" // without one to read, the feed judges a subnet by its groups and its ACL
		}
	case elsewhereTable + subnet + anyV4:
		if table == "" || u.assumed(subnet) {
			table = elsewhereTable + anyV4
		}
	}
	if u.acls[acl] {
		switch w.acl {
		case acl:
			acl += "\x00"
		case acl + firstEntry, acl + anyV4:
			acl = w.acl
		}
	}
	if table == u.tableOf[subnet] && acl == u.aclOf[subnet] {
		return subnet
	}
	id := subnet + "\x00" + table + "\x00" + acl
	if !there[id] {
		there[id] = true
		v.Subnets = append(v.Subnets, subnetRecord{SubnetID: id, RouteTableID: table, NetworkACLID: acl})
	}
	return id
}

// taken are, of the groups of a way in, those a world takes for open: the one it names, or
// each that lets in the prefix list it names.
func (u *unheld) taken(groups []string, open string) []string {
	var out []string
	for _, g := range groups {
		switch {
		case u.groups[g] && (open == g+anyV4 || open == g+anyV6):
			out = append(out, open)
		case u.lists[g] != nil:
			if _, ok := u.lists[g][open]; ok {
				out = append(out, g+"\x00"+open)
			}
		}
	}
	return dedupe(out)
}

// whys say, of an asset, what the worlds given take for open.
func (u *unheld) whys(f front, worlds []world) []string {
	who, why := u.d.who[f.node], map[string]string{}
	for _, w := range worlds {
		if g, _, ok := strings.Cut(w.group, "\x00"); ok {
			thing := g
			if !strings.HasPrefix(g, vpcDefault) {
				thing = "security group " + g
			}
			why[g] = u.d.w.lacks(who, thing, "rules")
		} else if w.group != "" {
			for _, in := range f.ways {
				for _, g := range in.groups {
					if ports, ok := u.lists[g][w.group]; ok {
						why[w.group+"\x00"+g] = listNote(g, w.group, ports)
					}
				}
			}
		}
		if sn, ok := strings.CutPrefix(w.table, elsewhereTable); ok {
			sn, _, _ = strings.Cut(sn, "\x00")
			why[elsewhereTable+sn] = who + ": its subnet " + sn + " has no route table association in the configuration, so one made elsewhere, with a table that leads to the internet, would not be seen"
			if u.tableOf[sn] == "" {
				why[elsewhereTable+sn] = u.d.w.lacks(who, "subnet "+sn, "a route table")
			}
		} else if t, _, _ := strings.Cut(w.table, "\x00"); t != "" {
			why[t] = u.d.w.lacks(who, "subnet's route table "+t, "routes")
		}
		if acl, _, _ := strings.Cut(w.acl, "\x00"); acl != "" {
			why[acl] = u.d.w.lacks(who, "subnet's network ACL "+acl, "rules")
		}
		switch w.front {
		case "":
		case anyListener:
			why[w.front] = who + ": the plan holds no listener of it, so whether one defined elsewhere serves it is not known"
		default:
			why[w.front] = u.d.w.elsewhere("load balancer", f.name, "gets a listener or a target group", "the plan does not describe its scheme, subnets or security groups")
		}
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(why)) {
		out = append(out, why[k])
	}
	return dedupe(out)
}

// reaches supposes open to the internet each asset the plan describes or changes that it
// may get to through what the plan does not hold: before the plan as after it, unless in
// some world the plan is what opens it.
func (p *Plan) reaches(before, after *doubts, asItWas map[string]bool, replaced map[string]string) ([]ingestion.Supposition, error) {
	was, now := before.unheld(netBundle{}), after.unheld(before.b.view)
	old := func(node string) string { return cmp.Or(replaced[node], node) }
	var asked []question
	for _, node := range now.order {
		f, worlds := now.fronts[node], []world(nil)
		if after.who[node] == "" {
			continue
		} else if after.closed(node) {
			worlds = now.worlds(f)
		} else if b, there := was.fronts[old(node)]; there && !asItWas[node] && !before.closed(b.node) {
			worlds = now.overV4(f, b)
		}
		for _, w := range worlds {
			asked = append(asked, question{f, w})
		}
	}
	ports, err := now.ask(asked)
	if err != nil {
		return nil, err
	}
	open, begun := map[string]map[world]bool{}, map[string]map[world]bool{}
	mark := func(in map[string]map[world]bool, q question) {
		if in[q.node] == nil {
			in[q.node] = map[world]bool{}
		}
		in[q.node][q.world] = true
	}
	var then []question // those to ask of the state before the plan too, and which they are
	var which []int
	for i, q := range asked {
		if !ports[i].Transport() {
			continue
		}
		mark(open, q)
		// Of one the plan leaves as it was, and of one that was open for a fact, nothing new
		// is open.
		f, there := was.fronts[old(q.node)]
		known := was.known(f, q.front)
		switch {
		case !there:
			mark(begun, q)
		case !asItWas[q.node] && (before.closed(f.node) || !after.closed(q.node) || len(known.ways) < len(f.ways)):
			then, which = append(then, question{known, q.world}), append(which, i)
		}
	}
	had, err := was.ask(then)
	if err != nil {
		return nil, err
	}
	for i, q := range which {
		// A group nobody describes may open one port and not another, so the plan opens the
		// asset with each it had closed until now. The rest open what is behind them whole.
		news := ports[q]
		if strings.Contains(asked[q].group, "\x00") {
			news = news.Minus(had[i])
		} else if had[i].Transport() {
			continue
		}
		if news.Transport() {
			mark(begun, asked[q])
		}
	}

	var out []ingestion.Supposition
	for _, node := range now.order {
		if len(open[node]) == 0 || len(begun[node]) == 0 && !after.closed(node) {
			continue
		}
		s, worlds := ingestion.Supposition{After: opened(after.nodes[node])}, begun[node]
		if len(worlds) == 0 {
			worlds = open[node]
			s.Before = opened(before.nodes[old(node)])
			// The estate says it as long as the plan leaves all of it as it was.
			if asItWas[node] {
				s.Node, s.Of = node, ingestion.Reach
			}
		} else if n, there := before.nodes[old(node)]; there && !before.closed(n.ID) {
			s.Before = shut(n) // it read as open for want of what its subnet uses
		}
		for _, s.Why = range now.whys(now.fronts[node], least(worlds)) {
			out = append(out, s)
		}
	}
	return out, nil
}

package terraform

import (
	"maps"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// Network ACLs, in describe-network-acls' shape: per ACL its entries, and which ACL each
// subnet uses. An ACL is first-match by rule number and stateless; cloudnet reads the
// entries on the whole internet to decide which ports reach a subnet. A subnet with no
// association of its own uses its VPC's default ACL, which lets everything in unless
// someone changed it: only the associations the plan names are read, and a subnet without
// one is judged as if its ACL let everything in - erring toward reporting. One the plan
// takes out of an ACL uses its VPC's default one from then on, which the configuration may
// hold.

// networkACLs reads the view's ACLs into b, and which subnet uses which; destroyed are the
// subnets the plan destroys.
func (p *Plan) networkACLs(v View, b *netBundle, destroyed map[string]bool) []string {
	var notes []string
	acls := map[string]*entryList{}
	var order []string
	acl := func(id string) *entryList {
		if a, ok := acls[id]; ok {
			return a
		}
		a := &entryList{}
		acls[id] = a
		order = append(order, id)
		return a
	}
	assoc := map[string]string{}    // subnet -> ACL
	gained := map[string]string{}   // subnet -> the ACL whose list the plan adds it to
	defaults := map[string]string{} // VPC -> its default ACL, where the configuration holds it
	vpcOf := map[string]string{}    // ACL -> VPC
	// ACLs whose subnets the plan does not settle: read to cover more than they will
	// (Members), or fewer (Whole). Judged once all their entries are read.
	type looseACL struct {
		address, id string
		more, fewer bool
	}
	var loose []looseACL
	// An ACL whose entries are rule resources, not written into it, shows them as AWS has
	// them when the plan is made: a rule the plan deletes is still there. Those go here.
	// So with the subnets of one whose configuration lists none: they are as AWS has them, a
	// subnet an association of the plan's no longer puts there among them (freed).
	var dropped map[string][]entryKey
	var freed map[string]string
	if v == Planned {
		dropped, freed = p.droppedACLEntries(), p.freedSubnets()
	}

	for _, r := range p.Resources(v, "aws_network_acl", "aws_default_network_acl") {
		if !r.Managed() {
			continue
		}
		id := p.id(v, r)
		if r.Type == "aws_default_network_acl" {
			if d, settled := p.Single(v, r, "default_network_acl_id"); settled && d != "" {
				id = d
			} else {
				notes = append(notes, r.Address+": the network ACL it adopts is known only after apply")
			}
		}
		a := acl(id)
		b.described[id] = true
		vpc, _ := p.Single(v, r, "vpc_id") // unsettled: no VPC, and what a subnet leaves for it is not known
		vpcOf[id], b.vpcOf[id] = vpc, vpc
		if r.Type == "aws_default_network_acl" && vpc != "" {
			defaults[vpc] = id
		}
		cfg := p.configOf(r)
		// Entries written into the ACL itself, known only after apply, are entries lost;
		// without them the attribute is computed from the rule resources read below. Only
		// the ingress ones can be: egress entries decide nothing the gate asks (aclAdmits).
		whole := true
		for _, dir := range []string{"ingress", "egress"} {
			inline := false
			if cfg != nil {
				_, inline = cfg.Expressions[dir]
			}
			ingress := dir == "ingress"
			n, settled := p.Count(v, r, dir)
			whole = whole && (settled || !ingress)
			for i := range n {
				e, settled := p.naclEntry(v, r, !ingress, []any{dir, i}, "rule_no", "action")
				whole = whole && (settled || !ingress)
				if e.RuleNumber == 0 || (!inline && hasKey(dropped[id], entryKey{e.Egress, e.RuleNumber})) {
					continue // without a number, not an entry AWS keeps
				}
				a.set(e)
			}
		}
		if !whole {
			notes = append(notes, r.Address+": its ingress entries are known only after apply")
		}
		// A subnet is in one ACL: put in another's list, it leaves this one, whose list, as the
		// state holds it, may still name it.
		subnets, settled := p.Members(v, r, "subnet_ids")
		had := map[string]bool{}
		if was := p.byAddr[Prior][r.Address]; v == Planned && was != nil && p.id(Prior, was) == id {
			before, _ := p.Members(Prior, was, "subnet_ids") // settled: the state holds every value
			for _, sn := range before {
				had[sn] = true
			}
		}
		listed := false
		if cfg != nil {
			_, listed = cfg.Expressions["subnet_ids"]
		}
		for _, sn := range subnets {
			if !listed && freed[sn] == id {
				continue
			}
			assoc[sn] = id
			if v == Planned && !had[sn] {
				gained[sn] = id
			}
		}
		more, fewer := !settled && len(subnets) > 0, !p.Whole(v, r, "subnet_ids")
		if more || fewer {
			loose = append(loose, looseACL{r.Address, id, more, fewer})
		}
	}
	maps.Copy(assoc, gained)
	for _, r := range p.Resources(v, "aws_network_acl_rule") {
		if !r.Managed() {
			continue
		}
		id, settled := p.Single(v, r, "network_acl_id")
		if !settled || id == "" {
			notes = append(notes, r.Address+": the network ACL it changes is known only after apply")
			continue
		}
		egress, _, egressSettled := p.Flag(v, r, "egress")
		e, settled := p.naclEntry(v, r, egress, nil, "rule_number", "rule_action")
		if !egressSettled || (!egress && !settled) {
			notes = append(notes, r.Address+": the entry it sets is known only after apply")
		}
		a := acl(id)
		if e.RuleNumber != 0 {
			a.set(e)
		}
	}
	for _, r := range p.Resources(v, "aws_network_acl_association") {
		if !r.Managed() {
			continue
		}
		sn, snSettled := p.Single(v, r, "subnet_id")
		id, idSettled := p.Single(v, r, "network_acl_id")
		if !snSettled || !idSettled || sn == "" || id == "" {
			notes = append(notes, r.Address+": the subnet it associates, or with which network ACL, is known only after apply")
			loose = append(loose, looseACL{address: r.Address})
			continue
		}
		assoc[sn] = id
	}
	if v == Planned {
		p.leaveACLs(b, assoc, defaults, vpcOf, destroyed, func(address string) bool {
			return slices.ContainsFunc(loose, func(l looseACL) bool { return l.address == address })
		})
	}
	// An ACL that lets the whole internet in on every port changes nothing for a subnet it
	// is read to cover and will not; one that keeps out anything can close a way in that
	// stays open. One that keeps out everything changes nothing for a subnet it will cover
	// and is not read to; one that lets in anything can leave that subnet judged by an ACL
	// that keeps out more - one the account has it in now. Either way, what it covers is
	// noted.
	for _, l := range loose {
		if l.id == "" {
			continue // an association, noted above
		}
		v4, v6 := aclAdmits(naclRecord{Entries: acls[l.id].list()})
		if (l.more && (!admitsAll(v4) || !admitsAll(v6))) || (l.fewer && (!v4.Empty() || !v6.Empty())) {
			notes = append(notes, l.address+": the subnets it applies to are known only after apply")
		}
	}

	at := map[string]int{}
	for i, sn := range b.Subnets {
		at[sn.SubnetID] = i
	}
	for _, sn := range slices.Sorted(maps.Keys(assoc)) {
		if i, ok := at[sn]; ok {
			b.Subnets[i].NetworkACLID = assoc[sn]
			continue
		}
		b.Subnets = append(b.Subnets, subnetRecord{SubnetID: sn, NetworkACLID: assoc[sn]})
	}
	for _, id := range order {
		b.NetworkACLs = append(b.NetworkACLs, naclRecord{NetworkACLID: id, Entries: acls[id].list()})
	}
	return notes
}

// freedSubnets are the subnets an association of the plan's put in a network ACL and no
// longer does, with that ACL: one the plan takes away, or moves to another subnet.
func (p *Plan) freedSubnets() map[string]string {
	out := map[string]string{}
	for _, r := range p.Resources(Prior, "aws_network_acl_association") {
		if !r.Managed() {
			continue
		}
		sn, _ := p.Single(Prior, r, "subnet_id")       // settled: the state holds every value
		acl, _ := p.Single(Prior, r, "network_acl_id") // settled: the state holds every value
		if now := p.byAddr[Planned][r.Address]; now != nil {
			// Unsettled, it is noted where it is read, and frees nothing.
			if to, settled := p.Single(Planned, now, "subnet_id"); !settled || to == sn {
				continue
			}
		}
		out[sn] = acl
	}
	return out
}

// leaveACLs puts under its VPC's default ACL each subnet the plan takes out of its ACL - an
// association it takes away, a list it drops the subnet from, an ACL it destroys - and into
// no other, where the configuration holds that one. Where it does not, the subnet is judged
// as any other without an ACL. What it leaves is kept (leftACL): the default one may let in
// what that kept out. unsettled says which of the plan's resources may still put a subnet
// back, known only after apply.
func (p *Plan) leaveACLs(b *netBundle, assoc, defaults, vpcOf map[string]string, destroyed map[string]bool, unsettled func(address string) bool) {
	was := map[string]string{}
	for _, r := range p.Resources(Prior, "aws_network_acl", "aws_default_network_acl", "aws_network_acl_association") {
		if !r.Managed() {
			continue
		}
		// In the state the plan starts from, every value is settled.
		if r.Type == "aws_network_acl_association" {
			sn, _ := p.Single(Prior, r, "subnet_id")       // settled: the state holds every value
			acl, _ := p.Single(Prior, r, "network_acl_id") // settled: the state holds every value
			if sn != "" && !unsettled(r.Address) {
				was[sn] = acl
			}
			continue
		}
		id := p.id(Prior, r)
		if vpcOf[id] == "" {
			vpcOf[id], _ = p.Single(Prior, r, "vpc_id") // settled: the state holds every value
		}
		if unsettled(r.Address) {
			continue
		}
		subnets, _ := p.Members(Prior, r, "subnet_ids") // settled: the state holds every value
		for _, sn := range subnets {
			if was[sn] == "" {
				was[sn] = id
			}
		}
	}
	for sn, acl := range was {
		if acl == "" || assoc[sn] != "" || destroyed[sn] {
			continue
		}
		if slices.Contains(slices.Collect(maps.Values(defaults)), acl) {
			continue // out of the default one, it is in another the plan does not show
		}
		b.leftACL[sn] = acl
		if def := defaults[vpcOf[acl]]; def != "" {
			assoc[sn] = def
		}
	}
}

// naclEntry reads one entry - written inline in an ACL (rule_no, action), the block at
// path, or as a rule resource (rule_number, rule_action), with no path - into EC2's shape,
// and whether the plan settles all of it: an entry whose number, action, range or ports
// are known only after apply can let in, or keep out, what it reads as not.
func (p *Plan) naclEntry(v View, r *Resource, egress bool, path []any, numberKey, actionKey string) (e naclEntry, settled bool) {
	at := func(attr string) []any { return append(path[:len(path):len(path)], attr) }
	n, _, nSettled := p.Number(v, r, at(numberKey)...)
	cidr, cidrSettled := p.Single(v, r, at("cidr_block")...)
	cidr6, cidr6Settled := p.Single(v, r, at("ipv6_cidr_block")...)
	action, actionSettled := p.Single(v, r, at(actionKey)...)
	proto, protoSettled := p.Single(v, r, at("protocol")...)
	e = naclEntry{RuleNumber: n, Egress: egress, CidrBlock: cidr, Ipv6CidrBlock: cidr6,
		RuleAction: strings.ToLower(action), Protocol: protocol(proto)}
	settled = nSettled && cidrSettled && cidr6Settled && actionSettled && protoSettled
	if e.Protocol != "-1" {
		from, fok, fSettled := p.Number(v, r, at("from_port")...)
		to, tok, tSettled := p.Number(v, r, at("to_port")...)
		if fok && tok {
			e.PortRange = &portBounds{From: &from, To: &to}
		}
		settled = settled && fSettled && tSettled
	}
	return e, settled
}

// entryList is an ACL's entries, one per rule number and direction, as AWS keeps them: an
// entry set again replaces the one of its number.
type entryList struct {
	entries []naclEntry
	at      map[entryKey]int
}

func newEntryList(entries []naclEntry) *entryList {
	l := &entryList{}
	for _, e := range entries {
		l.set(e)
	}
	return l
}

func (l *entryList) set(e naclEntry) {
	if l.at == nil {
		l.at = map[entryKey]int{}
	}
	k := entryKey{e.Egress, e.RuleNumber}
	if i, ok := l.at[k]; ok {
		l.entries[i] = e
		return
	}
	l.at[k] = len(l.entries)
	l.entries = append(l.entries, e)
}

func (l *entryList) list() []naclEntry {
	if l.entries == nil {
		return []naclEntry{}
	}
	return l.entries
}

// aclAdmits is what an ACL lets in from the whole internet, per address family: what its
// first-match entries on 0.0.0.0/0 and ::/0 allow of every port.
func aclAdmits(a naclRecord) (v4, v6 ingestion.PortSet) {
	admits := func(rules map[int][]ingestion.FirewallRule) ingestion.PortSet {
		var in []ingestion.FirewallRule
		for _, n := range slices.Sorted(maps.Keys(rules)) {
			in = append(in, rules[n]...)
		}
		return ingestion.FirstMatch(ingestion.AllPorts(), in)
	}
	r4, r6 := worldwide(a)
	return admits(r4), admits(r6)
}

// worldwide are the ingress entries of an ACL on 0.0.0.0/0 and on ::/0, by number.
func worldwide(a naclRecord) (v4, v6 map[int][]ingestion.FirewallRule) {
	v4, v6 = map[int][]ingestion.FirewallRule{}, map[int][]ingestion.FirewallRule{}
	for _, e := range a.Entries {
		if e.Egress {
			continue
		}
		var from, to *int
		if e.PortRange != nil {
			from, to = e.PortRange.From, e.PortRange.To
		}
		rule := ingestion.FirewallRule{Ports: ingestion.RulePorts(e.Protocol, from, to), Allow: e.RuleAction == "allow"}
		if e.CidrBlock == "0.0.0.0/0" {
			v4[e.RuleNumber] = append(v4[e.RuleNumber], rule)
		}
		if e.Ipv6CidrBlock == "::/0" {
			v6[e.RuleNumber] = append(v6[e.RuleNumber], rule)
		}
	}
	return v4, v6
}

// letsInMore is what an ACL lets in from the whole internet that another does not.
func letsInMore(than, a naclRecord) ingestion.PortSet {
	o4, o6 := aclAdmits(than)
	n4, n6 := aclAdmits(a)
	return n4.Minus(o4).Union(n6.Minus(o6))
}

// mayLetIn is what an ACL held in part may let in from the whole internet that it did not,
// going by the entries a plan changes of it. One nobody describes may come between two of
// those held, or after them all, and the first to match a port decides it. So it may let in a
// port one of them denied and none decides as early any more - a deny moved from 50 to 150
// keeps out nothing where one lets everything in at 100, as AWS writes it - and one that an
// entry allows and none decided as early.
func mayLetIn(was, now naclRecord) ingestion.PortSet {
	w4, w6 := worldwide(was)
	n4, n6 := worldwide(now)
	var more ingestion.PortSet
	for _, by := range [][2]map[int][]ingestion.FirewallRule{{w4, n4}, {w6, n6}} {
		before, after := ingestion.AllPorts(), ingestion.AllPorts() // what no entry has decided so far
		for _, n := range slices.Sorted(maps.Keys(unionKeys(by[0], by[1]))) {
			var denied, allowed ingestion.PortSet
			for _, e := range by[0][n] {
				if hit := before.Intersect(e.Ports); !e.Allow {
					denied = denied.Union(hit)
				}
				before = before.Minus(e.Ports)
			}
			for _, e := range by[1][n] {
				if hit := after.Intersect(e.Ports); e.Allow {
					allowed = allowed.Union(hit)
				}
				after = after.Minus(e.Ports)
			}
			more = more.Union(denied.Intersect(after.Union(allowed))).Union(allowed.Intersect(before))
		}
	}
	return more
}

// lastRule is the highest number AWS takes for an entry: one there is read after every other.
const lastRule = 32766

// andAll is an ACL that lets in whatever none of its entries decides: the most one held in
// part can let in.
func andAll(a naclRecord) naclRecord {
	a.Entries = append(slices.Clone(a.Entries), naclEntry{RuleNumber: lastRule, CidrBlock: "0.0.0.0/0", RuleAction: "allow", Protocol: "-1"},
		naclEntry{RuleNumber: lastRule, Ipv6CidrBlock: "::/0", RuleAction: "allow", Protocol: "-1"})
	return a
}

// admitsAll reports whether a set holds every port of every transport.
func admitsAll(s ingestion.PortSet) bool { return ingestion.AllPorts().Minus(s).Empty() }

func hasKey(keys []entryKey, k entryKey) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

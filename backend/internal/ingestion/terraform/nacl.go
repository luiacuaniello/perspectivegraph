package terraform

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// Network ACLs, in describe-network-acls' shape: per ACL its entries, and which ACL each
// subnet uses. An ACL is first-match by rule number and stateless; cloudnet reads the
// entries on the whole internet to decide which ports reach a subnet. A subnet with no
// association of its own uses its VPC's default ACL, which lets everything in unless
// someone changed it: only the associations the plan names are read, and a subnet without
// one is judged as if its ACL let everything in - erring toward reporting.

// networkACLs reads the view's ACLs into b, and which subnet uses which.
func (p *Plan) networkACLs(v View, b *netBundle) []string {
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
	assoc := map[string]string{} // subnet -> ACL
	// ACLs whose subnets the plan does not settle: read to cover more than they will
	// (Members), or fewer (Whole). Judged once all their entries are read.
	type looseACL struct {
		address, id string
		more, fewer bool
	}
	var loose []looseACL
	// An ACL whose entries are rule resources, not written into it, shows them as AWS has
	// them when the plan is made: a rule the plan deletes is still there. Those go here.
	var dropped map[string][]entryKey
	if v == Planned {
		dropped = p.droppedACLEntries()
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
		subnets, settled := p.Members(v, r, "subnet_ids")
		for _, sn := range subnets {
			assoc[sn] = id
		}
		more, fewer := !settled && len(subnets) > 0, !p.Whole(v, r, "subnet_ids")
		if more || fewer {
			loose = append(loose, looseACL{r.Address, id, more, fewer})
		}
	}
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
			continue
		}
		assoc[sn] = id
	}
	// An ACL that lets the whole internet in on every port changes nothing for a subnet it
	// is read to cover and will not; one that keeps out anything can close a way in that
	// stays open. One that keeps out everything changes nothing for a subnet it will cover
	// and is not read to; one that lets in anything can leave that subnet judged by an ACL
	// that keeps out more - one the account has it in now. Either way, what it covers is
	// noted.
	for _, l := range loose {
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
	es := append([]naclEntry(nil), a.Entries...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].RuleNumber < es[j].RuleNumber })
	var r4, r6 []ingestion.FirewallRule
	for _, e := range es {
		if e.Egress {
			continue
		}
		var from, to *int
		if e.PortRange != nil {
			from, to = e.PortRange.From, e.PortRange.To
		}
		rule := ingestion.FirewallRule{Ports: ingestion.RulePorts(e.Protocol, from, to), Allow: e.RuleAction == "allow"}
		if e.CidrBlock == "0.0.0.0/0" {
			r4 = append(r4, rule)
		}
		if e.Ipv6CidrBlock == "::/0" {
			r6 = append(r6, rule)
		}
	}
	return ingestion.FirstMatch(ingestion.AllPorts(), r4), ingestion.FirstMatch(ingestion.AllPorts(), r6)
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

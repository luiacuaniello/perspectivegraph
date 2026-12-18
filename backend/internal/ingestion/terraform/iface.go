package terraform

import "slices"

// An instance is reached through its network interfaces. AWS creates one with it, its
// primary interface, in the subnet and the security groups the instance names - unless it
// is launched with interfaces created apart from it (network_interface, or
// primary_network_interface), whose subnet and groups it then has: the provider refuses
// either written on the instance beside them. More are attached to it after, by an
// aws_network_interface_attachment or by an interface's own attachment block. An Elastic IP
// bound to any of them gives the instance a public address, and so does an IPv6 address of
// any of them; the internet reaches it through that interface's subnet and groups, among
// which those an aws_network_interface_sg_attachment adds to it.

// ifaces are a view's network interfaces as the instances they are attached to have them.
type ifaces struct {
	// attached are, by interface, the instances the plan attaches it to.
	attached map[string][]string
	// own are the interfaces AWS creates with an instance: their subnet and groups are the
	// instance's own.
	own map[string]bool
	// launched are, by instance, the interfaces it is launched with, created apart from it;
	// blind are the instances one of whose is unsettled: what subnet and groups they have
	// is not the plan's to say.
	launched map[string][]string
	blind    map[string]bool
	// described are the interfaces the plan describes - one it manages or reads - by id;
	// instances are the instances it describes, primary each one's own interface, and of the
	// interfaces attached to each, its own among them, in the order the plan holds them.
	described map[string]*Resource
	instances map[string]bool
	primary   map[string]string
	of        map[string][]string
	// groups are, by interface, the security groups an aws_network_interface_sg_attachment
	// adds to it, and grouped the attachments that add them.
	groups  map[string][]string
	grouped []groupTarget
	// attachments are the aws_network_interface_attachments the plan settles, and
	// byAttachment the interface each attaches, by the attachment's id: a reference to an
	// attachment by count.index or each.key names the whole resource, and reads as its id.
	attachments  []attachment
	byAttachment map[string]string
	// loose are the attachments the plan does not settle, and notes the group attachments
	// it does not settle.
	loose []looseAttachment
	notes []string
}

// groupTarget is an aws_network_interface_sg_attachment, the interface it adds its group
// to, and the group.
type groupTarget struct {
	address, iface, group string
}

// attachment is an aws_network_interface_attachment, the interface it attaches and the
// instance.
type attachment struct {
	address, iface, instance string
}

// looseAttachment is an attachment the plan does not settle: the interface it attaches, ""
// when that is what it does not settle, and the note that says so.
type looseAttachment struct {
	iface, note string
}

// named is the network interface an identifier read for one names: the interface an
// attachment attaches, for an attachment's own.
func (ix ifaces) named(id string) string {
	if iface, ok := ix.byAttachment[id]; ok {
		return iface
	}
	return id
}

// interfaces reads which instance each network interface of a view is attached to.
func (p *Plan) interfaces(v View) ifaces {
	ix := ifaces{attached: map[string][]string{}, own: map[string]bool{}, launched: map[string][]string{},
		blind: map[string]bool{}, described: map[string]*Resource{}, instances: map[string]bool{},
		primary: map[string]string{}, of: map[string][]string{}, groups: map[string][]string{}, byAttachment: map[string]string{}}
	attach := func(iface, inst string) {
		if iface != "" && inst != "" && !slices.Contains(ix.attached[iface], inst) {
			ix.attached[iface] = append(ix.attached[iface], inst)
			ix.of[inst] = append(ix.of[inst], iface)
		}
	}
	// One the configuration manages is described by what the plan does to it: a data source
	// for it shows it as it was before.
	managedIface := map[string]bool{}
	for _, r := range p.Resources(v, "aws_network_interface") {
		if r.Managed() {
			managedIface[p.id(v, r)] = true
		}
	}
	for _, r := range p.Resources(v, "aws_network_interface") {
		id := p.id(v, r)
		if !r.Managed() && managedIface[id] {
			continue
		}
		ix.described[id] = r
		// Its attachment as the plan holds it: one the configuration writes, or one the
		// provider reads back - made as an instance was launched with it, or by an
		// attachment. Not written, a new interface is attached to nothing when AWS creates
		// it. A data source names the instance as instance_id.
		field := "instance"
		if !r.Managed() {
			field = "instance_id"
		}
		const note = ": the instance it is attached to is known only after apply"
		n, settled := p.Count(v, r, "attachment")
		if !settled {
			ix.loose = append(ix.loose, looseAttachment{id, r.Address + note})
		}
		for i := range n {
			inst, settled := p.Single(v, r, "attachment", i, field)
			if !settled {
				ix.loose = append(ix.loose, looseAttachment{id, r.Address + note})
			}
			attach(id, inst)
		}
	}
	for _, r := range p.Resources(v, "aws_network_interface_attachment") {
		if !r.Managed() {
			continue
		}
		iface, ifaceSettled := p.Single(v, r, "network_interface_id")
		inst, instSettled := p.Single(v, r, "instance_id")
		if !ifaceSettled || !instSettled {
			ix.loose = append(ix.loose, looseAttachment{iface, r.Address + ": the network interface it attaches, or the instance, is known only after apply"})
		} else if iface != "" && inst != "" {
			ix.attachments = append(ix.attachments, attachment{r.Address, iface, inst})
		}
		if ifaceSettled && iface != "" {
			ix.byAttachment[p.id(v, r)] = iface
		}
		attach(iface, inst)
	}
	for _, r := range p.Resources(v, "aws_instance") {
		id := p.id(v, r)
		ix.instances[id] = true
		// The interface AWS creates with it, which one bound to the instance is bound to:
		// unsettled, it is created on apply, and its placeholder is what a reference to it
		// reads. Launched with an interface of its own, that one is its primary, by its id.
		own, assigned := p.Assigned(v, r, "primary_network_interface_id")
		if !assigned {
			own = p.placeholder(v, r, "primary_network_interface_id")
		}
		ix.own[own] = true
		ix.primary[id] = own
		attach(own, id)
		if !r.Managed() {
			continue
		}
		// Launched with interfaces of its own: an instance has all of them, whichever is its
		// primary.
		for _, block := range []string{"network_interface", "primary_network_interface"} {
			n, settled := p.Count(v, r, block)
			ix.blind[id] = ix.blind[id] || !settled
			for i := range n {
				iface, settled := p.Single(v, r, block, i, "network_interface_id")
				ix.blind[id] = ix.blind[id] || !settled
				if iface != "" {
					attach(iface, id)
					ix.launched[id] = append(ix.launched[id], iface)
				}
			}
		}
	}
	// Security groups added to an interface apart from it. One written by count.index or
	// each.key to an instance's own interface names the whole instance, and reads as its
	// identifier: the group is its own interface's.
	for _, r := range p.Resources(v, "aws_network_interface_sg_attachment") {
		iface, ifaceSettled := p.Single(v, r, "network_interface_id")
		group, groupSettled := p.Single(v, r, "security_group_id")
		if !ifaceSettled || !groupSettled {
			ix.notes = append(ix.notes, r.Address+": the network interface it adds a security group to, or the group, is known only after apply")
		}
		if ix.instances[iface] {
			iface = ix.primary[iface]
		}
		iface = ix.named(iface)
		if iface == "" || group == "" {
			continue
		}
		if !slices.Contains(ix.groups[iface], group) {
			ix.groups[iface] = append(ix.groups[iface], group)
		}
		ix.grouped = append(ix.grouped, groupTarget{r.Address, iface, group})
	}
	return ix
}

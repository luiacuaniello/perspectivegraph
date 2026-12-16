package terraform

import "slices"

// An instance is reached through its network interfaces. AWS creates one with it, its
// primary interface, in the subnet and the security groups the instance names - unless it
// is launched with interfaces created apart from it (network_interface, or
// primary_network_interface), whose subnet and groups it then has: the provider refuses
// either written on the instance beside them. More are attached to it after, by an
// aws_network_interface_attachment or by an interface's own attachment block. An Elastic IP
// bound to any of them gives the instance a public address, and the internet reaches it
// through that interface's groups.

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
	// instances are the instances it describes.
	described map[string]*Resource
	instances map[string]bool
	// loose are the attachments the plan does not settle.
	loose []looseAttachment
}

// looseAttachment is an attachment the plan does not settle: the interface it attaches, ""
// when that is what it does not settle, and the note that says so.
type looseAttachment struct {
	iface, note string
}

// interfaces reads which instance each network interface of a view is attached to.
func (p *Plan) interfaces(v View) ifaces {
	ix := ifaces{attached: map[string][]string{}, own: map[string]bool{}, launched: map[string][]string{},
		blind: map[string]bool{}, described: map[string]*Resource{}, instances: map[string]bool{}}
	attach := func(iface, inst string) {
		if iface != "" && inst != "" && !slices.Contains(ix.attached[iface], inst) {
			ix.attached[iface] = append(ix.attached[iface], inst)
		}
	}
	for _, r := range p.Resources(v, "aws_network_interface") {
		id := p.id(v, r)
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
		attach(own, id)
		if !r.Managed() {
			continue
		}
		// Launched with interfaces of its own. The planned values of network_interface, a
		// set, are ordered by Terraform and not as the configuration writes the blocks, so
		// the block an unknown id is read from need not be its device's: an instance has
		// all of them, whichever is its primary.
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
	return ix
}

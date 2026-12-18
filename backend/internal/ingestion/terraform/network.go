package terraform

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The network feed, in the shapes ec2's describe-* calls return and the cloudnet collector
// reads: security groups with their ingress, instances with their groups, subnet, profile
// and addresses, subnets with their route table, route tables with their routes, and the
// instance profiles that say which role an instance holds.

type netBundle struct {
	SecurityGroups   []sgRecord      `json:"security_groups"`
	Instances        []instRecord    `json:"instances"`
	Subnets          []subnetRecord  `json:"subnets,omitempty"`
	RouteTables      []rtRecord      `json:"route_tables,omitempty"`
	InstanceProfiles []profileRecord `json:"instance_profiles,omitempty"`
	NetworkACLs      []naclRecord    `json:"network_acls,omitempty"`
	ECSServices      []ecsRecord     `json:"ecs_services,omitempty"`
	LoadBalancers    []lbRecord      `json:"load_balancers,omitempty"`
	// What a live read of the account carries and a plan does not: kept as read, so the
	// account's network passes through to cloudnet whole when the plan is laid over it.
	Provider    string          `json:"provider,omitempty"`
	VPCPeerings json.RawMessage `json:"vpc_peerings,omitempty"`

	// described are the security groups, network ACLs and load balancers the view holds in
	// full - those the configuration manages - rather than only rules, listeners or targets
	// added to them; address is each instance's block in the configuration.
	described map[string]bool
	address   map[string]string
	// looseGroups are target groups that gain targets and that no load balancer of the
	// view forwards to; unknownTask are the ECS services (address, ARN and task
	// definition) whose task definition is not in the plan; foreignIface are the instances
	// reached through a network interface the plan does not describe (address, interface,
	// and how: launched with it, through an Elastic IP bound to it, or attached to it, and
	// what the instance is reached with through it - the groups added to that interface and
	// its instance profile), foreignEIP and foreignSG the Elastic IPs (address and interface)
	// and the group attachments (address, interface and group) bound to one it neither
	// describes nor attaches, and foreignInst what reaches an instance outside the plan - an
	// Elastic IP bound to it, a group, an address or an interface it is attached to - or an
	// interface of the plan with an address that it attaches to none (address, interface,
	// instance, what it is, and what it gives). behind is, for each of those but the last,
	// the instance a route through it reaches, where the plan says which: "" where it may be
	// any instance already running. quiet are those of foreignInst that another says - an
	// interface of the plan attached to an instance outside it, noted with the address it
	// gives - kept to compare the views by.
	looseGroups  []tgRecord
	unknownTask  []string
	foreignIface []string
	foreignEIP   []string
	foreignSG    []string
	foreignInst  []string
	quiet        []string
	behind       map[string]string
}

// naclRecord is a network ACL as describe-network-acls returns it.
type naclRecord struct {
	NetworkACLID string      `json:"NetworkAclId"`
	Entries      []naclEntry `json:"Entries"`
}

type naclEntry struct {
	RuleNumber    int         `json:"RuleNumber"`
	Egress        bool        `json:"Egress"`
	CidrBlock     string      `json:"CidrBlock,omitempty"`
	Ipv6CidrBlock string      `json:"Ipv6CidrBlock,omitempty"`
	RuleAction    string      `json:"RuleAction"`
	Protocol      string      `json:"Protocol,omitempty"`
	PortRange     *portBounds `json:"PortRange,omitempty"`
}

type portBounds struct {
	From *int `json:"From,omitempty"`
	To   *int `json:"To,omitempty"`
}

// ecsRecord is an ECS service in awsvpc mode, as the AWS connector flattens it.
type ecsRecord struct {
	ServiceArn     string   `json:"serviceArn"`
	ServiceName    string   `json:"serviceName"`
	ClusterArn     string   `json:"clusterArn"`
	TaskRoleArn    string   `json:"taskRoleArn,omitempty"`
	AssignPublicIP string   `json:"assignPublicIp,omitempty"`
	SecurityGroups []string `json:"securityGroups,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
	TargetGroups   []string `json:"targetGroups,omitempty"`
}

// lbRecord is a load balancer with its listeners and target groups, as the AWS connector
// flattens describe-load-balancers, describe-listeners and describe-target-health.
type lbRecord struct {
	LoadBalancerArn   string     `json:"LoadBalancerArn"`
	LoadBalancerName  string     `json:"LoadBalancerName"`
	Type              string     `json:"Type"`
	Scheme            string     `json:"Scheme"`
	IPAddressType     string     `json:"IpAddressType,omitempty"`
	SecurityGroups    []string   `json:"SecurityGroups,omitempty"`
	AvailabilityZones []lbZone   `json:"AvailabilityZones,omitempty"`
	Listeners         []listener `json:"Listeners,omitempty"`
	TargetGroups      []tgRecord `json:"TargetGroups,omitempty"`
}

type lbZone struct {
	SubnetID string `json:"SubnetId"`
}

type listener struct {
	Protocol string `json:"Protocol"`
	Port     *int   `json:"Port,omitempty"`
}

type tgRecord struct {
	TargetGroupArn string   `json:"TargetGroupArn"`
	TargetType     string   `json:"TargetType"`
	Protocol       string   `json:"Protocol,omitempty"`
	Port           *int     `json:"Port,omitempty"`
	Targets        []target `json:"Targets"`
}

type target struct {
	ID   string `json:"Id"`
	Port *int   `json:"Port,omitempty"`
}

type sgRecord struct {
	GroupID       string         `json:"GroupId"`
	GroupName     string         `json:"GroupName,omitempty"`
	IpPermissions []ipPermission `json:"IpPermissions"`
}

type ipPermission struct {
	IpProtocol       string      `json:"IpProtocol"`
	FromPort         *int        `json:"FromPort,omitempty"`
	ToPort           *int        `json:"ToPort,omitempty"`
	IpRanges         []cidrV4    `json:"IpRanges,omitempty"`
	Ipv6Ranges       []cidrV6    `json:"Ipv6Ranges,omitempty"`
	UserIdGroupPairs []groupPair `json:"UserIdGroupPairs,omitempty"`
}

type cidrV4 struct {
	CidrIp string `json:"CidrIp"`
}

type cidrV6 struct {
	CidrIpv6 string `json:"CidrIpv6"`
}

type groupPair struct {
	GroupID string `json:"GroupId"`
}

type instRecord struct {
	InstanceID         string        `json:"InstanceId"`
	SubnetID           string        `json:"SubnetId,omitempty"`
	SecurityGroups     []groupPair   `json:"SecurityGroups,omitempty"`
	Tags               []tag         `json:"Tags,omitempty"`
	IamInstanceProfile *arnRef       `json:"IamInstanceProfile,omitempty"`
	PrivateIPAddress   string        `json:"PrivateIpAddress,omitempty"`
	PublicIPAddress    string        `json:"PublicIpAddress,omitempty"`
	IPv6Address        string        `json:"Ipv6Address,omitempty"`
	MetadataOptions    *metadataOpts `json:"MetadataOptions,omitempty"`
	// NetworkInterfaces are a live instance's, kept as read, or, in a plan, those besides the
	// ones it is reached through as its own, each reached on its own.
	NetworkInterfaces []eniRecord `json:"NetworkInterfaces,omitempty"`
}

// eniRecord is a network interface as describe-instances returns it within an instance. One
// the plan reaches the instance through carries the subnet and groups the plan gives it, and
// the network feed judges it on its own: by its subnet and groups - by its groups alone where
// it carries no subnet - on its addresses, with PrivateIpAddress saying they are known. A
// live instance's carry their addresses alone, which count as the instance's.
type eniRecord struct {
	Association      *assocRecord `json:"Association,omitempty"`
	IPv6Addresses    []v6Record   `json:"Ipv6Addresses,omitempty"`
	SubnetID         string       `json:"SubnetId,omitempty"`
	Groups           *[]groupPair `json:"Groups,omitempty"`
	PrivateIPAddress string       `json:"PrivateIpAddress,omitempty"`
}

type assocRecord struct {
	PublicIP string `json:"PublicIp"`
}

type v6Record struct {
	IPv6Address string `json:"Ipv6Address"`
}

type tag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

type arnRef struct {
	Arn string `json:"Arn"`
}

type metadataOpts struct {
	HTTPTokens string `json:"HttpTokens"`
}

type subnetRecord struct {
	SubnetID     string `json:"SubnetId"`
	RouteTableID string `json:"RouteTableId,omitempty"`
	NetworkACLID string `json:"NetworkAclId,omitempty"`
}

type rtRecord struct {
	RouteTableID string  `json:"RouteTableId"`
	Routes       []route `json:"Routes"`
}

type route struct {
	DestinationCidrBlock     string `json:"DestinationCidrBlock,omitempty"`
	DestinationIpv6CidrBlock string `json:"DestinationIpv6CidrBlock,omitempty"`
	GatewayID                string `json:"GatewayId,omitempty"`
	NatGatewayID             string `json:"NatGatewayId,omitempty"`
	TransitGatewayID         string `json:"TransitGatewayId,omitempty"`
	VpcPeeringConnID         string `json:"VpcPeeringConnectionId,omitempty"`
	EgressOnlyIGWID          string `json:"EgressOnlyInternetGatewayId,omitempty"`
}

type profileRecord struct {
	Arn   string `json:"Arn"`
	Roles []struct {
		Arn      string `json:"Arn"`
		RoleName string `json:"RoleName"`
	} `json:"Roles"`
}

// placeholderAddress stands for an address AWS assigns on apply. Its presence says the
// instance has one; cloudnet does not read the value.
const placeholderAddress = "(assigned on apply)"

// network builds the network feed of a view.
func (p *Plan) network(v View) (netBundle, []string) {
	b := netBundle{described: map[string]bool{}, address: map[string]string{}, behind: map[string]string{}}
	var notes []string
	groups := map[string]*sgRecord{}
	var order []string
	group := func(id string) *sgRecord {
		if g, ok := groups[id]; ok {
			return g
		}
		g := &sgRecord{GroupID: id, IpPermissions: []ipPermission{}}
		groups[id] = g
		order = append(order, id)
		return g
	}

	for _, r := range p.Resources(v, "aws_security_group", "aws_default_security_group") {
		if !r.Managed() {
			continue
		}
		g := group(p.id(v, r))
		// Shown only, settled or not: a group is found by its identifier (by name, nameOf).
		g.GroupName, _ = p.Single(v, r, "name")
		b.described[g.GroupID] = true
		// Without ingress blocks of its own, the attribute is computed from the rule
		// resources read below; only rules written into the group itself can be lost here.
		n, whole := p.Count(v, r, "ingress")
		for i := range n {
			perm, settled := p.ingressBlock(v, r, i)
			whole = whole && settled
			g.IpPermissions = append(g.IpPermissions, perm)
		}
		if !whole {
			notes = append(notes, r.Address+": its ingress rules are known only after apply")
		}
	}
	for _, r := range p.Resources(v, "aws_security_group_rule") {
		if !r.Managed() {
			continue
		}
		typ, settled := p.Single(v, r, "type")
		if !settled {
			notes = append(notes, r.Address+": whether it lets traffic in is known only after apply")
		}
		if typ != "ingress" {
			continue
		}
		sg, settled := p.Single(v, r, "security_group_id")
		if !settled || sg == "" {
			notes = append(notes, r.Address+": the group it opens is known only after apply")
			continue
		}
		// Unsettled, the protocol reads as every protocol and the range as every port: both
		// err toward reporting.
		proto, _ := p.Single(v, r, "protocol")
		perm := ipPermission{IpProtocol: protocol(proto)}
		perm.FromPort, perm.ToPort, _ = p.portRange(v, r, perm.IpProtocol) // unsettled: every port
		v4, v4Settled := p.All(v, r, "cidr_blocks")
		for _, c := range v4 {
			perm.IpRanges = append(perm.IpRanges, cidrV4{c})
		}
		v6, v6Settled := p.All(v, r, "ipv6_cidr_blocks")
		for _, c := range v6 {
			perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
		}
		if !v4Settled || !v6Settled {
			notes = append(notes, r.Address+": the addresses it admits are known only after apply")
		}
		src, srcSettled := p.Single(v, r, "source_security_group_id")
		if src != "" {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{src})
		}
		self, _, selfSettled := p.Flag(v, r, "self")
		if self {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{sg})
		}
		if !srcSettled || !selfSettled {
			notes = append(notes, r.Address+": the group it lets in is known only after apply")
		}
		g := group(sg)
		g.IpPermissions = append(g.IpPermissions, perm)
	}
	for _, r := range p.Resources(v, "aws_vpc_security_group_ingress_rule") {
		if !r.Managed() {
			continue
		}
		sg, settled := p.Single(v, r, "security_group_id")
		if !settled || sg == "" {
			notes = append(notes, r.Address+": the group it opens is known only after apply")
			continue
		}
		// Unsettled, the protocol reads as every protocol and the range as every port: both
		// err toward reporting.
		proto, _ := p.Single(v, r, "ip_protocol")
		perm := ipPermission{IpProtocol: protocol(proto)}
		perm.FromPort, perm.ToPort, _ = p.portRange(v, r, perm.IpProtocol) // unsettled: every port
		c4, v4 := p.Single(v, r, "cidr_ipv4")
		if c4 != "" {
			perm.IpRanges = append(perm.IpRanges, cidrV4{c4})
		}
		c6, v6 := p.Single(v, r, "cidr_ipv6")
		if c6 != "" {
			perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c6})
		}
		src, settled := p.Single(v, r, "referenced_security_group_id")
		if src != "" {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{src})
		}
		if !settled {
			notes = append(notes, r.Address+": the group it lets in is known only after apply")
		}
		if !v4 || !v6 {
			notes = append(notes, r.Address+": the addresses it admits are known only after apply")
		}
		g := group(sg)
		g.IpPermissions = append(g.IpPermissions, perm)
	}
	for _, id := range order {
		b.SecurityGroups = append(b.SecurityGroups, *groups[id])
	}

	// Route tables, and which subnet uses which.
	tables := map[string]*rtRecord{}
	var rtOrder []string
	table := func(id string) *rtRecord {
		if t, ok := tables[id]; ok {
			return t
		}
		t := &rtRecord{RouteTableID: id, Routes: []route{}}
		tables[id] = t
		rtOrder = append(rtOrder, id)
		return t
	}
	for _, r := range p.Resources(v, "aws_route_table", "aws_default_route_table") {
		if !r.Managed() {
			continue
		}
		id := p.id(v, r)
		// The VPC's main table, adopted: it is the table its VPC names, whatever the
		// resource's own id says before apply.
		if r.Type == "aws_default_route_table" {
			if main, settled := p.Single(v, r, "default_route_table_id"); settled && main != "" {
				id = main
			} else {
				notes = append(notes, r.Address+": the route table it adopts is known only after apply")
			}
		}
		t := table(id)
		n, settled := p.Count(v, r, "route")
		if !settled {
			notes = append(notes, r.Address+": its routes are known only after apply")
		}
		for i := range n {
			rr, settled := p.routeOf(v, r, "route", i)
			t.Routes = append(t.Routes, rr)
			if !settled {
				notes = append(notes, r.Address+": where a route of it leads is known only after apply")
			}
		}
	}
	for _, r := range p.Resources(v, "aws_route") {
		if !r.Managed() {
			continue
		}
		rt, settled := p.Single(v, r, "route_table_id")
		if !settled || rt == "" {
			notes = append(notes, r.Address+": the route table it adds to is known only after apply")
			continue
		}
		rr, settled := p.routeOf(v, r)
		if !settled {
			notes = append(notes, r.Address+": where it leads is known only after apply")
		}
		t := table(rt)
		t.Routes = append(t.Routes, rr)
	}
	for _, id := range rtOrder {
		b.RouteTables = append(b.RouteTables, *tables[id])
	}

	subnetTable := map[string]string{}
	for _, r := range p.Resources(v, "aws_route_table_association") {
		if !r.Managed() {
			continue
		}
		sn, settled := p.Single(v, r, "subnet_id")
		rt, rtSettled := p.Single(v, r, "route_table_id")
		if sn != "" && rt != "" {
			subnetTable[sn] = rt
		}
		if !settled || !rtSettled || rt == "" {
			notes = append(notes, r.Address+": the subnet it associates, or with which route table, is known only after apply")
		}
	}
	// A subnet with no association of its own uses its VPC's main route table. The
	// configuration names it when it manages it (aws_default_route_table, or a main
	// association); a VPC the plan creates without either gets AWS's own, which routes only
	// inside the VPC. Otherwise the main table is outside the plan, the subnet's routing
	// stays unknown, and the security groups alone decide - erring toward reporting.
	mainTable := map[string]string{} // VPC -> route table
	for _, r := range p.Resources(v, "aws_vpc") {
		if r.Managed() && contains(r.Actions, "create") && v == Planned {
			id := "rtb-" + plannedMark + r.Address + ".main"
			mainTable[p.id(v, r)] = id
			table(id)
		}
	}
	for _, r := range p.Resources(v, "aws_default_route_table") {
		// Unsettled, the VPC's main table stays outside the plan, which errs toward
		// reporting; the table it adopts is noted above.
		vpc, _ := p.Single(v, r, "vpc_id")
		main, _ := p.Single(v, r, "default_route_table_id") // unsettled: noted above
		if vpc != "" && main != "" && r.Managed() {
			mainTable[vpc] = main
		}
	}
	for _, r := range p.Resources(v, "aws_main_route_table_association") {
		if !r.Managed() {
			continue
		}
		vpc, vpcSettled := p.Single(v, r, "vpc_id")
		rt, rtSettled := p.Single(v, r, "route_table_id")
		if !vpcSettled || !rtSettled || vpc == "" || rt == "" {
			notes = append(notes, r.Address+": the VPC, or the route table it makes main, is known only after apply")
			continue
		}
		mainTable[vpc] = rt
	}
	b.RouteTables = b.RouteTables[:0]
	for _, id := range rtOrder {
		b.RouteTables = append(b.RouteTables, *tables[id])
	}

	publicOnLaunch := map[string]bool{}
	launchUnsettled := map[string]bool{} // subnets whether that hand out public addresses is known only after apply
	ipv6OnLaunch := map[string]bool{}    // subnets that give an instance launched in them an IPv6 address, or may
	subnetKnown := map[string]bool{}
	for _, r := range p.Resources(v, "aws_subnet", "aws_default_subnet") {
		id := p.id(v, r)
		subnetKnown[id] = true
		var settled bool
		publicOnLaunch[id], _, settled = p.Flag(v, r, "map_public_ip_on_launch")
		launchUnsettled[id] = !settled
		// Unsettled, it reads as giving one: the most it can be.
		assigns, _, settled := p.Flag(v, r, "assign_ipv6_address_on_creation")
		ipv6OnLaunch[id] = assigns || !settled
		if !r.Managed() {
			continue
		}
		rt := subnetTable[id]
		if rt == "" {
			// Unsettled, the VPC names no main table here: the subnet's routing stays
			// unknown, and the security groups alone decide, which errs toward reporting.
			vpc, _ := p.Single(v, r, "vpc_id")
			rt = mainTable[vpc]
		}
		b.Subnets = append(b.Subnets, subnetRecord{SubnetID: id, RouteTableID: rt})
	}
	// Associations of subnets the configuration does not manage still say how they route.
	for sn, rt := range subnetTable {
		if !subnetKnown[sn] {
			b.Subnets = append(b.Subnets, subnetRecord{SubnetID: sn, RouteTableID: rt})
		}
	}

	notes = append(notes, p.networkACLs(v, &b)...)
	notes = append(notes, p.loadBalancers(v, &b)...)
	notes = append(notes, p.ecsServices(v, &b)...)

	// Instance profiles, by name and ARN, and the role each carries.
	profileARN := map[string]string{}
	for _, r := range p.Resources(v, "aws_iam_instance_profile") {
		arn := p.arnOf(v, r)
		profileARN[p.nameOf(v, r)] = arn
		if !r.Managed() {
			continue
		}
		role, settled := p.Single(v, r, "role")
		if role == "" {
			if !settled {
				notes = append(notes, r.Address+": the role it holds is known only after apply")
			}
			continue
		}
		if a := p.mayName(v, "aws_iam_role", "name", roleName(role)); a != "" {
			notes = append(notes, r.Address+": the role it holds may be "+a+", whose name is known only after apply")
		}
		rec := profileRecord{Arn: arn}
		rec.Roles = append(rec.Roles, struct {
			Arn      string `json:"Arn"`
			RoleName string `json:"RoleName"`
		}{Arn: p.roleARN(v, role), RoleName: role})
		b.InstanceProfiles = append(b.InstanceProfiles, rec)
	}

	// Elastic IPs give an instance a public address whatever its subnet does: bound to it, or
	// to one of its network interfaces (iface.go) - the one AWS creates with it, which one
	// bound to the instance is bound to, or another, reached on its own through its subnet
	// and groups (carried).
	ifs := p.interfaces(v)
	// The instances the configuration manages, in either view: an interface attached to one
	// the plan replaces is attached to it as it was, not to one outside the plan. One the plan
	// forgets keeps running, outside it.
	managed := map[string]bool{}
	for _, view := range []View{Prior, Planned} {
		for _, r := range p.Resources(view, "aws_instance") {
			if r.Managed() && !contains(p.actions[r.Address], "forget") {
				managed[p.id(view, r)] = true
			}
		}
	}
	outsider := func(iface string) string {
		for _, inst := range ifs.attached[iface] {
			if !managed[inst] {
				return inst
			}
		}
		return ""
	}
	// What the plan does not describe, kept with the instance a route through it reaches.
	beyond := func(list *[]string, key, inst string) {
		*list = append(*list, key)
		b.behind[key] = inst
	}
	// A group, with what it lets in where the plan holds its rules, in one comparable string.
	rulesOf := func(id string) string {
		g := groups[id]
		if g == nil {
			return id
		}
		var perms []string
		for _, perm := range g.IpPermissions {
			j, _ := json.Marshal(perm)
			perms = append(perms, string(j))
		}
		slices.Sort(perms)
		return id + "=" + strings.Join(perms, ";")
	}
	// The groups of an interface, those it is created with and those added to it, and what
	// they let in, in one comparable string: what says, beside a note, that a note is due
	// again.
	ifaceGroups := func(iface string) string {
		var all []string
		if e := ifs.described[iface]; e != nil {
			all, _ = p.All(v, e, "security_groups") // settled or not: unsettled, the note on it stands, and the string only tells views apart
		}
		all = append(slices.Clone(all), ifs.groups[iface]...)
		slices.Sort(all)
		all = slices.Compact(all)
		for i, id := range all {
			all[i] = rulesOf(id)
		}
		return strings.Join(all, ",")
	}
	// Whether the internet may reach an interface the plan describes through its groups: one
	// of them lets it in, as the network feed reads them, or what one of them lets in - or
	// which they are - is not known here. Where none may, no address it has opens a route
	// from the internet.
	internetIn := func(iface string) bool {
		ids, settled := p.All(v, ifs.described[iface], "security_groups")
		ids = append(slices.Clone(ids), ifs.groups[iface]...)
		if !settled || len(ids) == 0 { // none, it is in its VPC's default group
			return true
		}
		for _, id := range ids {
			g := groups[id]
			if g == nil {
				return true
			}
			for _, perm := range g.IpPermissions {
				for _, c := range perm.IpRanges {
					if c.CidrIp == "0.0.0.0/0" {
						return true
					}
				}
			}
		}
		return false
	}
	// What the configuration binds an Elastic IP or an association to is what AWS binds;
	// what the provider reads back beside it follows that binding. Beside an interface the
	// plan does not describe, the instance read back is read as well, as the one the address
	// reaches. An Elastic IP an association binds is read from that association: one of the
	// plan, or one the plan removes.
	associated := map[string]bool{}
	for _, view := range []View{Prior, v} {
		for _, r := range p.Resources(view, "aws_eip_association") {
			if alloc, _ := p.Single(view, r, "allocation_id"); alloc != "" { // unsettled, no Elastic IP reads as associated
				associated[alloc] = true
			}
		}
	}
	eip := map[string]bool{}
	carried := map[string][]string{} // instance -> its interfaces, besides its own, an Elastic IP is bound to
	unattached := map[string]bool{}  // interfaces giving an address that the plan attaches to no instance
	addressing := map[string]bool{}  // interfaces giving an address, attached or not
	for _, bind := range []struct{ typ, attr, other, what string }{
		{"aws_eip", "instance", "network_interface", "instance"},
		{"aws_eip_association", "instance_id", "network_interface_id", "instance"},
		{"aws_eip", "network_interface", "instance", "network interface"},
		{"aws_eip_association", "network_interface_id", "instance_id", "network interface"},
	} {
		for _, r := range p.Resources(v, bind.typ) {
			if r.Managed() && !p.written(r, bind.attr) {
				readBack := bind.typ == "aws_eip" && associated[p.id(v, r)]
				if !readBack && p.written(r, bind.other) {
					readBack = true
					if bind.what == "instance" {
						iface, _ := p.Single(v, r, bind.other) // settled or not: unsettled, it is noted where that binding is read
						readBack = iface == "" || ifs.described[iface] != nil || IsPlaceholder(iface)
					}
				}
				if readBack {
					continue
				}
			}
			to, settled := p.Single(v, r, bind.attr)
			if !settled && r.Managed() {
				notes = append(notes, r.Address+": the "+bind.what+" it addresses is known only after apply")
			}
			to = ifs.named(to)
			switch {
			case to == "":
			case bind.what == "instance" || ifs.instances[to]:
				// An instance's interface written by count.index or each.key: the plan records
				// the whole instance, which reads as its identifier.
				eip[to] = true
				// Bound to an instance outside the plan, the address is that one's (outside).
				// One the plan creates is among those it manages.
				if !managed[to] && r.Managed() {
					beyond(&b.foreignInst, r.Address+"\x00\x00"+to+"\x00direct\x00", to)
				}
			default:
				addressing[to] = true
				if len(ifs.attached[to]) == 0 {
					unattached[to] = true
					// One the plan does not describe may be attached to an instance outside it,
					// or to one of its own (outside): the one read back beside it, where it is.
					if ifs.described[to] == nil && !IsPlaceholder(to) && r.Managed() {
						inst, _ := p.Single(v, r, bind.other) // unsettled: "", any instance
						beyond(&b.foreignEIP, r.Address+"\x00"+to, inst)
					}
				}
				for _, inst := range ifs.attached[to] {
					switch {
					case !managed[inst]:
						// Attached to an instance outside the plan, the address is that one's
						// (outside).
						if r.Managed() {
							beyond(&b.foreignInst, r.Address+"\x00"+to+"\x00"+inst+"\x00bound\x00"+ifaceGroups(to), inst)
						}
					case ifs.own[to]:
						eip[inst] = true
					case !slices.Contains(carried[inst], to):
						carried[inst] = append(carried[inst], to)
					}
				}
			}
		}
	}
	// A group added to an interface the plan neither describes nor attaches may be added to
	// an instance's outside it, or to one of its own; added to one attached to an instance
	// outside the plan, it is that one's (outside).
	notes = append(notes, ifs.notes...)
	for _, g := range ifs.grouped {
		if len(ifs.attached[g.iface]) == 0 && ifs.described[g.iface] == nil && !IsPlaceholder(g.iface) {
			beyond(&b.foreignSG, g.address+"\x00"+g.iface+"\x00"+rulesOf(g.group), "")
		}
		if inst := outsider(g.iface); inst != "" {
			beyond(&b.foreignInst, g.address+"\x00"+g.iface+"\x00"+inst+"\x00grouped\x00"+rulesOf(g.group), inst)
		}
	}
	// And an interface the plan does not describe that it attaches to an instance outside it:
	// what that interface gives the instance is not the plan's to say (outside).
	for _, a := range ifs.attachments {
		if ifs.described[a.iface] == nil && !managed[a.instance] {
			beyond(&b.foreignInst, a.address+"\x00"+a.iface+"\x00"+a.instance+"\x00attached\x00"+ifaceGroups(a.iface), a.instance)
		}
	}
	// Whether an interface has an IPv6 address: one it asks for - a count above 0, addresses,
	// a list, prefixes - or, for one the plan creates asking for none, one its subnet gives on
	// creation: the provider then asks AWS for nothing, and AWS follows the subnet, as for an
	// instance launched in it. Where that subnet's setting is unsettled, or the subnet is none
	// the plan describes, it reads as having one, which errs toward reporting. One that exists
	// has the ones it was given. Read once for each interface, and noted where unsettled.
	v6Of := map[string]bool{}
	ifaceV6 := func(iface string, e *Resource) bool {
		if has, read := v6Of[iface]; read {
			return has
		}
		count, _, countSettled := p.Number(v, e, "ipv6_address_count")
		prefixes, _, prefixesSettled := p.Number(v, e, "ipv6_prefix_count")
		addrs, addrsSettled := p.All(v, e, "ipv6_addresses")
		list, listSettled := p.All(v, e, "ipv6_address_list")
		pfx, pfxSettled := p.All(v, e, "ipv6_prefixes")
		has := count > 0 || prefixes > 0 || len(addrs) > 0 || len(list) > 0 || len(pfx) > 0
		if !countSettled || !prefixesSettled || !addrsSettled || !listSettled || !pfxSettled {
			notes = append(notes, e.Address+": whether it has an IPv6 address is known only after apply")
		}
		if !has && v == Planned && contains(e.Actions, "create") {
			sn, snSettled := p.Single(v, e, "subnet_id")
			has = !snSettled || !subnetKnown[sn] || ipv6OnLaunch[sn]
		}
		v6Of[iface] = has
		return has
	}
	// And so with an interface with an IPv6 address, or the public address a data source shows
	// of it, where an attachment the plan does not settle may be what attaches it, or where it
	// is attached to an instance outside the plan, whose address it then is (outside). Its
	// IPv6 address is read there alone; one attached to an instance of the plan is read with
	// that instance, below.
	// A data source read while planning - the state the plan starts from holds it - tells
	// the addresses of the interface it reads, whatever else describes it (told).
	public, told := map[string]bool{}, map[string]bool{}
	for _, r := range p.Resources(v, "aws_network_interface") {
		id := p.id(v, r)
		if !r.Managed() {
			if ip, settled := p.Single(v, r, "association", 0, "public_ip"); ip != "" || !settled {
				public[id], addressing[id] = true, true
			}
			told[id] = told[id] || p.byAddr[Prior][r.Address] != nil
		}
		inst := outsider(id)
		if len(ifs.loose) == 0 && inst == "" {
			continue
		}
		v6 := ifaceV6(id, r)
		if !v6 && !public[id] {
			continue
		}
		addressing[id] = true
		if len(ifs.attached[id]) == 0 {
			unattached[id] = true
		}
		if what := "v6"; inst != "" {
			if !v6 {
				what = "public"
			}
			beyond(&b.foreignInst, r.Address+"\x00"+id+"\x00"+inst+"\x00"+what+"\x00"+ifaceGroups(id), inst)
		}
	}
	// An interface the plan describes, attached to an instance outside it, giving no address:
	// what reaches that instance through it, from the instances of the plan, is not the
	// plan's to say (outside). One giving an address is noted above, with that address. And
	// one the plan manages, giving an address, that it attaches to no instance: what the
	// address leads to, if anything, is not the plan's to say either. It is noted where it is
	// new, or where its groups change: attached to nothing, nothing lies beyond it. One that an
	// attachment the plan does not settle may attach is noted with that attachment, below.
	for _, r := range p.Resources(v, "aws_network_interface") {
		id := p.id(v, r)
		if ifs.described[id] != r {
			continue
		}
		for _, inst := range ifs.attached[id] {
			switch key := r.Address + "\x00" + id + "\x00" + inst + "\x00joined\x00" + ifaceGroups(id); {
			case managed[inst]:
			case addressing[id]:
				b.quiet = append(b.quiet, key)
			default:
				beyond(&b.foreignInst, key, inst)
			}
		}
		if r.Managed() && len(ifs.attached[id]) == 0 && (addressing[id] || ifaceV6(id, r)) {
			addressing[id], unattached[id] = true, true
			if !slices.ContainsFunc(ifs.loose, func(l looseAttachment) bool { return l.iface == id || l.iface == "" }) {
				b.foreignInst = append(b.foreignInst, r.Address+"\x00"+id+"\x00\x00alone\x00"+ifaceGroups(id))
			}
		}
	}
	// An attachment the plan does not settle may attach an interface - whatever it was
	// attached to before - to an instance that cannot be told, one outside the plan among
	// them: whatever addresses the interface has, shown or not, and whatever its groups let
	// in and out, are then that instance's. How the configuration writes the attachment does
	// not say which instance: the plan drops a constant written beside a reference.
	noted := map[string]bool{}
	for _, l := range ifs.loose {
		if !noted[l.note] {
			noted[l.note] = true
			notes = append(notes, l.note)
		}
	}
	// Subnets the internet reaches no address in, as the network feed reads them: the route
	// table they use, which the plan describes, has no default route through an internet
	// gateway. Any other may be reached.
	unrouted := map[string]bool{}
	tableIGW, tableKnown := map[string]bool{}, map[string]bool{}
	for _, t := range b.RouteTables {
		tableKnown[t.RouteTableID] = true
		for _, rr := range t.Routes {
			if strings.HasPrefix(rr.GatewayID, "igw-") && rr.DestinationCidrBlock == "0.0.0.0/0" {
				tableIGW[t.RouteTableID] = true
			}
		}
	}
	for _, sn := range b.Subnets {
		if t := sn.RouteTableID; t != "" && tableKnown[t] && !tableIGW[t] {
			unrouted[sn.SubnetID] = true
		}
	}
	// Groups named, as an instance outside a VPC names them, by name: the one configured,
	// or the stand-in for one AWS generates (nameOf), which a reference to it reads.
	groupByName := map[string]string{}
	for _, r := range p.Resources(v, "aws_security_group") {
		groupByName[p.nameOf(v, r)] = p.id(v, r)
	}

	for _, r := range p.Resources(v, "aws_instance") {
		if !r.Managed() {
			continue
		}
		id := p.id(v, r)
		b.address[id] = r.Address
		// Unsettled, the subnet is none the plan holds: no address is told from it, and the
		// security groups alone decide, which errs toward reporting.
		sub, _ := p.Single(v, r, "subnet_id")
		rec := instRecord{InstanceID: id, SubnetID: sub}
		groupIDs, whole := p.All(v, r, "vpc_security_group_ids")
		if len(groupIDs) == 0 {
			names, namesWhole := p.All(v, r, "security_groups")
			whole = whole && namesWhole
			for _, name := range names {
				switch id := groupByName[name]; {
				case id != "":
					groupIDs = append(groupIDs, id)
				case strings.HasPrefix(name, "sg-"):
					groupIDs = append(groupIDs, name)
				case p.unsettled(r, "security_groups"):
					whole = false // followed to a name no group of the plan has
				}
			}
		}
		// Naming none, and launched with no interface of its own, it is in its VPC's default
		// group, whose rules the plan does not hold, whatever groups are added to its interface.
		inDefault := len(groupIDs) == 0 && len(ifs.launched[id]) == 0
		// The groups added to the interface AWS creates with it are the instance's too.
		for _, sg := range ifs.groups[ifs.primary[id]] {
			if !slices.Contains(groupIDs, sg) {
				groupIDs = append(groupIDs, sg)
			}
		}
		// One that exists is judged by what the provider reads back of it, with the groups and
		// IPv6 addresses the plan gives the interface it was launched with, where the plan
		// describes that one. One the plan launches with interfaces of its own has theirs, its
		// primary among them: in more than one subnet, or in one the plan does not say, it is
		// in none the plan holds, and the groups alone decide, which errs toward reporting.
		whole = whole && !ifs.blind[id]
		// The groups of an interface it is reached through as its own are its own: none at
		// all, it is in its VPC's default group, which the plan does not say.
		own := func(e *Resource) {
			groups, settled := p.All(v, e, "security_groups")
			if !settled || len(groups) == 0 {
				notes = append(notes, e.Address+": its security groups are known only after apply")
			}
			for _, sg := range groups {
				if !slices.Contains(groupIDs, sg) {
					groupIDs = append(groupIDs, sg)
				}
			}
		}
		created := v == Planned && contains(r.Actions, "create")
		var lead []string
		if created {
			lead = ifs.launched[id]
		}
		subnets := map[string]bool{}
		if len(lead) == 0 {
			subnets[sub] = true
		}
		type foreignIface struct{ iface, how string }
		var foreign []foreignIface
		viaV6, leadEIP := false, false // an IPv6 address of one of those, an Elastic IP bound to one
		for _, iface := range lead {
			leadEIP = leadEIP || slices.Contains(carried[id], iface)
			for _, sg := range ifs.groups[iface] {
				if !slices.Contains(groupIDs, sg) {
					groupIDs = append(groupIDs, sg)
				}
			}
			e := ifs.described[iface]
			if e == nil {
				subnets[""] = true
				how := "launched"
				if slices.Contains(carried[id], iface) {
					how = "bound"
				}
				foreign = append(foreign, foreignIface{iface, how})
				continue
			}
			viaV6 = ifaceV6(iface, e) || viaV6
			sn, settled := p.Single(v, e, "subnet_id")
			if !settled {
				sn = ""
			}
			subnets[sn] = true
			own(e)
		}
		if e := ifs.described[ifs.primary[id]]; e != nil {
			own(e)
			viaV6 = ifaceV6(ifs.primary[id], e) || viaV6
		}
		if rec.SubnetID = ""; len(subnets) == 1 {
			for sn := range subnets {
				rec.SubnetID = sn
			}
		}
		for _, sg := range groupIDs {
			rec.SecurityGroups = append(rec.SecurityGroups, groupPair{sg})
		}
		// No group at all, an instance is in its VPC's default one, which the plan does not
		// say: AWS puts every instance in a group, and the provider names none unless the
		// configuration does - an empty list names none.
		if !whole || len(groupIDs) == 0 || inDefault {
			notes = append(notes, r.Address+": its security groups are known only after apply")
		}
		// Its other interfaces: those it is launched with besides, those attached to it, and
		// those an Elastic IP bound to it is bound to. Each is reached on its own, through its
		// subnet and groups: from the internet where it gives the instance an address - an
		// Elastic IP bound to it, an IPv6 address, the public address a data source shows of
		// it - and from other instances in any case. One the plan does not describe is reached
		// through the groups added to it, by the Elastic IP bound to it, and may give any
		// address through any other group (outside).
		var others []string
		for _, iface := range slices.Concat(ifs.launched[id], carried[id], ifs.of[id]) {
			if iface != ifs.primary[id] && !slices.Contains(lead, iface) && !slices.Contains(others, iface) {
				others = append(others, iface)
			}
		}
		for _, iface := range others {
			e := ifs.described[iface]
			bound := slices.Contains(carried[id], iface)
			if e == nil {
				if IsPlaceholder(iface) {
					continue
				}
				how := "attached"
				switch {
				case bound:
					how = "bound"
				case slices.Contains(ifs.launched[id], iface):
					how = "launched"
				}
				foreign = append(foreign, foreignIface{iface, how})
				pairs := []groupPair{}
				for _, sg := range ifs.groups[iface] {
					if !slices.Contains(pairs, groupPair{sg}) {
						pairs = append(pairs, groupPair{sg})
					}
				}
				ni := eniRecord{Groups: &pairs, PrivateIPAddress: placeholderAddress}
				if bound {
					ni.Association = &assocRecord{placeholderAddress}
				}
				rec.NetworkInterfaces = append(rec.NetworkInterfaces, ni)
				continue
			}
			v4 := bound || public[iface]
			v6 := ifaceV6(iface, e)
			sn, settled := p.Single(v, e, "subnet_id")
			if !settled {
				sn = ""
			}
			// None at all, it is in its VPC's default group, which the plan does not say.
			groups, settled := p.All(v, e, "security_groups")
			if !settled || len(groups) == 0 {
				notes = append(notes, e.Address+": its security groups are known only after apply")
			}
			pairs := []groupPair{}
			for _, sg := range slices.Concat(groups, ifs.groups[iface]) {
				if !slices.Contains(pairs, groupPair{sg}) {
					pairs = append(pairs, groupPair{sg})
				}
			}
			ni := eniRecord{SubnetID: sn, Groups: &pairs, PrivateIPAddress: placeholderAddress}
			if v4 {
				ni.Association = &assocRecord{placeholderAddress}
			}
			// One there before the plan may carry an address bound to it outside the plan - an
			// Elastic IP - which the resource does not show, and a data source read while
			// planning does (told): where the internet may reach it through its subnet and
			// groups, and the plan attaches it to the instance, changes its groups or what lies
			// beyond the instance, where that address leads is not known (outside). One the
			// plan creates has no address but the plan's.
			if e.Managed() && !v4 && !told[iface] && (v == Prior || !contains(e.Actions, "create")) && !unrouted[sn] && internetIn(iface) {
				beyond(&b.foreignInst, e.Address+"\x00"+iface+"\x00"+r.Address+"\x00before\x00"+ifaceGroups(iface), id)
			}
			if v6 {
				ni.IPv6Addresses = []v6Record{{placeholderAddress}}
			}
			rec.NetworkInterfaces = append(rec.NetworkInterfaces, ni)
		}
		tags, settled := p.Tags(v, r)
		rec.Tags = tagList(tags)
		if !settled {
			notes = append(notes, r.Address+": its tags are known only after apply")
		}
		prof, settled := p.Single(v, r, "iam_instance_profile")
		if !settled {
			notes = append(notes, r.Address+": its instance profile is known only after apply")
		}
		if prof != "" {
			arn := profileARN[prof]
			if arn == "" {
				if a := p.mayName(v, "aws_iam_instance_profile", "name", prof); a != "" {
					notes = append(notes, r.Address+": the instance profile it names may be "+a+", whose name is known only after apply")
				}
				arn = "arn:aws:iam::" + p.accountOr() + ":instance-profile/" + prof
			}
			rec.IamInstanceProfile = &arnRef{arn}
		}
		// Unsettled, IMDSv2 reads as not required, which errs toward reporting.
		if tokens, _ := p.Single(v, r, "metadata_options", 0, "http_tokens"); tokens != "" {
			rec.MetadataOptions = &metadataOpts{HTTPTokens: tokens}
		}
		// Reached through an interface the plan does not describe, with the groups added to it
		// and the profile the instance holds: noted again where either changes.
		profile := ""
		if rec.IamInstanceProfile != nil {
			profile = rec.IamInstanceProfile.Arn
		}
		for _, f := range foreign {
			beyond(&b.foreignIface, r.Address+"\x00"+f.iface+"\x00"+f.how+"\x00"+ifaceGroups(f.iface)+"\x00"+profile, id)
		}
		// Addresses: what the instance has, when AWS already gave it; otherwise what it
		// will get - a public address when it asks for one, when an Elastic IP is bound
		// to it, or when its subnet hands them out. When none of that can be told - as when
		// whether it asks, or whether its subnet hands them out, is known only after apply
		// - no address is recorded and the security groups alone decide.
		pub, pubKnown := p.Assigned(v, r, "public_ip")
		assoc, assocKnown, assocSettled := p.Flag(v, r, "associate_public_ip_address")
		// Launched with an interface the plan does not create, it is judged by its groups
		// alone: no address is told from the plan.
		held := false
		for _, iface := range ifs.launched[id] {
			if e := ifs.described[iface]; e == nil || !contains(e.Actions, "create") {
				held = true
			}
		}
		// Changed in place, it keeps an address it has: the provider marks it known only after
		// apply on a change that stops the instance, and an Elastic IP bound to it - wherever
		// that was made - stays bound.
		kept := ""
		if was := p.byAddr[Prior][r.Address]; !pubKnown && v == Planned && was != nil && !contains(r.Actions, "create") {
			kept, _ = p.Assigned(Prior, was, "public_ip") // settled in the state the plan starts from
		}
		addressed := true
		switch {
		case eip[id] || leadEIP || (assocKnown && assoc):
			pub = placeholderAddress
		case pubKnown:
			// AWS already said: an address, or none.
		case !assocSettled || held:
			addressed = false
		case kept != "":
			pub = kept
		case assocKnown && !assoc:
			pub = ""
		case subnetKnown[rec.SubnetID] && publicOnLaunch[rec.SubnetID]:
			pub = placeholderAddress
		case subnetKnown[rec.SubnetID] && launchUnsettled[rec.SubnetID]:
			addressed = false
		case subnetKnown[rec.SubnetID]:
			pub = "" // its subnet hands out none
		default:
			addressed = false
		}
		if addressed {
			rec.PublicIPAddress = pub
			// Unsettled, it is an address assigned on apply, which the placeholder stands for.
			rec.PrivateIPAddress, _ = p.Assigned(v, r, "private_ip")
			if rec.PrivateIPAddress == "" {
				rec.PrivateIPAddress = placeholderAddress
			}
		}
		count, _, countSettled := p.Number(v, r, "ipv6_address_count")
		if count > 0 {
			rec.IPv6Address = placeholderAddress
		}
		v6, v6Settled := p.All(v, r, "ipv6_addresses")
		if len(v6) > 0 {
			rec.IPv6Address = v6[0]
		}
		if !countSettled || !v6Settled {
			notes = append(notes, r.Address+": whether it has an IPv6 address is known only after apply")
		}
		if rec.IPv6Address == "" && viaV6 {
			rec.IPv6Address = placeholderAddress
		}
		// One the plan launches with no IPv6 address of its own gets one from its subnet where
		// the subnet gives them on creation: the provider asks AWS for addresses only where
		// the configuration names some or a count above 0, and AWS otherwise follows the
		// subnet. Where the subnet's setting is unsettled, or the subnet is none the plan
		// describes, it reads as getting one, which errs toward reporting. The subnet is the
		// one it names: launched with interfaces of its own, it names none, and those
		// interfaces' addresses, read above, are its own.
		launched := v == Planned && contains(r.Actions, "create")
		if launched && rec.IPv6Address == "" && len(ifs.launched[id]) == 0 && (!subnetKnown[sub] || ipv6OnLaunch[sub]) {
			rec.IPv6Address = placeholderAddress
		}
		b.Instances = append(b.Instances, rec)
	}
	return b, notes
}

func (p *Plan) accountOr() string {
	if p.Account != "" {
		return p.Account
	}
	return "planned"
}

// roleARN turns what names a role - its name, as an instance profile or an attachment
// writes it, or its ARN - into its ARN: the configuration's own role when it manages one
// of that name, otherwise the ARN AWS would give a role of that name at the root path.
func (p *Plan) roleARN(v View, nameOrARN string) string {
	if strings.HasPrefix(nameOrARN, "arn:") {
		return nameOrARN
	}
	// Indexed once per view: every profile and attachment names a role, and looking each
	// up among all the roles would cost the square of the plan.
	byName, ok := p.roles[v]
	if !ok {
		byName = map[string]string{}
		for _, r := range p.Resources(v, "aws_iam_role") {
			if name := p.nameOf(v, r); byName[name] == "" {
				byName[name] = p.arnOf(v, r)
			}
		}
		p.roles[v] = byName
	}
	if arn := byName[nameOrARN]; arn != "" {
		return arn
	}
	return "arn:aws:iam::" + p.accountOr() + ":role/" + nameOrARN
}

// ingressBlock reads the inline ingress block i of a security group, and whether the plan
// settles all of it: a block written from what is known only after apply - or written in
// a dynamic block - can let in more than it reads as.
func (p *Plan) ingressBlock(v View, r *Resource, i int) (perm ipPermission, settled bool) {
	proto, protoSettled := p.Single(v, r, "ingress", i, "protocol")
	perm.IpProtocol = protocol(proto)
	var portsSettled bool
	perm.FromPort, perm.ToPort, portsSettled = p.portRange(v, r, perm.IpProtocol, "ingress", i)
	v4, v4Settled := p.All(v, r, "ingress", i, "cidr_blocks")
	for _, c := range v4 {
		perm.IpRanges = append(perm.IpRanges, cidrV4{c})
	}
	v6, v6Settled := p.All(v, r, "ingress", i, "ipv6_cidr_blocks")
	for _, c := range v6 {
		perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
	}
	groups, groupsSettled := p.All(v, r, "ingress", i, "security_groups")
	for _, sg := range groups {
		perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{sg})
	}
	self, _, selfSettled := p.Flag(v, r, "ingress", i, "self")
	if self {
		perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{p.id(v, r)})
	}
	return perm, protoSettled && portsSettled && v4Settled && v6Settled && groupsSettled && selfSettled
}

// routeOf is a route: an aws_route, or the route block at path in a route table, which
// names its destination without the prefix. It is settled when the plan says what the
// route matches and where it leads.
func (p *Plan) routeOf(v View, r *Resource, path ...any) (rr route, settled bool) {
	settled, dest := true, "destination_"
	if len(path) > 0 {
		dest = ""
	}
	s := func(attr string) string {
		x, ok := p.Single(v, r, append(path[:len(path):len(path)], attr)...)
		settled = settled && ok
		return x
	}
	rr = route{
		DestinationCidrBlock:     s(dest + "cidr_block"),
		DestinationIpv6CidrBlock: s(dest + "ipv6_cidr_block"),
		GatewayID:                s("gateway_id"),
		NatGatewayID:             s("nat_gateway_id"),
		TransitGatewayID:         s("transit_gateway_id"),
		VpcPeeringConnID:         s("vpc_peering_connection_id"),
		EgressOnlyIGWID:          s("egress_only_gateway_id"),
	}
	return rr, settled
}

// protocol turns Terraform's spelling of a protocol into EC2's: "-1" and "all" are every
// protocol, the rest pass as they are.
func protocol(p string) string {
	switch strings.ToLower(p) {
	case "", "-1", "all":
		return "-1"
	}
	return strings.ToLower(p)
}

// portRange reads the port range of a rule, or of the rule block at path, and whether the
// plan settles it; every protocol has no range, and neither has a rule whose range is not
// there: both read as every port.
func (p *Plan) portRange(v View, r *Resource, proto string, path ...any) (from, to *int, settled bool) {
	if proto == "-1" {
		return nil, nil, true // every port, whatever the range says
	}
	at := func(attr string) []any { return append(path[:len(path):len(path)], attr) }
	f, fok, fSettled := p.Number(v, r, at("from_port")...)
	t, tok, tSettled := p.Number(v, r, at("to_port")...)
	if !fok || !tok {
		return nil, nil, fSettled && tSettled
	}
	return &f, &t, fSettled && tSettled
}

func toInt(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case string:
		n, err := strconv.Atoi(t)
		return n, err == nil
	}
	return 0, false
}

func tagList(m map[string]string) []tag {
	var out []tag
	for k, v := range m {
		out = append(out, tag{Key: k, Value: v})
	}
	sortTags(out)
	return out
}

func sortTags(t []tag) {
	for i := 1; i < len(t); i++ {
		for j := i; j > 0 && t[j].Key < t[j-1].Key; j-- {
			t[j], t[j-1] = t[j-1], t[j]
		}
	}
}

// unchangedExposure lists the instances present in both states whose exposure the plan
// leaves as it was: the same subnet with the same routes, the same groups with the same
// rules, the same addresses.
func unchangedExposure(prior, planned netBundle) []string {
	was := map[string]string{}
	before := indexNet(prior)
	for _, inst := range prior.Instances {
		was[inst.InstanceID] = before.exposureInputs(inst)
	}
	after := indexNet(planned)
	var out []string
	for _, inst := range planned.Instances {
		if fp, ok := was[inst.InstanceID]; ok && fp == after.exposureInputs(inst) {
			out = append(out, inst.InstanceID)
		}
	}
	return out
}

// netIndex is a view's network keyed for lookup: built once, so that comparing every
// instance stays linear in the size of the plan - which its author writes - and not in its
// square.
type netIndex struct {
	groups  map[string]sgRecord
	tableOf map[string]string  // subnet -> route table
	routes  map[string][]route // route table -> routes
	aclOf   map[string]string  // subnet -> network ACL
	entries map[string][]naclEntry
}

func indexNet(b netBundle) netIndex {
	ix := netIndex{groups: map[string]sgRecord{}, tableOf: map[string]string{}, routes: map[string][]route{},
		aclOf: map[string]string{}, entries: map[string][]naclEntry{}}
	for _, g := range b.SecurityGroups {
		ix.groups[g.GroupID] = g
	}
	for _, sn := range b.Subnets {
		ix.tableOf[sn.SubnetID] = sn.RouteTableID
		ix.aclOf[sn.SubnetID] = sn.NetworkACLID
	}
	for _, t := range b.RouteTables {
		ix.routes[t.RouteTableID] = t.Routes
	}
	for _, a := range b.NetworkACLs {
		ix.entries[a.NetworkACLID] = a.Entries
	}
	return ix
}

// exposureInputs is everything the network feed decides an instance's exposure from, in
// one comparable string: for the instance, and for each interface reached on its own, the
// subnet with its routes and network ACL, the groups with their rules, and the addresses.
func (ix netIndex) exposureInputs(inst instRecord) string {
	side := func(subnet string, groups []groupPair, public, private, v6 bool) map[string]any {
		var routes []route
		if rt, ok := ix.tableOf[subnet]; ok {
			routes = ix.routes[rt]
		}
		var ids []string
		for _, g := range groups {
			ids = append(ids, g.GroupID)
		}
		sort.Strings(ids)
		var perms []sgRecord
		for _, id := range ids {
			perms = append(perms, ix.groups[id])
		}
		var acl []naclEntry
		if id := ix.aclOf[subnet]; id != "" {
			acl = ix.entries[id]
		}
		return map[string]any{"subnet": subnet, "groups": perms, "routes": routes, "acl": acl,
			"public": public, "private": private, "v6": v6}
	}
	sides := []map[string]any{side(inst.SubnetID, inst.SecurityGroups, inst.PublicIPAddress != "", inst.PrivateIPAddress != "", inst.IPv6Address != "")}
	for _, ni := range inst.NetworkInterfaces {
		if ni.Groups != nil {
			sides = append(sides, side(ni.SubnetID, *ni.Groups, ni.Association != nil, ni.PrivateIPAddress != "", len(ni.IPv6Addresses) > 0))
		}
	}
	fp, _ := json.Marshal(sides)
	return string(fp)
}

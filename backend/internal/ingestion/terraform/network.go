package terraform

import (
	"cmp"
	"encoding/json"
	"maps"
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
	VPCs             []vpcRecord     `json:"vpcs,omitempty"`
	// What a live read of the account carries and a plan does not: kept as read, so the
	// account's network passes through to cloudnet whole when the plan is laid over it.
	Provider    string          `json:"provider,omitempty"`
	VPCPeerings json.RawMessage `json:"vpc_peerings,omitempty"`

	// described are the security groups, route tables, network ACLs, load balancers and
	// target groups the view holds in full - those the configuration manages - rather than
	// only rules, routes, listeners or targets added to them; address is each instance's block in the
	// configuration.
	described map[string]bool
	address   map[string]string
	// looseGroups are target groups that gain targets and that no load balancer of the
	// view forwards to; unknownTask are the ECS services (address, ARN and task
	// definition) whose task definition is not in the plan, and guessedTask those of them, by
	// ARN, taken to have the role another revision of it gives; foreignIface are the instances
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
	//
	// unknownTemplate is, for an instance launched from a template outside the plan that
	// gives it its instance profile, which template. nextTask are the services that keep the
	// definition they run while the plan registers another of its family, and taskRoles the
	// roles, by ARN, the definitions of the state give.
	looseGroups     []tgRecord
	unknownTask     []string
	guessedTask     map[string]bool
	nextTask        []nextTask
	taskRoles       map[string]bool
	unknownTemplate map[string]string
	foreignIface    []string
	foreignEIP      []string
	foreignSG       []string
	foreignInst     []string
	quiet           []string
	behind          map[string]string
	templates       map[string]string // the profile each launch template of the plan gives, by its id and name
	// mains is the main route table of each VPC the view says it of: the one a subnet with no
	// association of its own uses. onMain are the subnets read as using it because the
	// configuration associates them with none, where another may have, and assumed those of
	// them it does not route to the internet by every address family. leftTable and leftACL
	// are the subnets the plan takes off a route table, or out of a network ACL, without
	// putting them in another: AWS then has them use their VPC's own, main and default.
	// adopted is what the configuration takes over without the plan saying which it is, by the
	// placeholder it goes by: a default security group, or the default VPC, with the group,
	// table and ACL it came with, and its subnets. takenOver are the groups it takes over in
	// this plan. noV6 are the subnets and the VPCs with no IPv6 range.
	mains     map[string]string
	onMain    map[string]bool
	assumed   map[string]bool
	leftTable map[string]string
	// vpcOf is the VPC of each subnet, route table and network ACL the view says it of, and defaults the default security
	// group of each VPC, where the configuration holds it. unnamed are the ECS services that
	// name no security group, which are in that one.
	vpcOf     map[string]string
	defaults  map[string]string
	unnamed   map[string]bool
	leftACL   map[string]string
	adopted   map[string]bool
	takenOver map[string]bool
	noV6      map[string]bool
	// TargetGroups are those of the account no load balancer forwards to. A live read
	// carries them, and no feed reads them.
	TargetGroups []tgRecord `json:"target_groups,omitempty"`
	// targetGroups are the target groups the configuration defines: described where it says
	// what is in them. prefixLists are the prefix lists it holds, with their addresses.
	targetGroups map[string]bool
	prefixLists  prefixLists
	// looseRules and looseRoutes say that a rule of a security group, or a route of a route
	// table, is known only after apply.
	looseRules, looseRoutes bool
}

// vpcRecord is what a VPC gives the subnets that name nothing of their own: its main route
// table and its default network ACL. A live read carries it.
type vpcRecord struct {
	VpcID               string `json:"VpcId"`
	MainRouteTableID    string `json:"MainRouteTableId,omitempty"`
	DefaultNetworkACLID string `json:"DefaultNetworkAclId,omitempty"`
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
	Registries     []string `json:"serviceRegistries,omitempty"` // Cloud Map services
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

// key tells the listeners of a load balancer apart: AWS keeps one for each protocol and port.
func (l listener) key() string {
	if l.Port == nil {
		return strings.ToUpper(l.Protocol)
	}
	return strings.ToUpper(l.Protocol) + ":" + strconv.Itoa(*l.Port)
}

type tgRecord struct {
	TargetGroupArn string   `json:"TargetGroupArn"`
	TargetType     string   `json:"TargetType"`
	Protocol       string   `json:"Protocol,omitempty"`
	Port           *int     `json:"Port,omitempty"`
	VpcID          string   `json:"VpcId,omitempty"`
	Targets        []target `json:"Targets"`
}

type target struct {
	ID   string `json:"Id"`
	Port *int   `json:"Port,omitempty"`
}

type sgRecord struct {
	GroupID       string         `json:"GroupId"`
	GroupName     string         `json:"GroupName,omitempty"`
	VpcID         string         `json:"VpcId,omitempty"` // of a live read
	IpPermissions []ipPermission `json:"IpPermissions"`
}

type ipPermission struct {
	IpProtocol       string      `json:"IpProtocol"`
	FromPort         *int        `json:"FromPort,omitempty"`
	ToPort           *int        `json:"ToPort,omitempty"`
	IpRanges         []cidrV4    `json:"IpRanges,omitempty"`
	Ipv6Ranges       []cidrV6    `json:"Ipv6Ranges,omitempty"`
	UserIdGroupPairs []groupPair `json:"UserIdGroupPairs,omitempty"`
	// PrefixListIds are the prefix lists it lets in whose addresses the plan does not hold;
	// of the others the addresses are among its ranges.
	PrefixListIds []prefixListRef `json:"PrefixListIds,omitempty"`
}

type prefixListRef struct {
	PrefixListID string `json:"PrefixListId"`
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
	VpcID              string        `json:"VpcId,omitempty"`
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
	VpcID            string       `json:"VpcId,omitempty"` // where it is not the instance's
	SubnetID         string       `json:"SubnetId,omitempty"`
	Groups           *[]groupPair `json:"Groups,omitempty"`
	PrivateIPAddress string       `json:"PrivateIpAddress,omitempty"`
	// PrivateIPAddresses are the ones the plan knows, by which a target group may name it.
	PrivateIPAddresses []privateIP `json:"PrivateIpAddresses,omitempty"`
}

type privateIP struct {
	PrivateIPAddress string `json:"PrivateIpAddress"`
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

// subnetRecord is a subnet with the route table and the network ACL it uses, its VPC and its
// addresses. A live read says too whether the table is that VPC's main one, used for want of
// an association of its own.
type subnetRecord struct {
	SubnetID     string `json:"SubnetId"`
	RouteTableID string `json:"RouteTableId,omitempty"`
	NetworkACLID string `json:"NetworkAclId,omitempty"`
	VpcID        string `json:"VpcId,omitempty"`
	CidrBlock    string `json:"CidrBlock,omitempty"`
	OnMainTable  bool   `json:"OnMainRouteTable,omitempty"`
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
	b := netBundle{described: map[string]bool{}, address: map[string]string{}, behind: map[string]string{}, unknownTemplate: map[string]string{}, taskRoles: map[string]bool{},
		mains: map[string]string{}, onMain: map[string]bool{}, assumed: map[string]bool{}, adopted: map[string]bool{},
		takenOver: map[string]bool{}, noV6: map[string]bool{}, vpcOf: map[string]string{}, defaults: map[string]string{}, unnamed: map[string]bool{},
		guessedTask: map[string]bool{},
		leftTable:   map[string]string{}, leftACL: map[string]string{}}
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

	if v == Planned {
		p.adopts(b.adopted)
	}
	lists, unread := p.prefixLists(v)
	b.prefixLists = lists
	notes = append(notes, unread...)
	rules, ruleNotes := p.ruleResources(v)
	var gone map[string]map[string]bool // what the rules the plan takes away let in
	if v == Planned && len(ruleNotes) == 0 && p.takes("aws_security_group_rule", "aws_vpc_security_group_ingress_rule") {
		was, _ := p.ruleResources(Prior) // settled: the state holds every value
		gone = taken(ruleKeys(was), ruleKeys(rules))
	}
	for _, r := range p.Resources(v, "aws_security_group", "aws_default_security_group") {
		if !r.Managed() {
			continue
		}
		g := group(p.id(v, r))
		// Shown only, settled or not: a group is found by its identifier (by name, nameOf).
		g.GroupName, _ = p.Single(v, r, "name")
		b.described[g.GroupID] = true
		if r.Type == "aws_default_security_group" && g.GroupID == idPrefix[r.Type]+plannedMark+r.Address {
			b.adopted[g.GroupID] = true
		}
		b.takenOver[g.GroupID] = r.Type == "aws_default_security_group" && v == Planned && contains(r.Actions, "create")
		if vpc, _ := p.Single(v, r, "vpc_id"); r.Type == "aws_default_security_group" { // unsettled: whose it is is not known
			b.defaults[vpc] = g.GroupID
		}
		// Without ingress blocks of its own, the attribute shows what the group has, the rule
		// resources read below included - and, as the state was, those the plan takes away; only
		// rules written into the group itself can be lost here.
		off := gone[g.GroupID]
		if p.configured(r, "ingress") {
			off = nil
		}
		n, whole := p.Count(v, r, "ingress")
		for i := range n {
			perm, settled := p.ingressBlock(v, r, i, lists, off)
			whole = whole && settled
			g.IpPermissions = append(g.IpPermissions, perm)
		}
		if !whole {
			notes = append(notes, r.Address+": its ingress rules are known only after apply")
		}
	}
	notes = append(notes, ruleNotes...)
	for _, rule := range rules {
		lists.admit(&rule.perm, rule.lists...)
		g := group(rule.group)
		g.IpPermissions = append(g.IpPermissions, rule.perm)
	}
	b.looseRules = len(notes) > 0
	// A VPC the plan creates comes with a default group, which lets in what is in it on every
	// port, until a configuration takes the group over.
	for _, r := range p.Resources(v, "aws_vpc") {
		if id := "sg-" + plannedMark + r.Address + ".default"; r.Managed() && v == Planned && contains(r.Actions, "create") && !b.described[id] {
			g := group(id)
			g.IpPermissions = append(g.IpPermissions, ipPermission{IpProtocol: "-1", UserIdGroupPairs: []groupPair{{id}}})
		}
	}
	for _, id := range order {
		b.SecurityGroups = append(b.SecurityGroups, *groups[id])
	}

	// Route tables, and which subnet uses which.
	sofar := len(notes)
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
	routes, routeNotes := p.routeResources(v)
	var left map[string]map[route]bool // the routes the plan takes away
	if v == Planned && len(routeNotes) == 0 && p.takes("aws_route") {
		was, _ := p.routeResources(Prior) // settled: the state holds every value
		left = taken(routesOf(was), routesOf(routes))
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
		b.described[id] = true
		b.vpcOf[id], _ = p.Single(v, r, "vpc_id") // unsettled: not known
		n, settled := p.Count(v, r, "route")
		if !settled {
			notes = append(notes, r.Address+": its routes are known only after apply")
		}
		computed := !p.configured(r, "route") // shown as the state was, as a group's rules are
		for i := range n {
			rr, settled := p.routeOf(v, r, "route", i)
			if computed && left[id][rr] {
				continue
			}
			t.Routes = append(t.Routes, rr)
			if !settled {
				notes = append(notes, r.Address+": where a route of it leads is known only after apply")
			}
		}
	}
	notes = append(notes, routeNotes...)
	for _, r := range routes {
		t := table(r.table)
		t.Routes = append(t.Routes, r.route)
	}
	b.looseRoutes = len(notes) > sofar

	subnetTable := map[string]string{}
	loose := map[string]bool{} // associations whose subnet or table the plan does not settle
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
			loose[r.Address] = true
			notes = append(notes, r.Address+": the subnet it associates, or with which route table, is known only after apply")
		}
	}
	// A subnet whose association the plan takes away uses its VPC's main route table from
	// then on, unless another association of the plan's gives it one.
	destroyed := p.destroyed("aws_subnet", "aws_default_subnet")
	if v == Planned {
		for _, r := range p.Resources(Prior, "aws_route_table_association") {
			sn, _ := p.Single(Prior, r, "subnet_id")      // settled: the state holds every value
			rt, _ := p.Single(Prior, r, "route_table_id") // settled: the state holds every value
			if !r.Managed() || sn == "" || rt == "" || subnetTable[sn] != "" || destroyed[sn] || loose[r.Address] {
				continue
			}
			b.leftTable[sn] = rt
		}
	}
	// A subnet with no association of its own uses its VPC's main route table. The
	// configuration names it when it manages it (aws_default_route_table, or a main
	// association); a VPC the plan creates without either gets AWS's own, which routes only
	// inside the VPC. Otherwise the main table is outside the plan, the subnet's routing
	// stays unknown, and the security groups alone decide - erring toward reporting.
	for _, r := range p.Resources(v, "aws_vpc") {
		if r.Managed() && contains(r.Actions, "create") && v == Planned {
			id := "rtb-" + plannedMark + r.Address + ".main"
			b.mains[p.id(v, r)] = id
			table(id)
		}
	}
	for _, r := range p.Resources(v, "aws_default_route_table") {
		// Unsettled, the VPC's main table stays outside the plan, which errs toward
		// reporting; the table it adopts is noted above.
		vpc, _ := p.Single(v, r, "vpc_id")
		main, _ := p.Single(v, r, "default_route_table_id") // unsettled: noted above
		if vpc != "" && main != "" && r.Managed() {
			b.mains[vpc] = main
		}
	}
	// The table a VPC came with is its main one until an association makes another so,
	// wherever that is written: the VPC, where the plan holds it, says which it is.
	named := map[string]bool{} // VPCs whose main table the VPC alone says
	for _, r := range p.Resources(v, "aws_vpc", "aws_default_vpc") {
		if v6, held := p.Assigned(v, r, "ipv6_cidr_block"); held && v6 == "" {
			b.noV6[p.id(v, r)] = true
		}
		if main, held := p.Assigned(v, r, "main_route_table_id"); held && main != "" && main != b.mains[p.id(v, r)] {
			b.mains[p.id(v, r)], named[p.id(v, r)] = main, true
		}
	}
	given := map[string]bool{} // VPCs an association gives their main table
	for _, r := range p.Resources(v, "aws_main_route_table_association") {
		if !r.Managed() {
			continue
		}
		vpc, vpcSettled := p.Single(v, r, "vpc_id")
		rt, rtSettled := p.Single(v, r, "route_table_id")
		if !vpcSettled || !rtSettled || vpc == "" || rt == "" {
			loose[r.Address] = true
			notes = append(notes, r.Address+": the VPC, or the route table it makes main, is known only after apply")
			continue
		}
		b.mains[vpc], given[vpc] = rt, true
		delete(named, vpc)
	}
	// Taking a main association away gives the VPC back the table it had before it.
	if v == Planned {
		gone := p.destroyed("aws_vpc", "aws_default_vpc")
		for _, r := range p.Resources(Prior, "aws_main_route_table_association") {
			vpc, _ := p.Single(Prior, r, "vpc_id")                       // settled: the state holds every value
			before, _ := p.Assigned(Prior, r, "original_route_table_id") // settled: the state holds every value
			if r.Managed() && vpc != "" && !gone[vpc] && !given[vpc] && !loose[r.Address] {
				b.mains[vpc] = before
				named[vpc] = true
			}
		}
	}
	for _, id := range rtOrder {
		b.RouteTables = append(b.RouteTables, *tables[id])
	}
	// The main table the subnets of a VPC use, and whether an association made elsewhere can
	// make one of them use another. One the view does not hold in full, named by the VPC
	// alone, is outside the plan.
	routed, _ := routedToInternet(b)
	mainOf := func(vpc string) string {
		main := b.mains[vpc]
		if named[vpc] && !b.described[main] && !routed[main].any() {
			return ""
		}
		return main
	}

	publicOnLaunch := map[string]bool{}
	launchUnsettled := map[string]bool{} // subnets whether that hand out public addresses is known only after apply
	ipv6OnLaunch := map[string]bool{}    // subnets that give an instance launched in them an IPv6 address, or may
	subnetKnown := map[string]bool{}
	subnetHeld := map[string]bool{} // the ones the configuration manages
	for _, r := range p.Resources(v, "aws_subnet", "aws_default_subnet") {
		if r.Managed() {
			subnetHeld[p.id(v, r)] = true
		}
	}
	for _, r := range p.Resources(v, "aws_subnet", "aws_default_subnet") {
		id := p.id(v, r)
		if !r.Managed() && subnetHeld[id] {
			continue // read as a data source too, which says what it was before the plan
		}
		subnetKnown[id] = true
		b.vpcOf[id], _ = p.Single(v, r, "vpc_id") // unsettled: not known
		v6, v6Settled := p.Single(v, r, "ipv6_cidr_block")
		b.noV6[id] = v6 == "" && v6Settled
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
			rt = mainOf(b.vpcOf[id])
			// One there before the plan may be associated with a table elsewhere, unless the
			// plan has just taken its association away: a main table that keeps the internet
			// out, by one address family or both, is not known to be the one it uses.
			created := v == Planned && contains(r.Actions, "create") && !b.adopted[id]
			b.onMain[id] = rt != "" && !created && b.leftTable[id] == ""
			b.assumed[id] = b.onMain[id] && routed[rt].lacks(b.noV6[id])
		}
		cidr, _ := p.Single(v, r, "cidr_block") // unsettled: any address may be another VPC's
		b.Subnets = append(b.Subnets, subnetRecord{SubnetID: id, RouteTableID: rt, VpcID: b.vpcID(id), CidrBlock: cidr})
	}
	// Associations of subnets the configuration does not manage still say how they route, and
	// so does one taken away, where the main table left to the subnet is held: that of the
	// VPC of the table it leaves.
	for _, sn := range slices.Sorted(maps.Keys(subnetTable)) {
		if !subnetHeld[sn] {
			b.Subnets = append(b.Subnets, subnetRecord{SubnetID: sn, RouteTableID: subnetTable[sn]})
		}
	}
	if len(b.leftTable) > 0 {
		vpcOf := map[string]string{} // route table -> VPC
		for _, r := range p.Resources(Prior, "aws_route_table", "aws_default_route_table") {
			vpcOf[p.id(Prior, r)], _ = p.Single(Prior, r, "vpc_id") // settled: the state holds every value
		}
		for _, sn := range slices.Sorted(maps.Keys(b.leftTable)) {
			if main := mainOf(vpcOf[b.leftTable[sn]]); main != "" && !subnetHeld[sn] {
				b.Subnets = append(b.Subnets, subnetRecord{SubnetID: sn, RouteTableID: main})
			}
		}
	}

	notes = append(notes, p.networkACLs(v, &b, destroyed)...)
	notes = append(notes, p.loadBalancers(v, &b)...)
	notes = append(notes, p.ecsServices(v, &b)...)

	// Instance profiles, by name and ARN, and the role each carries.
	profileARN, profileHeld := map[string]string{}, map[string]bool{}
	profile := func(arn, role, name string) {
		rec := profileRecord{Arn: arn}
		rec.Roles = append(rec.Roles, struct {
			Arn      string `json:"Arn"`
			RoleName string `json:"RoleName"`
		}{Arn: role, RoleName: name})
		b.InstanceProfiles = append(b.InstanceProfiles, rec)
	}
	for _, r := range p.Resources(v, "aws_iam_instance_profile") {
		arn := p.arnOf(v, r)
		profileARN[p.nameOf(v, r)] = arn
		profileHeld[arn] = profileHeld[arn] || r.Managed()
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
		profile(arn, p.roleARN(v, role), role)
	}
	// One read as a data source shows the role it carries - of one the plan manages too, the
	// role from before it.
	for _, r := range p.Resources(v, "aws_iam_instance_profile") {
		if arn := p.arnOf(v, r); !profileHeld[arn] {
			profileHeld[arn] = true
			// Unsettled, the role is not known, and supposed (Plan.suppose).
			if role, _ := p.Single(v, r, "role_arn"); role != "" {
				profile(arn, role, roleName(role))
			}
		}
	}
	templates := p.launchTemplates(v)
	b.templates = templates

	// Elastic IPs give an instance a public address whatever its subnet does: bound to it, or
	// to one of its network interfaces (iface.go) - the one AWS creates with it, which one
	// bound to the instance is bound to, or another, reached on its own through its subnet
	// and groups (carried).
	ifs := p.interfaces(v)
	// The instances the configuration manages, in either view: an interface attached to one
	// the plan replaces is attached to it as it was, not to one outside the plan.
	managed := map[string]bool{}
	for _, view := range []View{Prior, Planned} {
		for _, r := range p.Resources(view, "aws_instance") {
			if r.Managed() {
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
			if g == nil || !b.described[id] && !IsPlaceholder(id) {
				return true
			}
			for _, perm := range g.IpPermissions {
				if len(perm.PrefixListIds) > 0 {
					return true
				}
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
		tableKnown[t.RouteTableID] = b.described[t.RouteTableID] || IsPlaceholder(t.RouteTableID)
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
	// The VPC's own is called default. Of two VPCs' groups of one name, which it is the plan
	// does not say, and the instance reads as in both.
	groupByName := map[string][]string{}
	for _, r := range p.Resources(v, "aws_security_group", "aws_default_security_group") {
		name := "default"
		if r.Type == "aws_security_group" {
			name = p.nameOf(v, r)
		}
		groupByName[name] = append(groupByName[name], p.id(v, r))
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
				switch ids := groupByName[name]; {
				case len(ids) > 0:
					groupIDs = append(groupIDs, dedupe(ids)...)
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
		// Launched from a template and setting none itself, it takes the template's, which the
		// provider shows once it runs.
		if _, running := p.Assigned(v, r, "iam_instance_profile"); prof == "" && settled && !running {
			if n, _ := p.Count(v, r, "launch_template"); n > 0 { // unsettled: a block the plan does not show
				tid, _ := p.Single(v, r, "launch_template", 0, "id")    // unsettled: a template the plan does not hold
				name, _ := p.Single(v, r, "launch_template", 0, "name") // unsettled: the same
				from, held := templates[cmp.Or(tid, name)]
				if prof = from; !held {
					b.unknownTemplate[id] = cmp.Or(tid, name, "it names")
				}
			}
		}
		if prof != "" {
			arn := profileARN[prof]
			if strings.HasPrefix(prof, "arn:") { // as a launch template may name it
				arn = prof
			}
			if arn == "" {
				if a := p.mayName(v, "aws_iam_instance_profile", "name", prof); a != "" {
					notes = append(notes, r.Address+": the instance profile it names may be "+a+", whose name is known only after apply")
				}
				arn = p.inFull("instance-profile", prof)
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
		// Every private address it has, on any of its interfaces, by the VPC it has it in: a
		// target group may name it by one. Of one assigned on apply, what names it is unsettled
		// too.
		rec.VpcID = b.vpcID(cmp.Or(rec.SubnetID, sub))
		more, _ := p.All(v, r, "secondary_private_ips") // unsettled: as above
		first, _ := p.Assigned(v, r, "private_ip")      // unsettled: the same
		private := map[string][]string{rec.VpcID: append(slices.Clone(more), first)}
		for _, iface := range slices.Concat(ifs.launched[id], lead, others, []string{ifs.primary[id]}) {
			if e := ifs.described[iface]; e != nil {
				ips, _ := p.All(v, e, "private_ips")     // unsettled: as above
				one, _ := p.Assigned(v, e, "private_ip") // unsettled: the same
				sn, _ := p.Single(v, e, "subnet_id")     // unsettled: the instance's VPC
				vpc := cmp.Or(b.vpcID(sn), rec.VpcID)
				private[vpc] = append(append(private[vpc], ips...), one)
			}
		}
		for _, vpc := range slices.Sorted(maps.Keys(private)) {
			var known []privateIP
			for _, ip := range dedupe(private[vpc]) {
				if ip != "" && !IsPlaceholder(ip) {
					known = append(known, privateIP{ip})
				}
			}
			if len(known) == 0 {
				continue
			}
			ni := eniRecord{PrivateIPAddresses: known}
			if vpc != rec.VpcID {
				ni.VpcID = vpc
			}
			rec.NetworkInterfaces = append(rec.NetworkInterfaces, ni)
		}
		b.Instances = append(b.Instances, rec)
	}
	return b, notes
}

// destroyed are the identifiers of the resources of these types the plan destroys, and
// does not merely stop managing: nothing is left in, or behind, one of them.
func (p *Plan) destroyed(types ...string) map[string]bool {
	out := map[string]bool{}
	for _, r := range p.Resources(Prior, types...) {
		if r.Managed() && contains(p.actions[r.Address], "delete") && !outlives(r) {
			out[p.id(Prior, r)] = true
		}
	}
	return out
}

// goneARNs are the ARNs of the resources of these types the plan destroys, and does not make
// anew under the same one.
func (p *Plan) goneARNs(types ...string) map[string]bool {
	out := map[string]bool{}
	for _, r := range p.Resources(Prior, types...) {
		if r.Managed() && contains(p.actions[r.Address], "delete") {
			out[p.arnOf(Prior, r)] = true
		}
	}
	if len(out) > 0 {
		for _, r := range p.Resources(Planned, types...) {
			if r.Managed() {
				delete(out, p.arnOf(Planned, r))
			}
		}
	}
	return out
}

// adopts marks the default VPC and the default subnets the plan starts to manage: Terraform
// makes none where the account has them, and what runs in them the plan does not say.
func (p *Plan) adopts(adopted map[string]bool) {
	for _, r := range p.Resources(Planned, "aws_default_vpc", "aws_default_subnet") {
		if !r.Managed() || !contains(r.Actions, "create") {
			continue
		}
		adopted[p.id(Planned, r)] = true
		if r.Type == "aws_default_vpc" {
			for _, attr := range []string{"default_security_group_id", "main_route_table_id", "default_network_acl_id"} {
				adopted[p.placeholder(Planned, r, attr)] = true
			}
		}
	}
}

// vpcID is the VPC of a subnet, as far as it tells two apart: that the plan takes over the
// default one, which goes by another identifier until then, says nothing.
func (b *netBundle) vpcID(subnet string) string {
	if vpc := b.vpcOf[subnet]; !b.adopted[vpc] {
		return vpc
	}
	return ""
}

func (p *Plan) accountOr() string {
	if p.Account != "" {
		return p.Account
	}
	return "planned"
}

// launchTemplates are the instance profiles the launch templates of a state give, by name or
// ARN, under each template's own id and name: "" from one that gives none.
func (p *Plan) launchTemplates(v View) map[string]string {
	out := map[string]string{}
	for _, r := range p.Resources(v, "aws_launch_template") {
		arn, arnSettled := p.Single(v, r, "iam_instance_profile", 0, "arn")
		name, nameSettled := p.Single(v, r, "iam_instance_profile", 0, "name")
		if !arnSettled || !nameSettled {
			continue // no better than one the plan does not hold
		}
		out[p.id(v, r)], out[p.nameOf(v, r)] = cmp.Or(arn, name), cmp.Or(arn, name)
	}
	delete(out, "")
	return out
}

// roleARN turns what names a role - its name, as an instance profile or an attachment
// writes it, or its ARN - into its ARN: the configuration's own role when it manages one
// of that name, otherwise the one that role goes by elsewhere (inFull).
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
	return p.inFull("role", nameOrARN)
}

// ruleResource is a rule that lets something in to a security group, written as a resource of
// its own: what it admits, but for the prefix lists it names.
type ruleResource struct {
	group string
	perm  ipPermission
	lists []string
}

// ruleResources are those of a view, whichever of the two resources writes them.
func (p *Plan) ruleResources(v View) (out []ruleResource, notes []string) {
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
		named, namedSettled := p.All(v, r, "prefix_list_ids")
		v4, v4Settled := p.All(v, r, "cidr_blocks")
		for _, c := range v4 {
			perm.IpRanges = append(perm.IpRanges, cidrV4{c})
		}
		v6, v6Settled := p.All(v, r, "ipv6_cidr_blocks")
		for _, c := range v6 {
			perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
		}
		if !v4Settled || !v6Settled || !namedSettled {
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
		out = append(out, ruleResource{sg, perm, named})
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
		named, namedSettled := p.Single(v, r, "prefix_list_id")
		src, settled := p.Single(v, r, "referenced_security_group_id")
		if src != "" {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{src})
		}
		if !settled {
			notes = append(notes, r.Address+": the group it lets in is known only after apply")
		}
		if !v4 || !v6 || !namedSettled {
			notes = append(notes, r.Address+": the addresses it admits are known only after apply")
		}
		out = append(out, ruleResource{sg, perm, []string{named}})
	}
	return out, notes
}

// ruleKeys are what the rules let in to each group, by group and source.
func ruleKeys(rules []ruleResource) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, r := range rules {
		if out[r.group] == nil {
			out[r.group] = map[string]bool{}
		}
		sources := slices.Clone(r.lists)
		for _, c := range r.perm.IpRanges {
			sources = append(sources, c.CidrIp)
		}
		for _, c := range r.perm.Ipv6Ranges {
			sources = append(sources, c.CidrIpv6)
		}
		for _, g := range r.perm.UserIdGroupPairs {
			sources = append(sources, g.GroupID)
		}
		for _, src := range sources {
			out[r.group][r.perm.rule(src)] = true
		}
	}
	return out
}

// takes reports whether the plan takes away, or changes, a resource of these types.
func (p *Plan) takes(types ...string) bool {
	return slices.ContainsFunc(p.Resources(Prior, types...), func(r *Resource) bool {
		return r.Managed() && (contains(p.actions[r.Address], "delete") || contains(p.actions[r.Address], "update"))
	})
}

// ingressBlock reads the inline ingress block i of a security group, and whether the plan
// settles all of it: a block written from what is known only after apply - or written in
// a dynamic block - can let in more than it reads as.
func (p *Plan) ingressBlock(v View, r *Resource, i int, lists prefixLists, gone map[string]bool) (perm ipPermission, settled bool) {
	proto, protoSettled := p.Single(v, r, "ingress", i, "protocol")
	perm.IpProtocol = protocol(proto)
	var portsSettled bool
	perm.FromPort, perm.ToPort, portsSettled = p.portRange(v, r, perm.IpProtocol, "ingress", i)
	left := func(sources []string) []string {
		return slices.DeleteFunc(slices.Clone(sources), func(s string) bool { return gone[perm.rule(s)] })
	}
	v4, v4Settled := p.All(v, r, "ingress", i, "cidr_blocks")
	for _, c := range left(v4) {
		perm.IpRanges = append(perm.IpRanges, cidrV4{c})
	}
	v6, v6Settled := p.All(v, r, "ingress", i, "ipv6_cidr_blocks")
	for _, c := range left(v6) {
		perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
	}
	groups, groupsSettled := p.All(v, r, "ingress", i, "security_groups")
	self, _, selfSettled := p.Flag(v, r, "ingress", i, "self")
	if self {
		groups = append(slices.Clone(groups), p.id(v, r))
	}
	for _, sg := range left(groups) {
		perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{sg})
	}
	named, namedSettled := p.All(v, r, "ingress", i, "prefix_list_ids")
	lists.admit(&perm, left(named)...)
	return perm, protoSettled && portsSettled && v4Settled && v6Settled && groupsSettled && selfSettled && namedSettled
}

// prefixLists are the addresses of the prefix lists a state holds, by the list's id: those
// the configuration manages, and those it reads as data sources; and, of a list held
// elsewhere, those the configuration adds to it. AWS publishes lists of its own -
// CloudFront's addresses, a service's - which hold no one else's.
type prefixLists struct {
	cidrs map[string][]string
	held  map[string]bool
}

func (p *Plan) prefixLists(v View) (out prefixLists, notes []string) {
	out = prefixLists{cidrs: map[string][]string{}, held: map[string]bool{}}
	for _, managed := range []bool{true, false} {
		for _, r := range p.Resources(v, "aws_ec2_managed_prefix_list", "aws_prefix_list") {
			id := p.id(v, r)
			if r.Managed() != managed || out.held[id] {
				continue
			}
			if r.Type == "aws_prefix_list" {
				out.held[id] = true // one of a service of AWS's
				continue
			}
			// The resource writes its entries as entry, the data source reads them as entries.
			block := "entry"
			if !managed {
				block = "entries"
			}
			n, whole := p.Count(v, r, block)
			cidrs := []string{}
			for i := range n {
				c, settled := p.Single(v, r, block, i, "cidr")
				cidrs, whole = append(cidrs, c), whole && settled
			}
			if !whole && !managed {
				continue // no better than one the plan does not hold
			}
			out.held[id], out.cidrs[id] = true, cidrs
			if !whole {
				notes = append(notes, r.Address+": its entries are known only after apply")
			}
		}
	}
	for _, r := range p.Resources(v, "aws_ec2_managed_prefix_list_entry") {
		if !r.Managed() {
			continue
		}
		list, listSettled := p.Single(v, r, "prefix_list_id")
		cidr, settled := p.Single(v, r, "cidr")
		if !listSettled || !settled {
			notes = append(notes, r.Address+": the entry it adds, or the list it adds it to, is known only after apply")
		}
		if list != "" && cidr != "" {
			out.cidrs[list] = append(out.cidrs[list], cidr)
		}
	}
	return out, notes
}

// open reports whether a list holds the internet.
func (l prefixLists) open(id string) bool {
	return slices.Contains(l.cidrs[id], "0.0.0.0/0") || slices.Contains(l.cidrs[id], "::/0")
}

// admit adds to a rule what the prefix lists it names let in.
func (l prefixLists) admit(perm *ipPermission, ids ...string) {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if !l.held[id] {
			perm.PrefixListIds = append(perm.PrefixListIds, prefixListRef{id})
		}
		for _, c := range l.cidrs[id] {
			if strings.Contains(c, ":") {
				perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
			} else {
				perm.IpRanges = append(perm.IpRanges, cidrV4{c})
			}
		}
	}
}

// routeResource is a route of a table, written as a resource of its own.
type routeResource struct {
	table string
	route route
}

// routeResources are those of a view.
func (p *Plan) routeResources(v View) (out []routeResource, notes []string) {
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
		out = append(out, routeResource{rt, rr})
	}
	return out, notes
}

// routesOf are the routes, by table.
func routesOf(routes []routeResource) map[string]map[route]bool {
	out := map[string]map[route]bool{}
	for _, r := range routes {
		if out[r.table] == nil {
			out[r.table] = map[route]bool{}
		}
		out[r.table][r.route] = true
	}
	return out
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

func tagMap(l []tag) map[string]string {
	out := map[string]string{}
	for _, t := range l {
		out[t.Key] = t.Value
	}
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

// unchangedFronts is unchangedExposure for ECS services and load balancers, by ARN.
func unchangedFronts(prior, planned netBundle) (services, balancers map[string]bool) {
	read := func(b netBundle) (map[string]string, map[string]string) {
		ix, svcs, lbs := indexNet(b), map[string]string{}, map[string]string{}
		for _, svc := range b.ECSServices {
			sides := []any{svc.AssignPublicIP}
			for _, sn := range svc.Subnets {
				sides = append(sides, ix.through(sn, svc.SecurityGroups))
			}
			svcs[svc.ServiceArn] = fingerprint(append(sides, ix.through("", svc.SecurityGroups)))
		}
		for _, lb := range b.LoadBalancers {
			sides := []any{lb.Scheme, lb.Type, lb.IPAddressType, lb.Listeners}
			for _, z := range lb.AvailabilityZones {
				sides = append(sides, ix.through(z.SubnetID, lb.SecurityGroups))
			}
			lbs[lb.LoadBalancerArn] = fingerprint(append(sides, ix.through("", lb.SecurityGroups)))
		}
		return svcs, lbs
	}
	same := func(was, now map[string]string) map[string]bool {
		out := map[string]bool{}
		for id, fp := range now {
			if old, ok := was[id]; ok && old == fp {
				out[id] = true
			}
		}
		return out
	}
	wasSvc, wasLB := read(prior)
	nowSvc, nowLB := read(planned)
	return same(wasSvc, nowSvc), same(wasLB, nowLB)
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
	whole   func(id string) bool // held in full, so that what it holds is all it says
}

func indexNet(b netBundle) netIndex {
	ix := netIndex{groups: map[string]sgRecord{}, tableOf: map[string]string{}, routes: map[string][]route{},
		aclOf: map[string]string{}, entries: map[string][]naclEntry{},
		whole: func(id string) bool { return id == "" || b.described[id] || IsPlaceholder(id) }}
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

// through is what a subnet and a set of groups let in: the groups with their rules, and the
// subnet's routes and network ACL entries. Of one the view does not hold in full, what it
// says is not all there is, and which one it is counts too: another says something else,
// though the view reads the same of both.
func (ix netIndex) through(subnet string, groups []string) map[string]any {
	groups = slices.Clone(groups)
	sort.Strings(groups)
	perms := []sgRecord{}
	for _, id := range groups {
		g := ix.groups[id]
		g.GroupID = id
		perms = append(perms, g)
	}
	table, acl := ix.tableOf[subnet], ix.aclOf[subnet]
	out := map[string]any{"subnet": subnet, "groups": perms, "routes": ix.routes[table], "acl": ix.entries[acl]}
	if !ix.whole(table) {
		out["table"] = table
	}
	if !ix.whole(acl) {
		out["network_acl"] = acl
	}
	return out
}

// exposureInputs is everything the network feed decides an instance's exposure from, in
// one comparable string: for the instance, and for each interface reached on its own, the
// subnet with its routes and network ACL, the groups with their rules, and the addresses.
func (ix netIndex) exposureInputs(inst instRecord) string {
	side := func(subnet string, groups []groupPair, public, private, v6 bool) map[string]any {
		var ids []string
		for _, g := range groups {
			ids = append(ids, g.GroupID)
		}
		out := ix.through(subnet, ids)
		out["public"], out["private"], out["v6"] = public, private, v6
		return out
	}
	sides := []map[string]any{side(inst.SubnetID, inst.SecurityGroups, inst.PublicIPAddress != "", inst.PrivateIPAddress != "", inst.IPv6Address != "")}
	for _, ni := range inst.NetworkInterfaces {
		if ni.Groups != nil {
			sides = append(sides, side(ni.SubnetID, *ni.Groups, ni.Association != nil, ni.PrivateIPAddress != "", len(ni.IPv6Addresses) > 0))
		}
	}
	return fingerprint(sides)
}

// groupsInUse are, of the security groups the configuration holds and opens to the internet,
// those something it holds is in, before the plan or after it. What the two states hold of
// instances, load balancers and services is read already, and is not followed again: a list
// written by count.index names every group of the block for each of them.
func (p *Plan) groupsInUse(prior, planned netBundle) map[string]bool {
	open, in := map[string]bool{}, map[string]bool{}
	for _, b := range []netBundle{prior, planned} {
		for id, a := range admitted(b) {
			if b.described[id] && !IsPlaceholder(id) && a.v4.Union(a.v6).Transport() {
				open[id] = true
			}
		}
	}
	if len(open) == 0 {
		return in
	}
	use := func(groups []string) {
		for _, g := range groups {
			in[g] = in[g] || open[g]
		}
	}
	for v, b := range map[View]netBundle{Prior: prior, Planned: planned} {
		for _, inst := range b.Instances {
			use(instGroups(inst))
		}
		for _, lb := range b.LoadBalancers {
			use(lb.SecurityGroups)
		}
		for _, svc := range b.ECSServices {
			use(svc.SecurityGroups)
		}
		for typ, path := range map[string][]any{
			"aws_instance": {"vpc_security_group_ids"}, "aws_network_interface": {"security_groups"}, "aws_elb": {"security_groups"},
			"aws_lambda_function": {"vpc_config", 0, "security_group_ids"},
			"aws_launch_template": {"vpc_security_group_ids"}, "aws_launch_configuration": {"security_groups"},
		} {
			for _, r := range p.Resources(v, typ) {
				if typ != "aws_instance" || !r.Managed() {
					groups, _ := p.All(v, r, path...) // unsettled: those it does not show are taken for free
					use(groups)
				}
			}
		}
		for _, r := range p.Resources(v, "aws_network_interface_sg_attachment") {
			g, _ := p.Single(v, r, "security_group_id") // unsettled: as above
			use([]string{g})
		}
	}
	return in
}

package terraform

import (
	"encoding/json"
	"fmt"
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
	// definition) whose task definition is not in the plan.
	looseGroups []tgRecord
	unknownTask []string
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
	// NetworkInterfaces is a live instance's, kept as read.
	NetworkInterfaces json.RawMessage `json:"NetworkInterfaces,omitempty"`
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

// id is a managed resource's identifier in a view: its own, or a placeholder.
func (p *Plan) id(v View, r *Resource) string {
	if s, _ := r.Values["id"].(string); s != "" {
		return s
	}
	return p.placeholder(v, r, "id")
}

// network builds the network feed of a view.
func (p *Plan) network(v View) (netBundle, []string) {
	b := netBundle{described: map[string]bool{}, address: map[string]string{}}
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
		g.GroupName, _ = r.Values["name"].(string)
		b.described[g.GroupID] = true
		blocks, _ := r.Values["ingress"].([]any)
		for i := range blocks {
			perm, ok := p.ingressBlock(v, r, i)
			if !ok {
				notes = append(notes, r.Address+": an ingress rule is known only after apply")
				continue
			}
			g.IpPermissions = append(g.IpPermissions, perm)
		}
		// Without ingress blocks of its own, the attribute is computed from the rule
		// resources read below; only rules written into the group itself can be lost here.
		notes = append(notes, p.unknownBlocks(v, r, "ingress", "its ingress rules", "cidr_blocks", "ipv6_cidr_blocks",
			"security_groups", "from_port", "to_port", "protocol")...)
	}
	for _, r := range p.Resources(v, "aws_security_group_rule") {
		if !r.Managed() || p.Str(v, r, "type") != "ingress" {
			continue
		}
		sg := p.Str(v, r, "security_group_id")
		if sg == "" {
			notes = append(notes, r.Address+": the group it opens is known only after apply")
			continue
		}
		perm := ipPermission{IpProtocol: protocol(p.Str(v, r, "protocol"))}
		perm.FromPort, perm.ToPort = ports(r.Values["from_port"], r.Values["to_port"], perm.IpProtocol)
		for _, c := range p.Strs(v, r, "cidr_blocks") {
			perm.IpRanges = append(perm.IpRanges, cidrV4{c})
		}
		for _, c := range p.Strs(v, r, "ipv6_cidr_blocks") {
			perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
		}
		src, settled := p.Single(v, r, "source_security_group_id")
		if src != "" {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{src})
		}
		if !settled {
			notes = append(notes, r.Address+": the group it lets in is known only after apply")
		}
		if self, _ := r.Values["self"].(bool); self {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{sg})
		}
		if !p.Known(v, r, "cidr_blocks") || !p.Known(v, r, "ipv6_cidr_blocks") {
			notes = append(notes, r.Address+": the addresses it admits are known only after apply")
		}
		g := group(sg)
		g.IpPermissions = append(g.IpPermissions, perm)
	}
	for _, r := range p.Resources(v, "aws_vpc_security_group_ingress_rule") {
		if !r.Managed() {
			continue
		}
		sg := p.Str(v, r, "security_group_id")
		if sg == "" {
			notes = append(notes, r.Address+": the group it opens is known only after apply")
			continue
		}
		perm := ipPermission{IpProtocol: protocol(p.Str(v, r, "ip_protocol"))}
		perm.FromPort, perm.ToPort = ports(r.Values["from_port"], r.Values["to_port"], perm.IpProtocol)
		if c := p.Str(v, r, "cidr_ipv4"); c != "" {
			perm.IpRanges = append(perm.IpRanges, cidrV4{c})
		}
		if c := p.Str(v, r, "cidr_ipv6"); c != "" {
			perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
		}
		src, settled := p.Single(v, r, "referenced_security_group_id")
		if src != "" {
			perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{src})
		}
		if !settled {
			notes = append(notes, r.Address+": the group it lets in is known only after apply")
		}
		_, v4 := p.Single(v, r, "cidr_ipv4")
		_, v6 := p.Single(v, r, "cidr_ipv6")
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
			if main := p.Str(v, r, "default_route_table_id"); main != "" {
				id = main
			} else {
				notes = append(notes, r.Address+": the route table it adopts is known only after apply")
			}
		}
		t := table(id)
		blocks, _ := r.Values["route"].([]any)
		if len(blocks) == 0 && p.unsettled(r, "route") {
			notes = append(notes, r.Address+": its routes are known only after apply")
		}
		for i := range blocks {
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
		rt := p.Str(v, r, "route_table_id")
		if rt == "" {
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
		rt := p.Str(v, r, "route_table_id")
		if sn != "" && rt != "" {
			subnetTable[sn] = rt
		}
		if !settled || rt == "" {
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
		if vpc := p.Str(v, r, "vpc_id"); vpc != "" && r.Managed() {
			if main := p.Str(v, r, "default_route_table_id"); main != "" {
				mainTable[vpc] = main
			}
		}
	}
	for _, r := range p.Resources(v, "aws_main_route_table_association") {
		if !r.Managed() {
			continue
		}
		vpc, rt := p.Str(v, r, "vpc_id"), p.Str(v, r, "route_table_id")
		if vpc == "" || rt == "" {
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
	subnetKnown := map[string]bool{}
	for _, r := range p.Resources(v, "aws_subnet", "aws_default_subnet") {
		id := p.id(v, r)
		subnetKnown[id] = true
		var known bool
		publicOnLaunch[id], known = r.Values["map_public_ip_on_launch"].(bool)
		launchUnsettled[id] = !known && p.unsettled(r, "map_public_ip_on_launch")
		if !r.Managed() {
			continue
		}
		rt := subnetTable[id]
		if rt == "" {
			rt = mainTable[p.Str(v, r, "vpc_id")]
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

	// Elastic IPs give an instance a public address whatever its subnet does.
	eip := map[string]bool{}
	for _, attr := range [][2]string{{"aws_eip", "instance"}, {"aws_eip_association", "instance_id"}} {
		for _, r := range p.Resources(v, attr[0]) {
			inst, settled := p.Single(v, r, attr[1])
			if inst != "" {
				eip[inst] = true
			}
			if !settled && r.Managed() {
				notes = append(notes, r.Address+": the instance it addresses is known only after apply")
			}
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
		rec := instRecord{InstanceID: id, SubnetID: p.Str(v, r, "subnet_id")}
		groupIDs := p.Strs(v, r, "vpc_security_group_ids")
		whole := p.Whole(v, r, "vpc_security_group_ids")
		if len(groupIDs) == 0 {
			whole = whole && p.Whole(v, r, "security_groups")
			for _, name := range p.Strs(v, r, "security_groups") {
				switch id := groupByName[name]; {
				case id != "":
					groupIDs = append(groupIDs, id)
				case strings.HasPrefix(name, "sg-"):
					groupIDs = append(groupIDs, name)
				case unknownAt(r.Unknown, "security_groups"):
					whole = false // followed to a name no group of the plan has
				}
			}
		}
		for _, sg := range groupIDs {
			rec.SecurityGroups = append(rec.SecurityGroups, groupPair{sg})
		}
		if !whole {
			notes = append(notes, r.Address+": its security groups are known only after apply")
		}
		if tags, ok := r.Values["tags"].(map[string]any); ok {
			rec.Tags = tagList(tags)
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
		if tokens, ok := dig(r.Values, "metadata_options", 0, "http_tokens"); ok {
			if s, _ := tokens.(string); s != "" {
				rec.MetadataOptions = &metadataOpts{HTTPTokens: s}
			}
		}
		// Addresses: what the instance has, when AWS already gave it; otherwise what it
		// will get - a public address when it asks for one, when an Elastic IP is bound
		// to it, or when its subnet hands them out. When none of that can be told - as when
		// whether it asks, or whether its subnet hands them out, is known only after apply
		// - no address is recorded and the security groups alone decide.
		pub, pubKnown := r.Values["public_ip"].(string)
		pubKnown = pubKnown && !unknownAt(r.Unknown, "public_ip")
		assoc, assocKnown := r.Values["associate_public_ip_address"].(bool)
		addressed := true
		switch {
		case eip[id] || (assocKnown && assoc):
			pub = placeholderAddress
		case pubKnown:
			// AWS already said: an address, or none.
		case !assocKnown && p.unsettled(r, "associate_public_ip_address"):
			addressed = false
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
			rec.PrivateIPAddress, _ = r.Values["private_ip"].(string)
			if rec.PrivateIPAddress == "" {
				rec.PrivateIPAddress = placeholderAddress
			}
		}
		if n, _ := r.Values["ipv6_address_count"].(float64); n > 0 {
			rec.IPv6Address = placeholderAddress
		}
		if l, _ := r.Values["ipv6_addresses"].([]any); len(l) > 0 {
			rec.IPv6Address = fmt.Sprint(l[0])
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

// unknownBlocks notes what of the blocks a resource writes inline is known only after
// apply: the whole list, or a field of a block that no reference of the configuration
// names - a group created by the same plan is named, a range computed from something
// unknown is not - or names only in part (Whole).
func (p *Plan) unknownBlocks(v View, r *Resource, block, what string, fields ...string) []string {
	cfg := p.configOf(r)
	if cfg == nil || !unknownAt(r.Unknown, block) {
		return nil
	}
	if _, inline := cfg.Expressions[block]; !inline {
		// Not written into the resource itself, the attribute is computed from the rule
		// resources, whole: a field of it known only after apply is a dynamic block's.
		if whole, _ := r.Unknown[block].(bool); whole {
			return nil
		}
	}
	blocks, isList := r.Values[block].([]any)
	if whole, _ := r.Unknown[block].(bool); whole || !isList {
		return []string{r.Address + ": " + what + " are known only after apply"}
	}
	for i := range blocks {
		for _, f := range fields {
			if unknownAt(r.Unknown, block, i, f) && (!p.Known(v, r, block, i, f) || !p.Whole(v, r, block, i, f)) {
				return []string{r.Address + ": " + what + " are known only after apply"}
			}
		}
	}
	return nil
}

// ingressBlock reads an inline ingress block of a security group.
func (p *Plan) ingressBlock(v View, r *Resource, i int) (ipPermission, bool) {
	blk, ok := dig(r.Values, "ingress", i)
	m, isMap := blk.(map[string]any)
	if !ok || !isMap {
		return ipPermission{}, false
	}
	proto, _ := m["protocol"].(string)
	perm := ipPermission{IpProtocol: protocol(proto)}
	perm.FromPort, perm.ToPort = ports(m["from_port"], m["to_port"], perm.IpProtocol)
	for _, c := range strList(m["cidr_blocks"]) {
		perm.IpRanges = append(perm.IpRanges, cidrV4{c})
	}
	for _, c := range strList(m["ipv6_cidr_blocks"]) {
		perm.Ipv6Ranges = append(perm.Ipv6Ranges, cidrV6{c})
	}
	for _, sg := range p.Strs(v, r, "ingress", i, "security_groups") {
		perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{sg})
	}
	if self, _ := m["self"].(bool); self {
		perm.UserIdGroupPairs = append(perm.UserIdGroupPairs, groupPair{p.id(v, r)})
	}
	return perm, true
}

// routeOf is a route: an aws_route, or the route block at path in a route table, which
// names its destination without the prefix. It is settled when the plan says what the
// route matches and where it leads.
func (p *Plan) routeOf(v View, r *Resource, path ...any) (route, bool) {
	settled, dest := true, "destination_"
	if len(path) > 0 {
		dest = ""
	}
	s := func(attr string) string {
		x, ok := p.Single(v, r, append(path[:len(path):len(path)], attr)...)
		settled = settled && ok
		return x
	}
	rr := route{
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

// ports reads a rule's port range; every protocol has no range.
func ports(from, to any, proto string) (*int, *int) {
	if proto == "-1" {
		return nil, nil
	}
	f, fok := toInt(from)
	t, tok := toInt(to)
	if !fok || !tok {
		return nil, nil
	}
	return &f, &t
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

func strList(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, e := range l {
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func tagList(m map[string]any) []tag {
	var out []tag
	for k, v := range m {
		s, _ := v.(string)
		out = append(out, tag{Key: k, Value: s})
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
// one comparable string.
func (ix netIndex) exposureInputs(inst instRecord) string {
	var routes []route
	if rt, ok := ix.tableOf[inst.SubnetID]; ok {
		routes = ix.routes[rt]
	}
	var ids []string
	for _, g := range inst.SecurityGroups {
		ids = append(ids, g.GroupID)
	}
	sort.Strings(ids)
	var perms []sgRecord
	for _, id := range ids {
		perms = append(perms, ix.groups[id])
	}
	var acl []naclEntry
	if id := ix.aclOf[inst.SubnetID]; id != "" {
		acl = ix.entries[id]
	}
	fp, _ := json.Marshal(map[string]any{
		"subnet": inst.SubnetID, "groups": perms, "routes": routes, "acl": acl,
		"public": inst.PublicIPAddress != "", "private": inst.PrivateIPAddress != "", "v6": inst.IPv6Address != "",
	})
	return string(fp)
}

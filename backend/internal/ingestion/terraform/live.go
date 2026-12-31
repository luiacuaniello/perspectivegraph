package terraform

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A plan describes the network its configuration manages, and a security group is shared
// by whatever uses it. A rule the plan adds to a group reaches every instance in the group,
// including the ones launched elsewhere - by another configuration, an Auto Scaling group,
// a console - and an instance the plan puts in a group is admitted by whatever the group
// admits, including the rules written elsewhere. Neither is in the plan.
//
// With a live read of the account, the plan's network is laid over the account's and the
// whole is judged as one, by the same collector that judges the account: the instances
// that use a group the plan opens are exposed, or not, by their own subnets and addresses.
// Without one, what the plan opens of a group it did not create, and the rules of a group
// it uses but does not hold, are listed as outside the plan: a route through them can be
// neither found nor ruled out.

// The feeds a live read hands over, by name: the network, API Gateway and IAM.
const (
	feedNetwork    = "cloudnet"
	feedAPIGateway = "apigateway"
	feedIAM        = "iam"
)

// liveState is the account as a live read fetched it: its network, and its APIs.
type liveState struct {
	net *netBundle
	api *apiBundle
	iam *iamBundle
	// away says that it is of a Region the plan has nothing in.
	away bool
}

// readLive decodes the account's feeds, as a live read fetched them.
func readLive(feeds map[string][]byte) (*liveState, error) {
	var l liveState
	if raw := feeds[feedNetwork]; len(raw) > 0 {
		var b netBundle
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, fmt.Errorf("the account's network feed: %w", err)
		}
		l.net = &b
	}
	if raw := feeds[feedAPIGateway]; len(raw) > 0 {
		var b apiBundle
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, fmt.Errorf("the account's API Gateway feed: %w", err)
		}
		l.api = &b
	}
	if raw := feeds[feedIAM]; len(raw) > 0 {
		var b iamBundle
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, fmt.Errorf("the account's IAM feed: %w", err)
		}
		l.iam = &b
	}
	if l.net == nil && l.api == nil && l.iam == nil {
		return nil, nil
	}
	return &l, nil
}

// identities are the account's roles, users, instance profiles and policies, for what the
// plan names of them and does not define.
func (l *liveState) identities() *identities {
	if l == nil {
		return nil
	}
	out := &identities{arns: map[string]string{}, policies: map[string]iamPolicy{}}
	add := func(kind, arn string) { out.arns[kind+"/"+roleName(arn)] = arn }
	if l.net != nil {
		for _, pr := range l.net.InstanceProfiles {
			add("instance-profile", pr.Arn)
			for _, r := range pr.Roles {
				add("role", r.Arn)
			}
		}
	}
	if l.iam != nil {
		for _, r := range l.iam.RoleDetailList {
			add("role", r.Arn)
		}
		for _, u := range l.iam.UserDetailList {
			add("user", u.Arn)
		}
		for _, pol := range l.iam.Policies {
			out.policies[pol.Arn] = pol
		}
	}
	return out
}

// layOver judges a state of the plan laid over the account. An asset the plan held only in
// part - a load balancer it adds a listener to, an API it adds a route to - is whole once
// the account's record of it is there, and no longer partial.
func (p *Plan) layOver(b *bundles, l *liveState, dropped dropped) {
	if l.net != nil {
		b.newTask = dropped.tasks
		b.view = overlay(*l.net, b.net, dropped)
		for _, lb := range l.net.LoadBalancers {
			delete(b.partial, ingestion.LoadBalancerID(p.Account, lb.LoadBalancerArn, lb.LoadBalancerName))
		}
	}
	if l.api != nil {
		b.apiView = overlayAPI(*l.api, b.api, dropped.served)
		for _, region := range []string{b.api.Region, b.apiView.Region} {
			for _, id := range liveAPIIDs(*l.api) {
				delete(b.partial, ingestion.RegionalID(ontology.LabelAPI, p.Account, region, id))
			}
		}
		b.apiView.Registered = b.api.Registered
	}
	if l.net != nil { // not read, what registers where is not known, whatever the API feed names
		b.apiView.Registered = registered(b.view.ECSServices)
	}
}

// entryKey names a network ACL entry: AWS keeps one per rule number and direction.
type entryKey struct {
	egress bool
	number int
}

// dropped is what the plan takes away of what the account has, or changes for something it
// does not hold: network ACL entries, by ACL; listeners and target groups, by load balancer;
// the ECS services it gives another task definition, defined elsewhere, whose role the
// account does not know yet; the rules of a security group, the routes of a route table,
// the stages and the routes of an API, by what they are of; and the route tables and network
// ACLs it destroys, which no subnet uses from then on, whoever put it there.
type dropped struct {
	entries map[string][]entryKey
	fronts  map[string]map[string]bool
	tasks   map[string]bool
	rules   map[string]map[string]bool
	routes  map[string]map[route]bool
	served  map[string]map[string]bool
	gone    map[string]bool
}

func (p *Plan) droppedFrom(before, after bundles) dropped {
	prior, planned := before.net, after.net
	out := dropped{entries: p.droppedACLEntries(), fronts: map[string]map[string]bool{}, tasks: map[string]bool{},
		gone: p.destroyed("aws_route_table", "aws_network_acl")}
	// What is known only after apply may be the very rule, or route, that is no longer read.
	if !planned.looseRules {
		out.rules = taken(prior.rules(), planned.rules())
	}
	if !planned.looseRoutes {
		out.routes = taken(prior.routes(), planned.routes())
	}
	if !after.api.unsettled {
		out.served = taken(before.api.served(), after.api.served())
	}
	parts := func(lb lbRecord) map[string]bool {
		has := map[string]bool{}
		for _, l := range lb.Listeners {
			has[l.key()] = true
		}
		for _, g := range lb.TargetGroups {
			has[g.TargetGroupArn] = true
		}
		return has
	}
	now := map[string]map[string]bool{}
	for _, lb := range planned.LoadBalancers {
		now[lb.LoadBalancerArn] = parts(lb)
	}
	for _, lb := range prior.LoadBalancers {
		gone := parts(lb)
		for k := range now[lb.LoadBalancerArn] {
			delete(gone, k)
		}
		out.fronts[lb.LoadBalancerArn] = gone
	}
	was := map[string]bool{}
	for _, t := range prior.unknownTask {
		was[t] = true
	}
	for _, t := range planned.unknownTask {
		if parts := strings.SplitN(t, "\x00", 3); !was[t] && len(parts) == 3 {
			out.tasks[parts[1]] = true
		}
	}
	return out
}

// taken is what each thing held before the plan and does not after it.
func taken[K comparable](before, after map[string]map[K]bool) map[string]map[K]bool {
	for id, had := range before {
		maps.DeleteFunc(had, func(k K, _ bool) bool { return after[id][k] })
	}
	return before
}

// rule names what a permission lets in from one source. AWS keeps a rule for each, and lists
// together those that differ in the source alone.
func (perm ipPermission) rule(source string) string {
	return ingestion.RulePorts(perm.IpProtocol, perm.FromPort, perm.ToPort).String() + " from " + source
}

// rules are those of each security group.
func (b netBundle) rules() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, g := range b.SecurityGroups {
		held := map[string]bool{}
		for _, perm := range g.IpPermissions {
			for _, c := range perm.IpRanges {
				held[perm.rule(c.CidrIp)] = true
			}
			for _, c := range perm.Ipv6Ranges {
				held[perm.rule(c.CidrIpv6)] = true
			}
			for _, from := range perm.UserIdGroupPairs {
				held[perm.rule(from.GroupID)] = true
			}
		}
		out[g.GroupID] = held
	}
	return out
}

// without is a security group less some of its rules.
func (g sgRecord) without(gone map[string]bool) sgRecord {
	if len(gone) == 0 {
		return g
	}
	g.IpPermissions = slices.Clone(g.IpPermissions)
	for i, perm := range g.IpPermissions {
		perm.IpRanges = slices.DeleteFunc(slices.Clone(perm.IpRanges), func(c cidrV4) bool { return gone[perm.rule(c.CidrIp)] })
		perm.Ipv6Ranges = slices.DeleteFunc(slices.Clone(perm.Ipv6Ranges), func(c cidrV6) bool { return gone[perm.rule(c.CidrIpv6)] })
		perm.UserIdGroupPairs = slices.DeleteFunc(slices.Clone(perm.UserIdGroupPairs), func(from groupPair) bool { return gone[perm.rule(from.GroupID)] })
		g.IpPermissions[i] = perm
	}
	return g
}

// routes are those of each route table.
func (b netBundle) routes() map[string]map[route]bool {
	out := map[string]map[route]bool{}
	for _, t := range b.RouteTables {
		held := map[route]bool{}
		for _, r := range t.Routes {
			held[r] = true
		}
		out[t.RouteTableID] = held
	}
	return out
}

// served are the stages and the routes of each API.
func (b apiBundle) served() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(api, stage string, stages []string) {
		if out[api] == nil {
			out[api] = map[string]bool{}
		}
		for _, s := range stages {
			out[api][stage+s] = true
		}
	}
	for _, a := range b.RestAPIs {
		add(a.ID, "stage ", a.Stages)
		for _, m := range a.Methods {
			add(a.ID, "", []string{m.key()})
		}
	}
	for _, a := range b.HTTPAPIs {
		add(a.APIID, "stage ", a.Stages)
		for _, r := range a.Routes {
			add(a.APIID, "", []string{r.RouteKey})
		}
	}
	return out
}

// droppedACLEntries are the network ACL rules the plan deletes: rule resources in the state
// it starts from that the state it leads to does not have. Laid over the account, they go.
func (p *Plan) droppedACLEntries() map[string][]entryKey {
	out := map[string][]entryKey{}
	for _, r := range p.Resources(Prior, "aws_network_acl_rule") {
		if !r.Managed() {
			continue
		}
		n, ok, _ := p.Number(Prior, r, "rule_number")  // settled: the state holds every value
		egress, _, _ := p.Flag(Prior, r, "egress")     // settled: the state holds every value
		acl, _ := p.Single(Prior, r, "network_acl_id") // settled: the state holds every value
		if !ok || acl == "" {
			continue
		}
		// Kept where the plan leaves its number, its direction and its ACL as they are. What
		// the plan does not settle it may change, and the entry is read as gone: a rule the
		// plan writes is read where the plan puts it, and noted where that is unsettled.
		if now := p.byAddr[Planned][r.Address]; now != nil {
			nowN, nowOK, _ := p.Number(Planned, now, "rule_number") // unsettled: changed
			nowEgress, nowHeld, _ := p.Flag(Planned, now, "egress") // unsettled: changed
			nowACL, _ := p.Single(Planned, now, "network_acl_id")   // unsettled: "", never the ACL it was
			if nowOK && nowN == n && nowHeld && nowEgress == egress && nowACL == acl {
				continue
			}
		}
		out[acl] = append(out[acl], entryKey{egress, n})
	}
	return out
}

// overlay is a view of the plan's network laid over the account's. Security group rules
// and routes add to what the account already has, less those the plan takes away. A network
// ACL is first-match, so there an entry the plan writes replaces the account's of its
// number, and one it deletes goes. An instance, load balancer or ECS service the plan
// describes is as the plan describes it - a target group keeping the targets the account
// registered in it - and one it does not, as the account does.
func overlay(live, plan netBundle, dropped dropped) netBundle {
	out := live
	out.described, out.address = plan.described, plan.address

	out.SecurityGroups = append([]sgRecord(nil), live.SecurityGroups...)
	groups := map[string]int{}
	for i, g := range out.SecurityGroups {
		groups[g.GroupID] = i
		out.SecurityGroups[i] = g.without(dropped.rules[g.GroupID])
	}
	for _, g := range plan.SecurityGroups {
		i, ok := groups[g.GroupID]
		if !ok {
			groups[g.GroupID] = len(out.SecurityGroups)
			out.SecurityGroups = append(out.SecurityGroups, g)
			continue
		}
		merged := out.SecurityGroups[i]
		merged.IpPermissions = append(append([]ipPermission(nil), merged.IpPermissions...), g.IpPermissions...)
		out.SecurityGroups[i] = merged
	}

	planned := map[string]bool{}
	for _, inst := range plan.Instances {
		planned[inst.InstanceID] = true
	}
	out.Instances = nil
	for _, inst := range live.Instances {
		if !planned[inst.InstanceID] {
			out.Instances = append(out.Instances, inst)
		}
	}
	vpcOf := map[string]string{} // subnet -> VPC
	for _, sn := range live.Subnets {
		vpcOf[sn.SubnetID] = sn.VpcID
	}
	for _, inst := range plan.Instances {
		inst.VpcID = cmp.Or(inst.VpcID, vpcOf[inst.SubnetID])
		out.Instances = append(out.Instances, inst)
	}

	out.Subnets = append([]subnetRecord(nil), live.Subnets...)
	subnets := map[string]int{}
	for i, sn := range out.Subnets {
		subnets[sn.SubnetID] = i
	}
	for _, sn := range plan.Subnets {
		i, ok := subnets[sn.SubnetID]
		if !ok {
			subnets[sn.SubnetID] = len(out.Subnets)
			out.Subnets = append(out.Subnets, sn)
			continue
		}
		// The plan says which table and ACL a subnet uses when it manages the association;
		// the account says the rest, and which it uses where the plan only took it to use its
		// VPC's main table for want of one.
		if sn.RouteTableID != "" && !plan.onMain[sn.SubnetID] {
			out.Subnets[i].RouteTableID, out.Subnets[i].OnMainTable = sn.RouteTableID, false
		}
		if sn.NetworkACLID != "" {
			out.Subnets[i].NetworkACLID = sn.NetworkACLID
		}
	}
	// What a VPC gives its subnets that name nothing: the ones on its main table follow it
	// where the plan makes another so, and one the plan takes off its table, or out of its
	// ACL, goes to the VPC's own - as do all those of a table or an ACL it destroys, which
	// Terraform frees of them first. Where the account does not say which that is, the groups
	// alone decide, and the ACL lets everything in.
	vpcs := map[string]vpcRecord{}
	for _, vpc := range live.VPCs {
		vpcs[vpc.VpcID] = vpc
	}
	for i, sn := range out.Subnets {
		main := cmp.Or(plan.mains[sn.VpcID], vpcs[sn.VpcID].MainRouteTableID)
		_, left := plan.leftTable[sn.SubnetID]
		switch {
		case sn.OnMainTable && main != "":
			out.Subnets[i].RouteTableID = main
		case left && sn.RouteTableID == plan.leftTable[sn.SubnetID], dropped.gone[sn.RouteTableID]:
			out.Subnets[i].RouteTableID = main
		}
		if left := plan.leftACL[sn.SubnetID]; left != "" && left == sn.NetworkACLID || dropped.gone[sn.NetworkACLID] {
			out.Subnets[i].NetworkACLID = vpcs[sn.VpcID].DefaultNetworkACLID
		}
	}

	out.RouteTables = append([]rtRecord(nil), live.RouteTables...)
	tables := map[string]int{}
	for i, t := range out.RouteTables {
		tables[t.RouteTableID] = i
		if gone := dropped.routes[t.RouteTableID]; len(gone) > 0 {
			out.RouteTables[i].Routes = slices.DeleteFunc(slices.Clone(t.Routes), func(r route) bool { return gone[r] })
		}
	}
	for _, t := range plan.RouteTables {
		i, ok := tables[t.RouteTableID]
		if !ok {
			tables[t.RouteTableID] = len(out.RouteTables)
			out.RouteTables = append(out.RouteTables, t)
			continue
		}
		merged := out.RouteTables[i]
		merged.Routes = append(append([]route(nil), merged.Routes...), t.Routes...)
		out.RouteTables[i] = merged
	}

	out.NetworkACLs = make([]naclRecord, len(live.NetworkACLs))
	acls := map[string]int{}
	for i, a := range live.NetworkACLs {
		out.NetworkACLs[i] = naclRecord{NetworkACLID: a.NetworkACLID, Entries: append([]naclEntry(nil), a.Entries...)}
		acls[a.NetworkACLID] = i
	}
	for _, a := range plan.NetworkACLs {
		i, ok := acls[a.NetworkACLID]
		switch {
		case !ok:
			acls[a.NetworkACLID] = len(out.NetworkACLs)
			out.NetworkACLs = append(out.NetworkACLs, naclRecord{NetworkACLID: a.NetworkACLID, Entries: append([]naclEntry(nil), a.Entries...)})
		case plan.described[a.NetworkACLID]:
			out.NetworkACLs[i].Entries = append([]naclEntry(nil), a.Entries...)
		default:
			l := newEntryList(out.NetworkACLs[i].Entries)
			for _, e := range a.Entries {
				l.set(e)
			}
			out.NetworkACLs[i].Entries = l.list()
		}
	}
	for acl, keys := range dropped.entries {
		i, ok := acls[acl]
		if !ok || plan.described[acl] {
			continue
		}
		var kept []naclEntry
		for _, e := range out.NetworkACLs[i].Entries {
			gone := false
			for _, k := range keys {
				gone = gone || (k == entryKey{e.Egress, e.RuleNumber} && !planHasEntry(plan, acl, k))
			}
			if !gone {
				kept = append(kept, e)
			}
		}
		out.NetworkACLs[i].Entries = kept
	}

	// The account's targets of each group: an Auto Scaling group registers its instances,
	// an ECS service its tasks, and neither is in the plan. Of a group the plan only names,
	// the account also says what kind it is.
	liveGroups := map[string]tgRecord{}
	hold := func(groups []tgRecord) {
		for _, g := range groups {
			if was, ok := liveGroups[g.TargetGroupArn]; ok {
				g.Targets = unionTargets(was.Targets, g.Targets)
			}
			liveGroups[g.TargetGroupArn] = g
		}
	}
	hold(live.TargetGroups)
	out.LoadBalancers = make([]lbRecord, len(live.LoadBalancers))
	lbs := map[string]int{}
	for i, l := range live.LoadBalancers {
		lb, gone := copyLB(l), dropped.fronts[l.LoadBalancerArn]
		lb.Listeners = slices.DeleteFunc(lb.Listeners, func(on listener) bool { return gone[on.key()] })
		lb.TargetGroups = slices.DeleteFunc(lb.TargetGroups, func(g tgRecord) bool { return gone[g.TargetGroupArn] })
		out.LoadBalancers[i] = lb
		lbs[l.LoadBalancerArn] = i
		hold(l.TargetGroups)
	}
	for _, l := range plan.LoadBalancers {
		merged := copyLB(l)
		for gi := range merged.TargetGroups {
			g := &merged.TargetGroups[gi]
			known, ok := liveGroups[g.TargetGroupArn]
			if ok && !plan.targetGroups[g.TargetGroupArn] {
				g.TargetType, g.Protocol, g.Port = known.TargetType, known.Protocol, known.Port
			}
			g.VpcID = cmp.Or(g.VpcID, known.VpcID)
			g.Targets = unionTargets(known.Targets, g.Targets)
		}
		i, ok := lbs[l.LoadBalancerArn]
		switch {
		case !ok:
			lbs[l.LoadBalancerArn] = len(out.LoadBalancers)
			out.LoadBalancers = append(out.LoadBalancers, merged)
		case plan.described[l.LoadBalancerArn]:
			// As the plan writes it, with the listeners and target groups another
			// configuration gives it: those of the account the plan does not take away.
			for _, on := range out.LoadBalancers[i].Listeners {
				if k := on.key(); !slices.ContainsFunc(merged.Listeners, func(x listener) bool { return x.key() == k }) {
					merged.Listeners = append(merged.Listeners, on)
				}
			}
			var others []tgRecord
			for _, g := range out.LoadBalancers[i].TargetGroups {
				if !slices.ContainsFunc(merged.TargetGroups, func(x tgRecord) bool { return x.TargetGroupArn == g.TargetGroupArn }) {
					others = append(others, g)
				}
			}
			merged.TargetGroups = append(merged.TargetGroups, others...)
			out.LoadBalancers[i] = merged
		default:
			// Listeners and target groups added to a load balancer the configuration does
			// not manage: the account says what it is.
			cur := &out.LoadBalancers[i]
			cur.Listeners = append(cur.Listeners, merged.Listeners...)
			mergeGroups(cur, merged.TargetGroups)
		}
	}
	if len(plan.looseGroups) > 0 {
		loose := map[string][]target{}
		for _, g := range plan.looseGroups {
			loose[g.TargetGroupArn] = append(loose[g.TargetGroupArn], g.Targets...)
		}
		for i := range out.LoadBalancers {
			for gi := range out.LoadBalancers[i].TargetGroups {
				if t := &out.LoadBalancers[i].TargetGroups[gi]; loose[t.TargetGroupArn] != nil {
					t.Targets = unionTargets(t.Targets, loose[t.TargetGroupArn])
				}
			}
		}
	}

	out.ECSServices = append([]ecsRecord(nil), live.ECSServices...)
	services := map[string]int{}
	for i, svc := range out.ECSServices {
		services[svc.ServiceArn] = i
	}
	unknownTask := map[string]bool{}
	for _, t := range plan.unknownTask {
		if parts := strings.SplitN(t, "\x00", 3); len(parts) == 3 {
			unknownTask[parts[1]] = !dropped.tasks[parts[1]]
		}
	}
	// Which default security group a service that names none is in, the account says where the
	// plan does not.
	defaults := map[string]string{}
	for _, g := range live.SecurityGroups {
		if g.GroupName == "default" && g.VpcID != "" {
			defaults[g.VpcID] = g.GroupID
		}
	}
	for _, svc := range plan.ECSServices {
		if len(svc.SecurityGroups) == 1 && strings.HasPrefix(svc.SecurityGroups[0], vpcDefault) {
			for _, sn := range svc.Subnets {
				if id := defaults[cmp.Or(vpcOf[sn], plan.vpcOf[sn])]; id != "" {
					svc.SecurityGroups = []string{id}
				}
			}
		}
		i, ok := services[svc.ServiceArn]
		if !ok {
			out.ECSServices = append(out.ECSServices, svc)
			continue
		}
		if unknownTask[svc.ServiceArn] {
			// A task definition outside the plan, which the service runs already: the account
			// knows its role.
			svc.TaskRoleArn = out.ECSServices[i].TaskRoleArn
		}
		out.ECSServices[i] = svc
	}

	out.InstanceProfiles = append([]profileRecord(nil), live.InstanceProfiles...)
	profiles := map[string]int{}
	for i, pr := range out.InstanceProfiles {
		profiles[pr.Arn] = i
	}
	for _, pr := range plan.InstanceProfiles {
		if i, ok := profiles[pr.Arn]; ok {
			out.InstanceProfiles[i] = pr
			continue
		}
		out.InstanceProfiles = append(out.InstanceProfiles, pr)
	}
	return out
}

func planHasEntry(plan netBundle, acl string, k entryKey) bool {
	for _, a := range plan.NetworkACLs {
		if a.NetworkACLID != acl {
			continue
		}
		for _, e := range a.Entries {
			if (entryKey{e.Egress, e.RuleNumber}) == k {
				return true
			}
		}
	}
	return false
}

func copyLB(l lbRecord) lbRecord {
	l.SecurityGroups = append([]string(nil), l.SecurityGroups...)
	l.AvailabilityZones = append([]lbZone(nil), l.AvailabilityZones...)
	l.Listeners = append([]listener(nil), l.Listeners...)
	groups := make([]tgRecord, len(l.TargetGroups))
	for i, g := range l.TargetGroups {
		g.Targets = append([]target(nil), g.Targets...)
		groups[i] = g
	}
	l.TargetGroups = groups
	return l
}

// mergeGroups puts target groups into a load balancer's: a group's targets join the
// group's own when the load balancer already forwards to it.
func mergeGroups(lb *lbRecord, groups []tgRecord) {
	at := map[string]int{}
	for i, g := range lb.TargetGroups {
		at[g.TargetGroupArn] = i
	}
	for _, g := range groups {
		if i, ok := at[g.TargetGroupArn]; ok {
			lb.TargetGroups[i].Targets = unionTargets(lb.TargetGroups[i].Targets, g.Targets)
			continue
		}
		at[g.TargetGroupArn] = len(lb.TargetGroups)
		lb.TargetGroups = append(lb.TargetGroups, g)
	}
}

func unionTargets(a, b []target) []target {
	out := append([]target(nil), a...)
	seen := map[string]bool{}
	for _, t := range a {
		seen[fmt.Sprint(t.ID, "\x00", t.Port)] = true
	}
	for _, t := range b {
		if k := fmt.Sprint(t.ID, "\x00", t.Port); !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	if out == nil {
		out = []target{}
	}
	return out
}

// overlayAPI lays the plan's APIs over the account's, less the stages and the routes the plan
// takes away: a method or route the plan writes replaces the account's of its path or key,
// a second one of that path or key, which a stage goes on serving (still), joins them, its
// stages join the API's, and an API the configuration defines takes its name, endpoint and
// policy from it.
func overlayAPI(live, plan apiBundle, dropped map[string]map[string]bool) apiBundle {
	out := apiBundle{Account: live.Account, Region: live.Region, described: plan.described}
	if out.Account == "" {
		out.Account = plan.Account
	}
	if out.Region == "" {
		out.Region = plan.Region
	}
	rest := map[string]int{}
	loose := map[string]restMethod{} // of a method the account holds, the integration the plan writes
	for _, l := range plan.loose {
		loose[l.api+"\x00"+l.method.key()] = l.method
	}
	kept := func(api string, stages []string, vars variables) ([]string, variables) {
		gone := func(s string) bool { return dropped[api]["stage "+s] }
		vars = maps.Clone(vars)
		maps.DeleteFunc(vars, func(s string, _ map[string]string) bool { return gone(s) })
		return slices.DeleteFunc(append([]string{}, stages...), gone), vars
	}
	with := func(account, given variables) variables {
		for stage, vars := range given {
			account = account.set(stage, vars)
		}
		return account
	}
	for _, a := range live.RestAPIs {
		a.Stages, a.StageVariables = kept(a.ID, a.Stages, a.StageVariables)
		a.Methods = slices.DeleteFunc(append([]restMethod{}, a.Methods...), func(m restMethod) bool { return dropped[a.ID][m.key()] })
		for i, m := range a.Methods {
			k := a.ID + "\x00" + m.key()
			if l, ok := loose[k]; ok {
				if plan.undeployed[a.ID] {
					a.Methods = append(a.Methods, m) // as a stage goes on serving it
				}
				a.Methods[i].IntegrationType, a.Methods[i].IntegrationURI = l.IntegrationType, l.IntegrationURI
				delete(loose, k)
			}
		}
		if plan.unpolicied[a.ID] {
			a.Policy = nil
		}
		rest[a.ID] = len(out.RestAPIs)
		out.RestAPIs = append(out.RestAPIs, a)
	}
	for _, a := range plan.RestAPIs {
		i, ok := rest[a.ID]
		if !ok {
			out.RestAPIs = append(out.RestAPIs, a)
			continue
		}
		cur := &out.RestAPIs[i]
		if plan.described[a.ID] {
			cur.Name, cur.EndpointTypes, cur.DisableExecuteAPIEndpoint = a.Name, a.EndpointTypes, a.DisableExecuteAPIEndpoint
		}
		if a.Policy != nil {
			cur.Policy = a.Policy
		}
		cur.Stages, cur.StageVariables = unionStrings(cur.Stages, a.Stages), with(cur.StageVariables, a.StageVariables)
		at, had := map[string]int{}, map[string]restMethod{}
		for j, m := range cur.Methods {
			at[m.key()], had[m.key()] = j, m
		}
		for _, m := range a.Methods {
			k := m.key()
			if m.IntegrationType == "" && m.IntegrationURI == "" { // defined elsewhere
				m.IntegrationType, m.IntegrationURI = had[k].IntegrationType, had[k].IntegrationURI
			}
			if j, ok := at[k]; ok {
				cur.Methods[j] = m
				delete(at, k)
				continue
			}
			cur.Methods = append(cur.Methods, m)
		}
	}
	httpAPIs := map[string]int{}
	for _, a := range live.HTTPAPIs {
		a.Stages, a.StageVariables = kept(a.APIID, a.Stages, a.StageVariables)
		a.Routes = slices.DeleteFunc(append([]httpRoute{}, a.Routes...), func(r httpRoute) bool { return dropped[a.APIID][r.RouteKey] })
		a.Integrations = append([]httpIntegration{}, a.Integrations...)
		httpAPIs[a.APIID] = len(out.HTTPAPIs)
		out.HTTPAPIs = append(out.HTTPAPIs, a)
	}
	for _, a := range plan.HTTPAPIs {
		i, ok := httpAPIs[a.APIID]
		if !ok {
			out.HTTPAPIs = append(out.HTTPAPIs, a)
			continue
		}
		cur := &out.HTTPAPIs[i]
		if plan.described[a.APIID] {
			cur.Name, cur.ProtocolType, cur.DisableExecuteAPIEndpoint = a.Name, a.ProtocolType, a.DisableExecuteAPIEndpoint
		}
		cur.Stages, cur.StageVariables = unionStrings(cur.Stages, a.Stages), with(cur.StageVariables, a.StageVariables)
		routes := map[string]int{}
		for j, rt := range cur.Routes {
			routes[rt.RouteKey] = j
		}
		for _, rt := range a.Routes {
			if j, ok := routes[rt.RouteKey]; ok {
				cur.Routes[j] = rt
				delete(routes, rt.RouteKey)
				continue
			}
			cur.Routes = append(cur.Routes, rt)
		}
		integrations := map[string]int{}
		for j, in := range cur.Integrations {
			integrations[in.IntegrationID] = j
		}
		for _, in := range a.Integrations {
			if j, ok := integrations[in.IntegrationID]; ok {
				cur.Integrations[j] = in
				continue
			}
			integrations[in.IntegrationID] = len(cur.Integrations)
			cur.Integrations = append(cur.Integrations, in)
		}
	}
	for _, l := range plan.loose {
		if _, ok := loose[l.api+"\x00"+l.method.key()]; ok {
			out.loose = append(out.loose, l)
		}
	}
	if out.RestAPIs == nil {
		out.RestAPIs = []restAPIRecord{}
	}
	if out.HTTPAPIs == nil {
		out.HTTPAPIs = []httpAPIRecord{}
	}
	return out
}

// unionStrings is a, then what of b it does not hold.
func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			a = append(a, s)
		}
	}
	return a
}

func liveAPIIDs(b apiBundle) []string {
	var out []string
	for _, a := range b.RestAPIs {
		out = append(out, a.ID)
	}
	for _, a := range b.HTTPAPIs {
		out = append(out, a.APIID)
	}
	return out
}

// admits is what a security group admits: from the internet, per address family, from other
// groups, and from prefix lists whose addresses the plan does not hold.
type admits struct {
	v4, v6      ingestion.PortSet
	from, lists map[string]ingestion.PortSet
}

// admitted reads what each group of a view admits, as cloudnet reads it: 0.0.0.0/0 and ::/0
// are the internet, a group pair is that group's instances.
func admitted(b netBundle) map[string]admits {
	out := map[string]admits{}
	for _, g := range b.SecurityGroups {
		gr := out[g.GroupID]
		if gr.from == nil {
			gr.from, gr.lists = map[string]ingestion.PortSet{}, map[string]ingestion.PortSet{}
		}
		for _, perm := range g.IpPermissions {
			ports := ingestion.RulePorts(perm.IpProtocol, perm.FromPort, perm.ToPort)
			for _, c := range perm.IpRanges {
				switch c.CidrIp {
				case "0.0.0.0/0":
					gr.v4 = gr.v4.Union(ports)
				case "::/0":
					gr.v6 = gr.v6.Union(ports)
				}
			}
			for _, c := range perm.Ipv6Ranges {
				if c.CidrIpv6 == "::/0" {
					gr.v6 = gr.v6.Union(ports)
				}
			}
			for _, pair := range perm.UserIdGroupPairs {
				if pair.GroupID != "" {
					gr.from[pair.GroupID] = gr.from[pair.GroupID].Union(ports)
				}
			}
			for _, l := range perm.PrefixListIds {
				gr.lists[l.PrefixListID] = gr.lists[l.PrefixListID].Union(ports)
			}
		}
		out[g.GroupID] = gr
	}
	return out
}

// outside lists what the plan reaches but does not describe, and the account - when it
// was read - does not either:
//
//   - a security group the plan did not create, which it opens further: to the internet or
//     to another group. What the plan does not describe may use it.
//   - a group the plan did not create, which it lets into another: instances the plan
//     does not describe may be in it.
//   - a group the plan does not hold, used by an instance, load balancer or ECS service the
//     plan adds or changes: the group's rules are written elsewhere.
//   - a route table, subnet or network ACL the plan did not create, which it opens to the
//     internet: what the plan does not describe may be behind it.
//   - a load balancer or API the plan adds a listener, target group or open route to,
//     without describing it - its scheme, subnets, stages or policy.
//   - targets added to a group no load balancer of the plan forwards to, and an ECS
//     service whose task definition, and so its role, is defined elsewhere.
//
// What the live read holds is not listed: laid over the account, the plan meets it there.
// Only what the plan changes counts, so a plan that leaves these as they were lists nothing.
func outside(prior, planned bundles, live *liveState, behind func(instance string) bool) []string {
	inLive := heldLive(live)
	was, now := prior.net, planned.net
	w := live.words(now.adopted)
	// What the plan creates nothing else uses yet, and what the account read live holds is
	// met there. A default group the plan takes over has a placeholder, and is in use.
	unseen := func(id string) bool { return (!IsPlaceholder(id) || now.adopted[id]) && !inLive[id] }
	whyAs, why := w.elsewhere, w.group

	var notes []string
	before, after := admitted(was), admitted(now)
	for _, id := range slices.Sorted(maps.Keys(after)) {
		gr, old := after[id], before[id]
		if opened := gr.v4.Minus(old.v4).Union(gr.v6.Minus(old.v6)); opened.Transport() && unseen(id) {
			notes = append(notes, why(id, "is opened to the internet on "+opened.String()))
		}
		for _, src := range slices.Sorted(maps.Keys(gr.from)) {
			added := gr.from[src].Minus(old.from[src])
			if !added.Transport() || src == id && now.takenOver[id] { // a default group lets its own in from the start
				continue
			}
			if unseen(id) {
				notes = append(notes, why(id, "is opened to "+src+" on "+added.String()))
			}
			if src != id && unseen(src) {
				notes = append(notes, why(src, "is let into "+id+" on "+added.String()))
			}
		}
		// Whatever the account holds of the group, nobody says what is in the list.
		for _, l := range slices.Sorted(maps.Keys(gr.lists)) {
			if gr.lists[l].Minus(old.lists[l]).Transport() && (!IsPlaceholder(id) || now.adopted[id]) {
				notes = append(notes, listNote(id, l, gr.lists[l]))
			}
		}
	}

	for _, id := range slices.Sorted(maps.Keys(now.prefixLists.cidrs)) {
		if now.prefixLists.open(id) && !was.prefixLists.open(id) && unseen(id) {
			// A live read says which groups let in a prefix list no more than the plan does.
			notes = append(notes, "prefix list "+id+" is given the internet, and a security group the plan does not describe may let it in")
		}
	}

	// What is in a subnet without IPv6 addresses gets none of them where the plan gives the
	// subnet a range, so nothing gets to it over IPv6; no subnet has one in a VPC that has
	// none, which its route table is in too.
	noV6 := func(ids ...string) bool {
		return slices.ContainsFunc(ids, func(id string) bool {
			vpc := cmp.Or(now.vpcOf[id], was.vpcOf[id])
			return was.noV6[id] || now.noV6[id] || was.noV6[vpc] || now.noV6[vpc]
		})
	}
	wasTables, wasSubnets := routedToInternet(was)
	nowTables, nowSubnets := routedToInternet(now)
	news := func(now, was families, ids ...string) families {
		return now.over(was.any() && noV6(ids...)).beyond(was)
	}
	for _, id := range slices.Sorted(maps.Keys(nowTables)) {
		if news := news(nowTables[id], wasTables[id], id); news.any() && unseen(id) {
			notes = append(notes, whyAs("route table", id, "is given a route to the internet"+news.alone(), "subnets the plan does not describe may use it"))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(nowSubnets)) {
		if news := news(nowSubnets[id], wasSubnets[id], id); news.any() && unseen(id) {
			notes = append(notes, whyAs("subnet", id, "is routed to the internet"+news.alone(), "instances the plan does not describe may be in it"))
		}
	}
	// Subnets the plan puts behind a route table nobody holds, or leaves to their VPC's main
	// one where nobody holds that, and VPCs it gives another main table: where the table it
	// leaves had no route to the internet, or was not known to have one, the new one may,
	// unless the plan holds its default route.
	settledBy := defaultRoutes(now)
	held := func(id string) bool { return now.described[id] || IsPlaceholder(id) || inLive[id] }
	wasTableOf, nowTableOf := map[string]string{}, map[string]string{}
	for _, sn := range was.Subnets {
		wasTableOf[sn.SubnetID] = sn.RouteTableID
	}
	for _, sn := range now.Subnets {
		nowTableOf[sn.SubnetID] = sn.RouteTableID
	}
	for _, id := range slices.Sorted(maps.Keys(nowTableOf)) {
		from, to := wasTableOf[id], nowTableOf[id]
		if to != "" && to != from && !held(to) && wasTables[from].or(settledBy[to]).lacks(noV6(id, from, to)) && unseen(id) {
			notes = append(notes, whyAs("subnet", id, "is put behind route table "+to+", whose routes the plan does not hold"+wasTables[from].other(), "instances the plan does not describe may be in it"))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(now.leftTable)) {
		if from := now.leftTable[id]; nowTableOf[id] == "" && wasTables[from].lacks(noV6(id, from)) && unseen(id) {
			notes = append(notes, whyAs("subnet", id, "leaves route table "+from+" for the main one of its VPC, which the plan does not hold"+wasTables[from].other(), "instances the plan does not describe may be in it"))
		}
	}
	for _, vpc := range slices.Sorted(maps.Keys(now.mains)) {
		from, to := was.mains[vpc], now.mains[vpc]
		by := news(nowTables[to], wasTables[from], vpc)
		switch {
		case from == to || !unseen(vpc) || !wasTables[from].lacks(noV6(vpc)):
		case by.any():
			if !news(nowTables[to], wasTables[to], to).any() || !unseen(to) { // otherwise its route is noted above
				notes = append(notes, whyAs("VPC", vpc, "is given the main route table "+to+", which leads to the internet"+by.alone(), "subnets the plan does not describe may use it"))
			}
		case to == "":
			notes = append(notes, whyAs("VPC", vpc, "loses its main route table "+from+" to another the plan does not hold"+wasTables[from].other(), "subnets the plan does not describe may use it"))
		case !held(to) && wasTables[from].or(settledBy[to]).lacks(noV6(vpc)):
			notes = append(notes, whyAs("VPC", vpc, "is given the main route table "+to+", whose routes the plan does not hold"+wasTables[from].other(), "subnets the plan does not describe may use it"))
		}
	}

	// Network ACLs that let in more than they did, and subnets put under another ACL. One the
	// plan holds in part - entries it puts in an ACL managed elsewhere - may let in more where
	// what the plan holds does not (mayLetIn).
	wasACL, nowACL := map[string]naclRecord{}, map[string]naclRecord{}
	for _, a := range was.NetworkACLs {
		wasACL[a.NetworkACLID] = a
	}
	for _, a := range now.NetworkACLs {
		nowACL[a.NetworkACLID] = a
	}
	for _, id := range slices.Sorted(maps.Keys(unionKeys(wasACL, nowACL))) {
		if was.described[id] && !now.described[id] {
			continue // destroyed, or no longer the configuration's: its subnets are below
		}
		lets := mayLetIn
		if now.described[id] {
			lets = letsInMore
		}
		if more := lets(wasACL[id], nowACL[id]); more.Transport() && unseen(id) {
			notes = append(notes, whyAs("network ACL", id, "lets in more from the internet ("+more.String()+")",
				"subnets the plan does not describe may use it"))
		}
	}
	wasSubnetACL := map[string]string{}
	for _, sn := range was.Subnets {
		wasSubnetACL[sn.SubnetID] = sn.NetworkACLID
	}
	for _, sn := range now.Subnets {
		id, to := sn.SubnetID, sn.NetworkACLID
		if to == "" || to == wasSubnetACL[id] || now.leftACL[id] != "" || !unseen(id) {
			continue
		}
		if a, ok := nowACL[to]; ok && (now.described[to] || IsPlaceholder(to)) {
			if v4, v6 := aclAdmits(a); !v4.Union(v6).Transport() {
				continue // an ACL that lets nothing in opens nothing
			}
		}
		notes = append(notes, whyAs("subnet", id, "is put under network ACL "+to,
			"instances the plan does not describe may be in it"))
	}
	// Those the plan takes out of an ACL go to the default one of their VPC, which opens what
	// that kept out, unless the plan holds the route table of the subnet, and it does not lead
	// to the internet, nor does a network load balancer forward to an instance there.
	fronted := now.behindNLB()
	aclOf := map[string]string{}
	for _, sn := range now.Subnets {
		aclOf[sn.SubnetID] = sn.NetworkACLID
	}
	for _, id := range slices.Sorted(maps.Keys(now.leftACL)) {
		table := nowTableOf[id]
		if !unseen(id) || (now.described[table] || IsPlaceholder(table)) && !now.onMain[id] && !nowTables[table].any() && !fronted[id] {
			continue
		}
		from, to := now.leftACL[id], aclOf[id]
		var left naclRecord // one the plan does not hold may have kept everything out
		if was.described[from] {
			left = wasACL[from]
		}
		into, which := andAll(naclRecord{}), "the default one of its VPC, which the plan does not hold"
		if to != "" {
			into, which = nowACL[to], to
		}
		if noV6(id) {
			into.Entries = slices.DeleteFunc(slices.Clone(into.Entries), func(e naclEntry) bool { return e.Ipv6CidrBlock != "" })
		}
		if letsInMore(left, into).Transport() {
			why := "instances the plan does not describe may be in it"
			if fronted[id] {
				why = "a network load balancer passes on the internet's own addresses to an instance in it"
			}
			notes = append(notes, whyAs("subnet", id, "leaves network ACL "+from+" for "+which, why))
		}
	}

	// What the plan adds or changes, in groups whose rules are elsewhere.
	member := func(who string, groups []string) {
		for _, g := range groups {
			if !now.described[g] && unseen(g) {
				notes = append(notes, w.lacks(who, "security group "+g, "rules"))
			}
		}
	}
	same := map[string]bool{}
	for _, id := range unchangedExposure(was, now) {
		same[id] = true
	}
	for _, inst := range now.Instances {
		if !same[inst.InstanceID] {
			var groups []string
			for _, g := range inst.SecurityGroups {
				groups = append(groups, g.GroupID)
			}
			// And those of the interfaces it is reached through on their own.
			for _, ni := range inst.NetworkInterfaces {
				if ni.Groups == nil {
					continue
				}
				for _, g := range *ni.Groups {
					if !slices.Contains(groups, g.GroupID) {
						groups = append(groups, g.GroupID)
					}
				}
			}
			member(now.address[inst.InstanceID], groups)
		}
	}
	wasLB := map[string]string{}
	for _, lb := range was.LoadBalancers {
		wasLB[lb.LoadBalancerArn] = fingerprint(lb)
	}
	for _, lb := range now.LoadBalancers {
		if wasLB[lb.LoadBalancerArn] == fingerprint(lb) {
			continue
		}
		name := "load balancer " + lb.LoadBalancerName
		if now.described[lb.LoadBalancerArn] {
			member(name, lb.SecurityGroups)
			continue
		}
		if unseen(lb.LoadBalancerArn) {
			notes = append(notes, whyAs("load balancer", lb.LoadBalancerName, "gets a listener or a target group",
				"the plan does not describe its scheme, subnets or security groups"))
		}
	}
	wasSvc := map[string]string{}
	for _, svc := range was.ECSServices {
		wasSvc[svc.ServiceArn] = fingerprint(svc)
	}
	for _, svc := range now.ECSServices {
		if wasSvc[svc.ServiceArn] != fingerprint(svc) && !now.unnamed[svc.ServiceArn] { // that names its groups: of the rest, only what a route takes for open (Plan.suppose)
			member("ECS service "+svc.ServiceName, svc.SecurityGroups)
		}
	}
	wasTask := map[string]bool{}
	for _, t := range was.unknownTask {
		wasTask[t] = true
	}
	for _, t := range now.unknownTask {
		parts := strings.SplitN(t, "\x00", 3)
		if wasTask[t] || len(parts) < 3 {
			continue
		}
		notes = append(notes, taskNote(parts[0], parts[2]))
	}
	// A network interface the plan does not describe, which an instance is launched with, an
	// Elastic IP is bound to, a group is added to, or the plan attaches to an instance: what
	// it is attached to, the groups it is reached through and any address it has are not the
	// plan's to say. And an interface attached to an instance outside the plan, which an
	// Elastic IP or a group the plan adds, or an address of its own, reaches that one through:
	// where that leads is not the plan's to say. And an interface there before the plan,
	// attached to an instance of it: an address bound to it outside the plan, which the plan
	// does not show, may lead there. Each is noted where it is new, or where what
	// it is reached with changed, or where the plan changes what lies beyond the instance a
	// route through it reaches (behind) - beyond any instance already running, where which one
	// it reaches is not known.
	wasIface := map[string]bool{}
	for _, f := range slices.Concat(was.foreignIface, was.foreignEIP, was.foreignSG, was.foreignInst, was.quiet) {
		wasIface[f] = true
	}
	due := func(f string) (bool, string) {
		inst, reaches := now.behind[f]
		switch {
		case !wasIface[f]:
			return true, ""
		case reaches && behind != nil && behind(inst):
			return true, ", and the plan changes where a route through it leads"
		}
		return false, ""
	}
	for _, f := range now.foreignIface {
		parts := strings.SplitN(f, "\x00", 4)
		ok, more := due(f)
		switch {
		case !ok || len(parts) < 4:
		case parts[2] == "launched":
			notes = append(notes, parts[0]+": it is launched with the network interface "+parts[1]+", which is outside the plan, so the security groups it is reached through are not known"+more)
		case parts[2] == "bound":
			notes = append(notes, parts[0]+": its network interface "+parts[1]+", which an Elastic IP is bound to, is outside the plan, so the security groups the address is reached through are not known"+more)
		default:
			notes = append(notes, parts[0]+": its network interface "+parts[1]+" is outside the plan, so the addresses it gives the instance, and the security groups they are reached through, are not known"+more)
		}
	}
	for _, f := range now.foreignEIP {
		eip, iface, _ := strings.Cut(f, "\x00")
		if ok, more := due(f); ok {
			notes = append(notes, eip+": the network interface "+iface+" it is bound to is outside the plan, so the instance it is an address of, if any, is not known"+more)
		}
	}
	for _, f := range now.foreignSG {
		attachment, rest, _ := strings.Cut(f, "\x00")
		iface, _, _ := strings.Cut(rest, "\x00")
		if ok, more := due(f); ok {
			notes = append(notes, attachment+": the network interface "+iface+" it adds a security group to is outside the plan, so the instance it is attached to, if any, is not known"+more)
		}
	}
	for _, f := range now.foreignInst {
		parts := strings.SplitN(f, "\x00", 5)
		ok, more := due(f)
		switch {
		case !ok || len(parts) < 5:
		case parts[3] == "bound":
			notes = append(notes, parts[0]+": the network interface "+parts[1]+" it is bound to is attached to the instance "+parts[2]+", which is outside the plan, so where the address leads is not known"+more)
		case parts[3] == "grouped":
			notes = append(notes, parts[0]+": the network interface "+parts[1]+" it adds a security group to is attached to the instance "+parts[2]+", which is outside the plan, so where the group leads is not known"+more)
		case parts[3] == "public":
			notes = append(notes, parts[0]+": it has a public address and is attached to the instance "+parts[2]+", which is outside the plan, so where the address leads is not known"+more)
		case parts[3] == "attached":
			notes = append(notes, parts[0]+": it attaches the network interface "+parts[1]+", which is outside the plan, to the instance "+parts[2]+", which is outside it too, so what reaches that instance through it is not known"+more)
		case parts[3] == "direct":
			notes = append(notes, parts[0]+": it binds an Elastic IP to the instance "+parts[2]+", which is outside the plan, so where the address leads is not known"+more)
		case parts[3] == "joined":
			notes = append(notes, parts[0]+": it is attached to the instance "+parts[2]+", which is outside the plan, so what reaches that instance through it is not known"+more)
		case parts[3] == "before":
			notes = append(notes, parts[0]+": it was there before the plan, which does not show an address bound to it outside the plan, such as an Elastic IP, so where such an address leads through "+parts[2]+" is not known"+more)
		case parts[3] == "alone":
			notes = append(notes, parts[0]+": it has a public or IPv6 address and the plan attaches it to no instance, so where the address leads, if anywhere, is not known"+more)
		default:
			notes = append(notes, parts[0]+": it has an IPv6 address and is attached to the instance "+parts[2]+", which is outside the plan, so where the address leads is not known"+more)
		}
	}
	// A target that was registered there is no gain, whoever forwarded to it until now.
	registered := map[string]bool{}
	groups := slices.Clone(was.looseGroups)
	for _, lb := range was.LoadBalancers {
		groups = append(groups, lb.TargetGroups...)
	}
	for _, g := range groups {
		for _, t := range g.Targets {
			registered[g.TargetGroupArn+"\x00"+t.ID] = true
		}
	}
	for _, g := range now.looseGroups {
		for _, t := range g.Targets {
			if !registered[g.TargetGroupArn+"\x00"+t.ID] && unseen(g.TargetGroupArn) {
				notes = append(notes, whyAs("target group", g.TargetGroupArn, "gains target "+t.ID,
					"the load balancer that forwards to it is not in the plan"))
			}
		}
	}

	// Routes that ask for nothing, added to APIs the configuration does not define or led to
	// something else, stages, and resource policies that let more in.
	api := func(id, what, lacks string) {
		if !planned.api.described[id] && unseen(id) {
			notes = append(notes, whyAs("API", id, what, "the plan does not describe its "+lacks))
		}
	}
	wasRoutes := map[[2]string]string{}
	for _, r := range openRoutes(prior.api) {
		wasRoutes[[2]string{r.api, r.key}] = r.calls
	}
	for _, r := range openRoutes(planned.api) {
		switch calls, was := wasRoutes[[2]string{r.api, r.key}]; {
		case !was:
			api(r.api, "gets a route that asks for nothing ("+r.key+")", "stages or resource policy")
		case calls != r.calls:
			api(r.api, "leads a route that asks for nothing ("+r.key+") to something else", "stages or resource policy")
		}
	}
	wasStages, wasGiven, given := prior.api.stages(), prior.api.given(), planned.api.given()
	for _, s := range slices.Sorted(maps.Keys(planned.api.stages())) {
		switch id, stage, _ := strings.Cut(s, "\x00"); {
		case !wasStages[s]:
			api(id, "gets the stage "+stage, "routes or resource policy")
		case !maps.Equal(wasGiven[s], given[s]):
			api(id, "gets other variables on its stage "+stage, "routes or resource policy")
		}
	}
	wasPolicy, nowPolicy := map[string]int{}, map[string]int{}
	for _, a := range prior.api.RestAPIs {
		wasPolicy[a.ID] = letsIn(a.Policy)
	}
	for _, a := range planned.api.RestAPIs {
		nowPolicy[a.ID] = letsIn(a.Policy)
	}
	for _, id := range slices.Sorted(maps.Keys(planned.api.unpolicied)) {
		if wasPolicy[id] == letsNobody || wasPolicy[id] == letsSome {
			api(id, "loses its resource policy", "stages or endpoint")
		}
	}
	for _, id := range slices.Sorted(maps.Keys(nowPolicy)) {
		if nowPolicy[id] == letsAnyone && wasPolicy[id] != letsAnyone {
			api(id, "gets a resource policy that lets anyone call it", "stages or endpoint")
		}
	}

	// The account's Block Public Access, which closes buckets the plan does not describe. A
	// bucket's own closes that one alone (unblocked).
	wasOn, _ := prior.s3.blocked()
	nowOn, _ := planned.s3.blocked()
	for _, id := range slices.Sorted(maps.Keys(wasOn)) {
		if off := lifted(wasOn[id], nowOn[id]); len(off) > 0 {
			notes = append(notes, "S3 Block Public Access of account "+id+" is taken away ("+strings.Join(off, ", ")+
				"), and a bucket the plan does not describe may be public but for it")
		}
	}
	return dedupe(notes)
}

// How much of the internet a REST API's resource policy lets call it.
const (
	noPolicy = iota // the state holds none: it may have one put on it elsewhere
	letsNobody
	letsSome // everyone but those outside a fixed network
	letsAnyone
)

func letsIn(policy any) int {
	if policy == nil {
		return noPolicy
	}
	pol, err := ingestion.ParseResourcePolicy(policy)
	switch {
	case err != nil: // unreadable, which errs toward reporting
	case !pol.Public("execute-api:Invoke"):
		return letsNobody
	case pol.Confined("execute-api:Invoke"):
		return letsSome
	}
	return letsAnyone
}

// given are the variables of those stages, each stage after its API.
func (b apiBundle) given() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, a := range b.RestAPIs {
		for s, vars := range a.StageVariables {
			out[a.ID+"\x00"+s] = vars
		}
	}
	for _, a := range b.HTTPAPIs {
		for s, vars := range a.StageVariables {
			out[a.APIID+"\x00"+s] = vars
		}
	}
	return out
}

// stages are the stages a state's APIs are deployed to, each after its API.
func (b apiBundle) stages() map[string]bool {
	out := map[string]bool{}
	for _, a := range b.RestAPIs {
		for _, s := range a.Stages {
			out[a.ID+"\x00"+s] = true
		}
	}
	for _, a := range b.HTTPAPIs {
		for _, s := range a.Stages {
			out[a.APIID+"\x00"+s] = true
		}
	}
	return out
}

// LiveReadSettles says whether a note outside the plan (ingestion.Change.Outside) is one a
// live read of the account can settle: what the account holds and the plan does not
// describe - its network, its load balancers and APIs, its roles and policies, and what one
// of the plan's resources uses of them. What the read does not bring (byHand) and what is
// said of a network interface (AboutAnInterface) are listed with it or without.
func LiveReadSettles(note string) bool {
	if strings.HasPrefix(note, "bucket ") || containsAny(note, byHand) || AboutAnInterface(note) {
		return false
	}
	for _, kind := range liveKinds {
		if strings.HasPrefix(note, kind+" ") {
			return true
		}
	}
	return containsAny(note, liveParts)
}

// AboutAnInterface says whether a note outside the plan is about a network interface the
// plan does not describe, or an instance outside it that one or an Elastic IP is attached
// to: a data source read while planning settles the first, managing the instance the second.
func AboutAnInterface(note string) bool { return containsAny(note, interfaceParts) }

// What tells the notes outside the plan apart. liveKinds are what those a live read can
// settle name first (words.elsewhere), liveParts what others say of a resource of the plan;
// interfaceParts are what is said of a network interface, and byHand of what neither a live
// read nor a data source brings.
var (
	liveKinds = []string{"security group", "route table", "subnet", "network ACL", "load balancer", "target group", "API", "VPC", "role", "user"}
	liveParts = []string{": its security group ", ": its subnet", ": the plan puts it in other subnets", ": the plan holds no listener of it",
		": it leads to ", ": its instance profile ", ": the role it holds, ", ": it is defined outside the plan", ": the policy ",
		": its permissions boundary ", ": it trusts ", ": the plan lets the API ", ": the plan lets any API ", ": it runs the task definition ",
		": the plan takes it off the task definition ", ": the plan registers another revision ", ": its " + vpcDefault}
	interfaceParts = []string{"network interface ", " Elastic IP", ": it is attached to the instance ", ": it has a public address and is attached to the instance ",
		": it has an IPv6 address and is attached to the instance ", ": it has a public or IPv6 address and the plan attaches it to no instance"}
	byHand = []string{"prefix list ", ": its task definition ", ": the launch template ", " OpenAPI document", " URL", "Block Public Access",
		valueless, ": the plan turns its default endpoint on", goesBy}
)

func containsAny(s string, parts []string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
}

// openRoute is a route that asks for nothing: of which API, its key, and what it calls.
type openRoute struct{ api, key, calls string }

// openRoutes lists the routes of a state's APIs that ask for nothing.
func openRoutes(b apiBundle) []openRoute {
	var out []openRoute
	for _, a := range b.RestAPIs {
		for _, m := range a.Methods {
			if m.open() {
				out = append(out, openRoute{a.ID, m.HTTPMethod + " " + m.Path, called(m.IntegrationURI, a.StageVariables)})
			}
		}
	}
	for _, a := range b.HTTPAPIs {
		uris := map[string]string{}
		for _, in := range a.Integrations {
			uris["integrations/"+in.IntegrationID] = called(in.IntegrationURI, a.StageVariables)
		}
		for _, rt := range a.Routes {
			if rt.open() {
				out = append(out, openRoute{a.APIID, rt.RouteKey, cmp.Or(uris[rt.Target], rt.Target)})
			}
		}
	}
	return out
}

// called is what an integration's URI calls, in one stage or another: of a function, not
// which version or alias of it, since a deployment moves those.
func called(uri string, vars variables) string {
	var out []string
	for _, in := range apigateway.InStages(uri, vars) {
		if !apigateway.Unnamed(in) {
			in = cmp.Or(functionARN.FindString(in), in)
		}
		out = append(out, in)
	}
	return strings.Join(dedupe(out), " ")
}

// fingerprint is a record in one comparable string.
func fingerprint(x any) string {
	b, _ := json.Marshal(x)
	return string(b)
}

// families are the address families something is so for.
type families struct{ v4, v6 bool }

func (f families) any() bool { return f.v4 || f.v6 }

// beyond are the families it is so for and was not.
func (f families) beyond(was families) families { return families{f.v4 && !was.v4, f.v6 && !was.v6} }

// over leaves out IPv6, where noV6 says there is none.
func (f families) over(noV6 bool) families { return families{f.v4, f.v6 && !noV6} }

// alone says so where it is IPv6 alone.
func (f families) alone() string {
	if f.v6 && !f.v4 {
		return " over IPv6"
	}
	return ""
}

// or is so for a family of either.
func (f families) or(g families) families { return families{f.v4 || g.v4, f.v6 || g.v6} }

// lacks reports whether it is not so for a family: IPv6 included, unless noV6 says there is none.
func (f families) lacks(noV6 bool) bool { return !f.v4 || !f.v6 && !noV6 }

// other says by which family a table nobody holds may lead to the internet where this one, in
// its place until then, led there by the other alone.
func (f families) other() string {
	switch {
	case f.v4 && !f.v6:
		return " and may lead to the internet over IPv6 too"
	case f.v6 && !f.v4:
		return " and may lead to the internet over IPv4 too"
	}
	return ""
}

// routedToInternet lists the route tables of a view with a default route through an
// internet gateway, and the subnets that use one, with the address families it carries.
func routedToInternet(b netBundle) (tables, subnets map[string]families) {
	tables, subnets = map[string]families{}, map[string]families{}
	for _, t := range b.RouteTables {
		for _, r := range t.Routes {
			if strings.HasPrefix(r.GatewayID, "igw-") && (r.DestinationCidrBlock == "0.0.0.0/0" || r.DestinationIpv6CidrBlock == "::/0") {
				f := tables[t.RouteTableID]
				tables[t.RouteTableID] = families{f.v4 || r.DestinationCidrBlock == "0.0.0.0/0", f.v6 || r.DestinationIpv6CidrBlock == "::/0"}
			}
		}
	}
	for _, sn := range b.Subnets {
		if f := tables[sn.RouteTableID]; f.any() {
			subnets[sn.SubnetID] = f
		}
	}
	return tables, subnets
}

// defaultRoutes are the address families each route table of a view has a default route for,
// wherever that leads: AWS keeps one for each, so nobody else gives the table another.
func defaultRoutes(b netBundle) map[string]families {
	out := map[string]families{}
	for _, t := range b.RouteTables {
		f := families{}
		for _, r := range t.Routes {
			f = f.or(families{r.DestinationCidrBlock == "0.0.0.0/0", r.DestinationIpv6CidrBlock == "::/0"})
		}
		out[t.RouteTableID] = f
	}
	return out
}

// unionKeys are the keys of either map.
func unionKeys[K comparable, V any](a, b map[K]V) map[K]bool {
	out := map[K]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// changedNodes are the assets whose reachability a view of the network changes: the ones
// whose exposure differs between the two, and the ones a new network route leads to. A
// rule added to a group outside the configuration changes the instances in the group, and
// those are what the change is judged by.
func changedNodes(before, after []ontology.Event) map[string]bool {
	out := map[string]bool{}
	was := map[string]string{}
	edges := map[string]bool{}
	for _, ev := range before {
		for _, n := range ev.Nodes {
			was[n.ID] = exposureOf(n.Properties)
		}
		for _, e := range ev.Edges {
			edges[string(e.Type)+"\x00"+e.From+"\x00"+e.To] = true
		}
	}
	for _, ev := range after {
		for _, n := range ev.Nodes {
			if fp, ok := was[n.ID]; ok && fp != exposureOf(n.Properties) {
				out[n.ID] = true
			}
		}
		for _, e := range ev.Edges {
			if networkEdge[e.Type] && !edges[string(e.Type)+"\x00"+e.From+"\x00"+e.To] {
				out[e.To] = true
			}
		}
	}
	return out
}

// changedBehind are the assets beyond which a plan changes something: those from which, in
// the state it leads to, an asset it adds or changes is reached, or an edge it adds or
// changes - a role an instance takes, what that role may do, a store now marked as one to
// keep. A route the plan does not describe, which reaches one of them, leads somewhere new
// though the route itself is as it was. What reaches an asset - its exposure - and its name
// are left out: they change what leads to it, not what lies beyond it. What the plan takes
// away is left out too: a route ends sooner, not elsewhere.
func changedBehind(before, after []ontology.Event) map[string]bool {
	read := func(evs []ontology.Event) (nodes, edges map[string]string) {
		props := map[string]map[string]any{}
		all := map[string][]string{}
		for _, ev := range evs {
			for _, n := range ev.Nodes {
				m := props[n.ID]
				if m == nil {
					m = map[string]any{}
					props[n.ID] = m
				}
				for k, v := range n.Properties {
					m[k] = v
				}
				m["\x00label"] = n.Label
			}
			for _, e := range ev.Edges {
				k := string(e.Type) + "\x00" + e.From + "\x00" + e.To
				all[k] = append(all[k], fingerprint(e))
			}
		}
		nodes, edges = map[string]string{}, map[string]string{}
		for id, m := range props {
			for _, k := range ingestion.ReachProps {
				delete(m, k)
			}
			nodes[id] = fingerprint(m)
		}
		for k, fps := range all {
			slices.Sort(fps)
			edges[k] = strings.Join(fps, "\n")
		}
		return nodes, edges
	}
	wasNodes, wasEdges := read(before)
	nowNodes, nowEdges := read(after)
	out := map[string]bool{}
	var queue []string
	mark := func(id string) {
		if !out[id] {
			out[id] = true
			queue = append(queue, id)
		}
	}
	for id, fp := range nowNodes {
		if was, ok := wasNodes[id]; !ok || was != fp {
			mark(id)
		}
	}
	into := map[string][]string{}
	for k, fp := range nowEdges {
		parts := strings.SplitN(k, "\x00", 3)
		into[parts[2]] = append(into[parts[2]], parts[1])
		if was, ok := wasEdges[k]; !ok || was != fp {
			mark(parts[1])
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, from := range into[id] {
			mark(from)
		}
	}
	return out
}

// networkEdge are the edges the network feed draws: one instance reaching another, a load
// balancer reaching its targets.
var networkEdge = map[ontology.EdgeType]bool{ontology.EdgeConnectsTo: true, ontology.EdgeRoutesTo: true}

// exposureOf is a node's exposure, in one comparable string.
func exposureOf(props map[string]any) string {
	var b strings.Builder
	for _, k := range ingestion.ReachProps {
		if k != ontology.PropExposureBasis { // more was read, and the exposure is the same
			fmt.Fprintf(&b, "%s=%v;", k, props[k])
		}
	}
	return b.String()
}

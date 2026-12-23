package terraform

import (
	"cmp"
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// Load balancers and ECS services, in the shapes the AWS connector flattens them into the
// network feed: per load balancer its scheme, groups, subnets, the ports its listeners
// serve and the targets of the groups it forwards to; per ECS service its groups, subnets,
// public address, task role and the target groups it registers in.
//
// A load balancer forwards to a target group through a listener's default action or a
// listener rule. Targets come from aws_lb_target_group_attachment; the ones an Auto
// Scaling group or an ECS service registers are not in the plan - an ECS service's are
// read from the service, and laid over the account, a target group's live targets stay.

// mappedAsItWas reports whether a load balancer the plan changes in place, as it would
// leave it, maps the subnets it mapped before (mapped). One it replaces is planned as one it
// creates, from no mapping before.
func (p *Plan) mappedAsItWas(v View, r *Resource, mapped []string) bool {
	was := p.byAddr[Prior][r.Address]
	if v != Planned || was == nil || contains(r.Actions, "create") {
		return false
	}
	n, _ := p.Count(Prior, was, "subnet_mapping") // settled: the state holds every value
	before := map[string]bool{}
	for i := range n {
		sn, _ := p.Single(Prior, was, "subnet_mapping", i, "subnet_id") // settled: the state holds every value
		before[sn] = true
	}
	now := map[string]bool{}
	for _, sn := range mapped {
		now[sn] = true
	}
	return maps.Equal(before, now)
}

func (p *Plan) loadBalancers(v View, b *netBundle) []string {
	var notes []string
	lbs := map[string]*lbRecord{}
	var order []string
	lb := func(arn string) *lbRecord {
		if r, ok := lbs[arn]; ok {
			return r
		}
		r := &lbRecord{LoadBalancerArn: arn, LoadBalancerName: ingestion.LoadBalancerNameFromARN(arn), Type: lbTypeOf(arn)}
		lbs[arn] = r
		order = append(order, arn)
		return r
	}
	for _, r := range p.Resources(v, "aws_lb", "aws_alb") {
		if !r.Managed() {
			continue
		}
		arn := p.arnOf(v, r)
		rec := lb(arn)
		rec.LoadBalancerName, rec.Type = p.nameOf(v, r), p.lbType(r)
		rec.Scheme = "internet-facing"
		// Unsettled, it reads as internet-facing, which errs toward reporting.
		if internal, _, _ := p.Flag(v, r, "internal"); internal {
			rec.Scheme = "internal"
		}
		ipType, settled := p.Single(v, r, "ip_address_type")
		if !settled {
			ipType = "dualstack" // public on both address families: the most it can be
		}
		rec.IPAddressType = ipType
		groups, groupsSettled := p.All(v, r, "security_groups")
		rec.SecurityGroups = groups
		subnets, subnetsSettled := p.All(v, r, "subnets")
		var mapped []string
		n, mappingSettled := p.Count(v, r, "subnet_mapping")
		for i := range n {
			sn, settled := p.Single(v, r, "subnet_mapping", i, "subnet_id")
			if sn != "" {
				subnets = append(subnets, sn)
				mapped = append(mapped, sn)
			}
			if !settled || sn == "" {
				notes = append(notes, r.Address+": a subnet it is in is known only after apply")
			}
		}
		for _, sn := range dedupe(subnets) {
			rec.AvailabilityZones = append(rec.AvailabilityZones, lbZone{SubnetID: sn})
		}
		// A mapping written in a dynamic block whose for_each is known only after apply is
		// planned, for a load balancer changed in place, as the one it has: the provider keeps
		// a set of blocks it cannot plan as it was, and marks known only after apply the
		// subnets it derives from it, which a change it can plan never leaves so beside the
		// mapping it had.
		if !subnetsSettled || !mappingSettled || (!p.Known(v, r, "subnets") && p.mappedAsItWas(v, r, mapped)) {
			notes = append(notes, r.Address+": the subnets it is in are known only after apply")
		}
		// No group at all, a load balancer takes its VPC's default one, which the plan does
		// not say: known only after apply, an empty list is not one.
		if !groupsSettled || (len(groups) == 0 && !p.Known(v, r, "security_groups")) {
			notes = append(notes, r.Address+": its security groups are known only after apply")
		}
		b.described[arn] = true
	}

	forwards := map[string][]string{} // load balancer -> target groups
	forwarded := map[[2]string]bool{} // (load balancer, target group)
	listenerLB := map[string]string{} // listener -> load balancer
	forward := func(lbArn string, tgs ...string) {
		for _, tg := range tgs {
			if k := [2]string{lbArn, tg}; tg != "" && !forwarded[k] {
				forwarded[k] = true
				forwards[lbArn] = append(forwards[lbArn], tg)
			}
		}
	}
	for _, r := range p.Resources(v, "aws_lb_listener", "aws_alb_listener") {
		if !r.Managed() {
			continue
		}
		lbArn, settled := p.Single(v, r, "load_balancer_arn")
		if !settled || lbArn == "" {
			notes = append(notes, r.Address+": the load balancer it listens on is known only after apply")
			continue
		}
		rec := lb(lbArn)
		proto, settled := p.Single(v, r, "protocol")
		l := listener{Protocol: strings.ToUpper(proto)}
		switch {
		case !settled:
			l.Protocol = "TCP_UDP" // every transport a listener serves: the most it can be
		case l.Protocol == "":
			l.Protocol = "HTTP"
			if rec.Type == "network" {
				l.Protocol = "TCP"
			}
		}
		// Unsettled, the port is not there, and the listener reads as serving every port,
		// which errs toward reporting.
		if port, ok, _ := p.Number(v, r, "port"); ok {
			l.Port = &port
		}
		rec.Listeners = append(rec.Listeners, l)
		listenerLB[p.arnOf(v, r)] = lbArn
		groups, settled := p.forwardTargets(v, r, "default_action")
		forward(lbArn, groups...)
		if !settled {
			notes = append(notes, r.Address+": a target group it forwards to is known only after apply")
		}
	}
	for _, r := range p.Resources(v, "aws_lb_listener_rule", "aws_alb_listener_rule") {
		if !r.Managed() {
			continue
		}
		l, settled := p.Single(v, r, "listener_arn")
		lbArn := listenerLB[l]
		if lbArn == "" && strings.Contains(l, ":listener/") {
			lbArn = ingestion.LoadBalancerARNFromListener(l)
		}
		if !settled || lbArn == "" {
			notes = append(notes, r.Address+": the listener it adds to is known only after apply")
			continue
		}
		lb(lbArn)
		groups, settled := p.forwardTargets(v, r, "action")
		forward(lbArn, groups...)
		if !settled {
			notes = append(notes, r.Address+": a target group it forwards to is known only after apply")
		}
	}

	tgs := map[string]*tgRecord{}
	typed := map[string]bool{} // groups the configuration defines, with their target type
	var tgOrder []string
	tg := func(arn string) *tgRecord {
		if t, ok := tgs[arn]; ok {
			return t
		}
		t := &tgRecord{TargetGroupArn: arn, TargetType: "instance", Targets: []target{}}
		tgs[arn] = t
		tgOrder = append(tgOrder, arn)
		return t
	}
	for _, r := range p.Resources(v, "aws_lb_target_group", "aws_alb_target_group") {
		if !r.Managed() {
			continue
		}
		t := tg(p.arnOf(v, r))
		typed[t.TargetGroupArn] = true
		if v == Planned && contains(r.Actions, "create") {
			b.described[t.TargetGroupArn] = true
		}
		if tt, settled := p.Single(v, r, "target_type"); tt != "" {
			t.TargetType = tt
		} else if !settled {
			notes = append(notes, r.Address+": the type of its targets is known only after apply")
		}
		// What a load balancer reaches its targets on: without it, it reaches none.
		proto, protoSettled := p.Single(v, r, "protocol")
		t.Protocol = proto
		port, ok, portSettled := p.Number(v, r, "port")
		if ok {
			t.Port = &port
		}
		if !protoSettled || !portSettled {
			notes = append(notes, r.Address+": the port its targets are reached on is known only after apply")
		}
		if vpc, _ := p.Single(v, r, "vpc_id"); !b.adopted[vpc] { // unsettled: any
			t.VpcID = vpc
		}
	}
	for _, r := range p.Resources(v, "aws_lb_target_group_attachment", "aws_alb_target_group_attachment") {
		if !r.Managed() {
			continue
		}
		group, groupSettled := p.Single(v, r, "target_group_arn")
		id, idSettled := p.Single(v, r, "target_id")
		if !groupSettled || !idSettled || group == "" || id == "" {
			notes = append(notes, r.Address+": the target it registers, or where, is known only after apply")
			continue
		}
		if a := p.mayName(v, "aws_lambda_function", "function_name", lambdaNameIn(id)); a != "" {
			notes = append(notes, r.Address+": the target it registers may be "+a+", whose name is known only after apply")
		}
		t := tg(group)
		if !typed[group] {
			t.TargetType = targetTypeOf(id)
		}
		tt := target{ID: id}
		port, ok, settled := p.Number(v, r, "port")
		if ok {
			tt.Port = &port
		}
		if !settled {
			notes = append(notes, r.Address+": the port its target is reached on is known only after apply")
		}
		t.Targets = append(t.Targets, tt)
	}

	attached := map[string]bool{}
	for _, arn := range order {
		rec := lbs[arn]
		for _, g := range forwards[arn] {
			rec.TargetGroups = append(rec.TargetGroups, *tg(g))
			attached[g] = true
		}
		b.LoadBalancers = append(b.LoadBalancers, *rec)
	}
	// Target groups no load balancer of the plan forwards to: their targets are laid over
	// the account's groups of the same ARN.
	for _, arn := range tgOrder {
		if !attached[arn] && len(tgs[arn].Targets) > 0 {
			b.looseGroups = append(b.looseGroups, *tgs[arn])
		}
		// A group the configuration defines holds what it registers there: what else may, one
		// it registers nothing in, such as an Auto Scaling group, it does not say.
		if typed[arn] && len(tgs[arn].Targets) > 0 {
			b.described[arn] = true
		}
	}
	b.targetGroups = typed
	return notes
}

// forwardTargets are the target groups an action list forwards to: a forward action's
// target group, or each group of a weighted forward. settled is false when the plan
// cannot say which group one of them is.
func (p *Plan) forwardTargets(v View, r *Resource, block string) (out []string, settled bool) {
	var actions int
	actions, settled = p.Count(v, r, block) // unsettled: any of its actions may forward
	add := func(path ...any) {
		g, ok := p.Single(v, r, path...)
		if g != "" {
			out = append(out, g)
		}
		settled = settled && ok
	}
	for i := range actions {
		// Unsettled, the type reads as a forward, which errs toward reporting.
		if t, _ := p.Single(v, r, block, i, "type"); t != "" && t != "forward" {
			continue
		}
		add(block, i, "target_group_arn")
		weighted, ok := p.Count(v, r, block, i, "forward", 0, "target_group")
		settled = settled && ok
		for j := range weighted {
			add(block, i, "forward", 0, "target_group", j, "arn")
		}
	}
	return out, settled
}

// taskRole is the role a task definition gives its tasks.
type taskRole struct {
	arn     string
	settled bool // false: the plan cannot say which role it is
}

// nextTask is a service that keeps the task definition it runs while the plan registers
// another revision of it.
type nextTask struct {
	address, service, runs string
	role                   taskRole // of the one the plan registers
}

// taskRoles are the roles the task definitions of a state give: a definition is named by its
// ARN, by family and revision, or by its family alone, which runs the latest. held are the
// ARNs of those the configuration holds, by family, and latest the last revision of each.
func (p *Plan) taskRoles(v View) (roles map[string]taskRole, held map[string][]string, latest map[string]int) {
	roles, held, latest = map[string]taskRole{}, map[string][]string{}, map[string]int{}
	for _, r := range p.Resources(v, "aws_ecs_task_definition") {
		arn, settled := p.Single(v, r, "task_role_arn")
		role := taskRole{arn, settled}
		// Unsettled, the definition is not found by its family: a service that names it so is
		// noted as one whose definition is outside the plan (unknownTask).
		family, _ := p.Single(v, r, "family")
		// Unsettled, it is the revision the plan registers, which is the latest.
		rev, known, _ := p.Number(v, r, "revision")
		if !known && r.Managed() {
			rev = math.MaxInt
		}
		if _, taken := roles[p.arnOf(v, r)]; !taken || r.Managed() {
			roles[p.arnOf(v, r)] = role
		}
		if family == "" {
			continue
		}
		if known {
			roles[family+":"+strconv.Itoa(rev)] = role
		}
		if r.Managed() {
			held[family] = append(held[family], p.arnOf(v, r))
		}
		if was, seen := latest[family]; !seen || rev > was {
			latest[family], roles[family] = rev, role
		}
	}
	return roles, held, latest
}

// ran is the task definition a service named by its family ran before the plan, where that is
// a later revision than any the configuration holds: ECS runs the latest, which is that one
// still.
func (p *Plan) ran(r *Resource, family string, latest map[string]int) string {
	was := p.byAddr[Prior][r.Address]
	last, holds := latest[family]
	if was == nil || !holds {
		return ""
	}
	td, _ := p.Single(Prior, was, "task_definition") // settled: the state holds every value
	of, revision, _ := strings.Cut(td[strings.LastIndex(td, "/")+1:], ":")
	if n, err := strconv.Atoi(revision); err != nil || of != family || n <= last {
		return ""
	}
	return td
}

func (p *Plan) ecsServices(v View, b *netBundle) []string {
	var notes []string
	roles, held, latest := p.taskRoles(v)
	was := roles
	if v == Planned {
		was, _, _ = p.taskRoles(Prior)
	}
	for _, role := range roles {
		b.taskRoles[role.arn] = true
	}
	for _, r := range p.Resources(v, "aws_ecs_service") {
		if !r.Managed() {
			continue
		}
		blocks, settled := p.Count(v, r, "network_configuration")
		if blocks == 0 && !settled {
			notes = append(notes, r.Address+": its network configuration is known only after apply")
		}
		own := blocks > 0 // none in bridge or host mode: reached where its tasks register, on the instances they run on
		// Shown only, settled or not: the cluster a service runs in names it, and decides
		// nothing.
		cluster, _ := p.Single(v, r, "cluster")
		if cluster != "" && !strings.HasPrefix(cluster, "arn:") {
			region := p.regionOf(r)
			cluster = "arn:" + partitionOf(region) + ":ecs:" + region + ":" + p.accountOr() + ":cluster/" + cluster
		}
		svc := ecsRecord{ServiceArn: p.id(v, r), ServiceName: p.nameOf(v, r), ClusterArn: cluster}
		if own {
			var groupsSettled, subnetsSettled bool
			svc.SecurityGroups, groupsSettled = p.All(v, r, "network_configuration", 0, "security_groups")
			svc.Subnets, subnetsSettled = p.All(v, r, "network_configuration", 0, "subnets")
			svc.AssignPublicIP = "DISABLED"
			if pub, _, settled := p.Flag(v, r, "network_configuration", 0, "assign_public_ip"); pub {
				svc.AssignPublicIP = "ENABLED"
			} else if !settled {
				notes = append(notes, r.Address+": whether its tasks get a public address is known only after apply")
			}
			if !groupsSettled {
				notes = append(notes, r.Address+": its security groups are known only after apply")
			}
			if !subnetsSettled {
				notes = append(notes, r.Address+": the subnets it is in are known only after apply")
			}
			if groupsSettled && len(svc.SecurityGroups) == 0 {
				svc.SecurityGroups, b.unnamed[svc.ServiceArn] = []string{p.defaultGroup(v, b, svc.Subnets)}, true
			}
		}
		registries, settled := p.Count(v, r, "service_registries")
		if !settled {
			notes = append(notes, r.Address+": the Cloud Map services it registers in are known only after apply")
		}
		for i := range registries {
			arn, settled := p.Single(v, r, "service_registries", i, "registry_arn")
			if arn != "" {
				svc.Registries = append(svc.Registries, arn)
			}
			if !settled {
				notes = append(notes, r.Address+": a Cloud Map service it registers in is known only after apply")
			}
		}
		lbBlocks, settled := p.Count(v, r, "load_balancer")
		if !settled {
			notes = append(notes, r.Address+": the target groups it registers in are known only after apply")
		}
		for i := range lbBlocks {
			g, settled := p.Single(v, r, "load_balancer", i, "target_group_arn")
			if g != "" {
				svc.TargetGroups = append(svc.TargetGroups, g)
				b.described[g] = b.described[g] || b.targetGroups[g]
				if own && !b.targetGroups[g] {
					b.byAddress(g)
				}
			}
			if !settled {
				notes = append(notes, r.Address+": a target group it registers in is known only after apply")
			}
		}
		if !own && len(svc.TargetGroups)+len(svc.Registries) == 0 {
			continue // nothing leads to it but the instances its tasks run on
		}
		td, settled := p.Single(v, r, "task_definition")
		if !settled {
			notes = append(notes, r.Address+": its task definition is known only after apply")
		}
		name := td[strings.LastIndex(td, "/")+1:]
		family, _, pinned := strings.Cut(name, ":")
		if ran := p.ran(r, family, latest); ran != "" && !pinned {
			td, name, pinned = ran, ran[strings.LastIndex(ran, "/")+1:], true
		}
		role, found := roles[td]
		if !found {
			role, found = roles[name]
		}
		if !found && pinned {
			// A service keeps running a revision the plan takes away, until it is given another.
			if role, found = was[td]; !found {
				role, found = was[name]
			}
		}
		if !found && pinned {
			// A pipeline registers others, most often with the role of the one the state holds:
			// taken to be that one's, and listed as not known (unknownTask).
			role = was[family]
			b.guessedTask[svc.ServiceArn] = role.arn != ""
		}
		svc.TaskRoleArn = role.arn
		if found && !role.settled {
			notes = append(notes, r.Address+": the role its tasks hold is known only after apply")
		}
		if !found && td != "" {
			b.unknownTask = append(b.unknownTask, r.Address+"\x00"+svc.ServiceArn+"\x00"+td)
		}
		for _, arn := range held[family] {
			if _, there := was[arn]; pinned && settled && !there && td != arn {
				b.nextTask = append(b.nextTask, nextTask{r.Address, svc.ServiceArn, td, roles[arn]})
			}
		}
		b.ECSServices = append(b.ECSServices, svc)
	}
	return notes
}

// defaultGroup is the security group of what names none: the default one of the VPC of its
// subnets, by its identifier or, where the plan does not say that, by one nothing holds.
func (p *Plan) defaultGroup(v View, b *netBundle, subnets []string) string {
	vpc := ""
	for _, sn := range subnets {
		vpc = cmp.Or(vpc, b.vpcOf[sn])
	}
	if vpc == "" {
		return vpcDefault + "subnet " + strings.Join(subnets, ", ") + ")"
	}
	return cmp.Or(b.defaults[vpc], p.cameWith(v, 0)[vpc], vpcDefault+vpc+")")
}

// vpcDefault begins what stands for a default security group the plan does not say the
// identifier of, as a note names it.
const vpcDefault = "VPC's default security group ("

// byAddress has the load balancers that forward to a target group the configuration does not
// hold reach its targets by address: AWS lets a service whose tasks have network interfaces
// of their own register in no other.
func (b *netBundle) byAddress(group string) {
	for _, lb := range b.LoadBalancers {
		for i := range lb.TargetGroups {
			if lb.TargetGroups[i].TargetGroupArn == group {
				lb.TargetGroups[i].TargetType = "ip"
			}
		}
	}
}

// lbTypeOf reads a load balancer's type out of its ARN.
func lbTypeOf(arn string) string {
	switch {
	case strings.Contains(arn, ":loadbalancer/net/"):
		return "network"
	case strings.Contains(arn, ":loadbalancer/gwy/"):
		return "gateway"
	}
	return "application"
}

// targetTypeOf is what a registered target is, by its identifier: an instance, a function,
// another load balancer, or an address.
func targetTypeOf(id string) string {
	switch {
	case strings.HasPrefix(id, "i-"):
		return "instance"
	case strings.Contains(id, ":lambda:"):
		return "lambda"
	case strings.Contains(id, ":loadbalancer/"):
		return "alb"
	}
	return "ip"
}

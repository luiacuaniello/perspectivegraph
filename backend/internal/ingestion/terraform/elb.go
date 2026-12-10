package terraform

import (
	"maps"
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
	}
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

func (p *Plan) ecsServices(v View, b *netBundle) []string {
	var notes []string
	type taskRole struct {
		arn     string
		settled bool // false: the plan cannot say which role it is
	}
	roles := map[string]taskRole{} // task definition ARN, and family, -> task role
	for _, r := range p.Resources(v, "aws_ecs_task_definition") {
		if !r.Managed() {
			continue
		}
		arn, settled := p.Single(v, r, "task_role_arn")
		role := taskRole{arn, settled}
		roles[p.arnOf(v, r)] = role
		// Unsettled, the definition is not found by its family: a service that names it so is
		// noted as one whose definition is outside the plan (unknownTask).
		if family, _ := p.Single(v, r, "family"); family != "" {
			roles[family] = role
		}
	}
	for _, r := range p.Resources(v, "aws_ecs_service") {
		if !r.Managed() {
			continue
		}
		if n, settled := p.Count(v, r, "network_configuration"); n == 0 {
			if !settled {
				notes = append(notes, r.Address+": its network configuration is known only after apply")
			}
			continue // bridge or host networking: no security groups of its own
		}
		// Shown only, settled or not: the cluster a service runs in names it, and decides
		// nothing.
		cluster, _ := p.Single(v, r, "cluster")
		if cluster != "" && !strings.HasPrefix(cluster, "arn:") {
			cluster = "arn:aws:ecs:" + p.regionOf(r) + ":" + p.accountOr() + ":cluster/" + cluster
		}
		groups, groupsSettled := p.All(v, r, "network_configuration", 0, "security_groups")
		subnets, subnetsSettled := p.All(v, r, "network_configuration", 0, "subnets")
		svc := ecsRecord{ServiceArn: p.id(v, r), ServiceName: p.nameOf(v, r), ClusterArn: cluster,
			SecurityGroups: groups, Subnets: subnets, AssignPublicIP: "DISABLED"}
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
		lbBlocks, settled := p.Count(v, r, "load_balancer")
		if !settled {
			notes = append(notes, r.Address+": the target groups it registers in are known only after apply")
		}
		for i := range lbBlocks {
			g, settled := p.Single(v, r, "load_balancer", i, "target_group_arn")
			if g != "" {
				svc.TargetGroups = append(svc.TargetGroups, g)
			}
			if !settled {
				notes = append(notes, r.Address+": a target group it registers in is known only after apply")
			}
		}
		td, settled := p.Single(v, r, "task_definition")
		if !settled {
			notes = append(notes, r.Address+": its task definition is known only after apply")
		}
		role, found := roles[td]
		if !found {
			role, found = roles[taskFamily(td)]
		}
		svc.TaskRoleArn = role.arn
		if found && !role.settled {
			notes = append(notes, r.Address+": the role its tasks hold is known only after apply")
		}
		if !found && td != "" {
			b.unknownTask = append(b.unknownTask, r.Address+"\x00"+svc.ServiceArn+"\x00"+td)
		}
		b.ECSServices = append(b.ECSServices, svc)
	}
	return notes
}

// taskFamily is the family of a task definition named by ARN, family:revision or family.
func taskFamily(td string) string {
	if i := strings.LastIndex(td, "task-definition/"); i >= 0 {
		td = td[i+len("task-definition/"):]
	}
	if i := strings.LastIndex(td, ":"); i >= 0 {
		td = td[:i]
	}
	return td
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

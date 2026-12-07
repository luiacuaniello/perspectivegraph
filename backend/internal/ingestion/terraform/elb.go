package terraform

import (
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
		if internal, _ := r.Values["internal"].(bool); internal {
			rec.Scheme = "internal"
		}
		rec.IPAddressType, _ = r.Values["ip_address_type"].(string)
		rec.SecurityGroups = p.Strs(v, r, "security_groups")
		subnets := p.Strs(v, r, "subnets")
		blocks, _ := r.Values["subnet_mapping"].([]any)
		for i := range blocks {
			if sn := p.Str(v, r, "subnet_mapping", i, "subnet_id"); sn != "" {
				subnets = append(subnets, sn)
			} else {
				notes = append(notes, r.Address+": a subnet it is in is known only after apply")
			}
		}
		for _, sn := range dedupe(subnets) {
			rec.AvailabilityZones = append(rec.AvailabilityZones, lbZone{SubnetID: sn})
		}
		if !p.Whole(v, r, "subnets") {
			notes = append(notes, r.Address+": the subnets it is in are known only after apply")
		}
		if (unknownAt(r.Unknown, "security_groups") && len(rec.SecurityGroups) == 0) || !p.Whole(v, r, "security_groups") {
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
		lbArn := p.Str(v, r, "load_balancer_arn")
		if lbArn == "" {
			notes = append(notes, r.Address+": the load balancer it listens on is known only after apply")
			continue
		}
		rec := lb(lbArn)
		l := listener{Protocol: strings.ToUpper(p.Str(v, r, "protocol"))}
		if l.Protocol == "" {
			l.Protocol = "HTTP"
			if rec.Type == "network" {
				l.Protocol = "TCP"
			}
		}
		if port, ok := toInt(r.Values["port"]); ok {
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
		l := p.Str(v, r, "listener_arn")
		lbArn := listenerLB[l]
		if lbArn == "" && strings.Contains(l, ":listener/") {
			lbArn = ingestion.LoadBalancerARNFromListener(l)
		}
		if lbArn == "" {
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
		if s, _ := r.Values["target_type"].(string); s != "" {
			t.TargetType = s
		} else if p.unsettled(r, "target_type") {
			notes = append(notes, r.Address+": the type of its targets is known only after apply")
		}
		t.Protocol, _ = r.Values["protocol"].(string)
		if port, ok := toInt(r.Values["port"]); ok {
			t.Port = &port
		}
	}
	for _, r := range p.Resources(v, "aws_lb_target_group_attachment", "aws_alb_target_group_attachment") {
		if !r.Managed() {
			continue
		}
		group, id := p.Str(v, r, "target_group_arn"), p.Str(v, r, "target_id")
		if group == "" || id == "" {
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
		if port, ok := toInt(r.Values["port"]); ok {
			tt.Port = &port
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
	settled = true
	add := func(path ...any) {
		g, ok := p.Single(v, r, path...)
		if g != "" {
			out = append(out, g)
		}
		settled = settled && ok
	}
	actions, _ := r.Values[block].([]any)
	if len(actions) == 0 && p.unsettled(r, block) {
		settled = false // its actions are known only after apply: any of them may forward
	}
	for i := range actions {
		if t := p.Str(v, r, block, i, "type"); t != "" && t != "forward" {
			continue
		}
		add(block, i, "target_group_arn")
		groups, _ := dig(r.Values, block, i, "forward", 0, "target_group")
		list, _ := groups.([]any)
		for j := range list {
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
		if family, _ := r.Values["family"].(string); family != "" {
			roles[family] = role
		}
	}
	for _, r := range p.Resources(v, "aws_ecs_service") {
		if !r.Managed() {
			continue
		}
		if _, ok := dig(r.Values, "network_configuration", 0); !ok {
			if p.unsettled(r, "network_configuration") {
				notes = append(notes, r.Address+": its network configuration is known only after apply")
			}
			continue // bridge or host networking: no security groups of its own
		}
		cluster := p.Str(v, r, "cluster")
		if cluster != "" && !strings.HasPrefix(cluster, "arn:") {
			cluster = "arn:aws:ecs:" + p.regionOf(r) + ":" + p.accountOr() + ":cluster/" + cluster
		}
		svc := ecsRecord{ServiceArn: p.id(v, r), ServiceName: p.nameOf(v, r), ClusterArn: cluster,
			SecurityGroups: p.Strs(v, r, "network_configuration", 0, "security_groups"),
			Subnets:        p.Strs(v, r, "network_configuration", 0, "subnets"), AssignPublicIP: "DISABLED"}
		if pub, _ := dig(r.Values, "network_configuration", 0, "assign_public_ip"); pub == true {
			svc.AssignPublicIP = "ENABLED"
		} else if p.unsettled(r, "network_configuration", 0, "assign_public_ip") {
			notes = append(notes, r.Address+": whether its tasks get a public address is known only after apply")
		}
		if !p.Whole(v, r, "network_configuration", 0, "security_groups") {
			notes = append(notes, r.Address+": its security groups are known only after apply")
		}
		if !p.Whole(v, r, "network_configuration", 0, "subnets") {
			notes = append(notes, r.Address+": the subnets it is in are known only after apply")
		}
		lbBlocks, _ := r.Values["load_balancer"].([]any)
		if len(lbBlocks) == 0 && p.unsettled(r, "load_balancer") {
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

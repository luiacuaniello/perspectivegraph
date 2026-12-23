package terraform_test

// What was not known before the plan is no news after it, and no reason to pass what is: an
// instance behind a group nobody describes may be on the internet already, and the plan
// that opens the group beside it, or gives its role everything, still opens a route that may
// not have been there. Each pair below is a plan that opens one, and one that does not.

import (
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const (
	iamARN    = "arn:aws:iam::" + account + ":"
	rulesOut  = " has rules the configuration does not hold"
	routesOut = " has routes the configuration does not hold"
	ordersARN = "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
)

// policyOn gives a role a policy, before the plan.
func policyOn(role, policy string) res {
	name := role + "-" + policy[strings.LastIndex(policy, "/")+1:]
	return exists("aws_iam_role_policy_attachment."+name, vals{"id": name, "role": role, "policy_arn": policy})
}

// outTable is l with web's subnet behind a route table held elsewhere, and hiddenTable with
// it behind a private one of the plan.
func outTable(l []res) []res {
	return having(without(l, "aws_route_table.main"), "aws_route_table_association.web", vals{"route_table_id": "rtb-0out"})
}

func hiddenTable(l []res) []res {
	return having(l, "aws_route_table.main", vals{"route": []any{vals{"cidr_block": "10.0.0.0/16", "gateway_id": "local"}}})
}

// doing has the plan do what is given to the resource at addr.
func doing(addr string, actions ...any) func(t *testing.T, plan string) string {
	return func(t *testing.T, plan string) string {
		return edited(t, plan, func(doc map[string]any) {
			for _, c := range doc["resource_changes"].([]any) {
				if c := c.(map[string]any); c["address"] == addr {
					c["change"].(map[string]any)["actions"] = actions
				}
			}
		})
	}
}

// madeAnew has the plan destroy the resource at addr and create it again.
func madeAnew(addr string) func(t *testing.T, plan string) string {
	return doing(addr, "delete", "create")
}

// Nothing that was not known excuses another: a role whose policy is held elsewhere may
// hold the account already, and one the plan gives it to does from now on.
func TestWhatWasNotKnownDoesNotExcuseMore(t *testing.T) {
	const attachAny = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"*"}]}`
	const shared = iamARN + "policy/shared"
	inline := creates("aws_iam_role_policy.more", vals{"name": "more", "role": "web", "policy": attachAny}, vals{"id": true}, nil)
	outside := func(l []res) []res {
		return having(l, "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0out"}})
	}
	behind := with(outside(closedWeb(false)), policyOn("web", shared))
	second := creates("aws_iam_role_policy_attachment.second", vals{"role": "web", "policy_arn": iamARN + "policy/second"}, vals{"id": true}, nil)
	trust := func(names ...string) string {
		var arns []string
		for _, n := range names {
			arns = append(arns, `"`+iamARN+"role/"+n+`"`)
		}
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[` + strings.Join(arns, ",") + `]},"Action":"sts:AssumeRole"}]}`
	}
	deploy := []res{roleRes("aws_iam_role.deploy", "deploy", trust("ci")), policyOn("deploy", adminARN)}
	edge := with(lbEdge(), inPlace(listenerTo("aws_lb_listener.l", 80, tgARNs[0], nil), vals{"id": "listener-1", "arn": "listener-1"}))
	letsIn := func(name, api string) res {
		return creates("aws_lambda_permission."+name, vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com",
			"source_arn": "arn:aws:execute-api:eu-north-1:" + account + ":" + api}, vals{"id": true, "statement_id": true}, nil)
	}
	let := func(name, api string) res { return inPlace(letsIn(name, api), vals{"id": name}) }

	judgeElsewhere(t, []elsewhereCase{
		{name: "an administrator policy on a role that had one held elsewhere", prior: behind, planned: with(behind, adminAttached), note: "aws_instance.web: its security group sg-0out" + rulesOut},
		{name: "a policy that lets it take the account, on that role", prior: behind, planned: with(behind, inline), note: "aws_instance.web: its security group sg-0out" + rulesOut},
		{name: "a second policy held elsewhere on that role", prior: behind, planned: with(behind, second), note: "role web: the policy second attached to it is outside the plan"},
		{name: "a tag on that instance", prior: behind, planned: updated(behind, "aws_instance.web", vals{"instance_type": "t3.small"})},
		{name: "a second role held elsewhere trusted", prior: with(closedWeb(false), deploy...), planned: updated(with(closedWeb(false), deploy...), "aws_iam_role.deploy", vals{"assume_role_policy": trust("ci", "cd")}),
			note: "it trusts role/cd, which is defined outside the plan"},
		{name: "a role held elsewhere no longer trusted", prior: with(closedWeb(false), roleRes("aws_iam_role.deploy", "deploy", trust("ci", "cd")), deploy[1]),
			planned: updated(with(closedWeb(false), roleRes("aws_iam_role.deploy", "deploy", trust("ci", "cd")), deploy[1]), "aws_iam_role.deploy", vals{"assume_role_policy": trust("ci")})},
		{name: "a second target group held elsewhere forwarded to", prior: edge, planned: with(edge, listenerTo("aws_lb_listener.m", 81, tgARNs[1], nil)), note: "target group " + tgARNs[1] + " is forwarded to by edge"},
		{name: "a second API held elsewhere let in", prior: with(ordersFn(), let("one", "0one/*/*")), planned: with(ordersFn(), let("one", "0one/*/*"), letsIn("two", "0two/*/*")), note: "the plan lets the API 0two call it"},
		{name: "a second route of the API let in", prior: with(ordersFn(), let("one", "0one/*/GET/orders")), planned: with(ordersFn(), let("one", "0one/*/GET/orders"), letsIn("two", "0one/*/POST/orders")),
			note: "the plan lets the API 0one call it"},
		{name: "a route of an API that could call it by any", prior: with(ordersFn(), let("one", "0one/*/*")), planned: with(ordersFn(), let("one", "0one/*/*"), letsIn("two", "0one/*/POST/orders"))},
		{name: "one route of it let in, in place of any", prior: with(ordersFn(), let("one", "0one/*/*")), planned: with(ordersFn(), letsIn("two", "0one/*/POST/orders"))},
		{name: "one API let in, in place of any", prior: with(ordersFn(), let("one", "*/*/*")), planned: with(ordersFn(), letsIn("two", "0one/*/POST/orders"))},
	})
}

// An asset is behind a group, a route table and a network ACL at once, and any of them may
// be held elsewhere. What the plan opens of one is news in the world where the others were
// open.
func TestEachWayInIsJudgedWithWhatIsNotKnownOfIt(t *testing.T) {
	const table = "aws_instance.web: its subnet's route table rtb-0out" + routesOut
	from := func(l []res, group string) []res {
		return having(l, "aws_instance.web", vals{"vpc_security_group_ids": []any{group}})
	}
	to := func(l []res, groups ...any) []res {
		return updated(l, "aws_instance.web", vals{"vpc_security_group_ids": groups})
	}
	shutBefore := with(from(outTable(openWeb(true)), "sg-0c1"), closedGroupThere())
	acl := func(ingress []any) res {
		return exists("aws_network_acl.main", vals{"id": "acl-0a1", "subnet_ids": []any{"subnet-0a1"}, "egress": []any{}, "ingress": ingress})
	}
	all := vals{"ingress": []any{vals{"rule_no": 100, "action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}}}
	under := with(from(openWeb(true), "sg-0out"), acl([]any{}))
	addressed := func(l []res) []res {
		return having(l, "aws_instance.web", vals{"public_ip": "", "associate_public_ip_address": false})
	}
	elastic := creates("aws_eip.web", vals{"instance": "i-0a1", "domain": "vpc"}, vals{"id": true, "public_ip": true}, nil)
	anew := func(l []res, group string) []res {
		return with(without(l, "aws_instance.web"), newWeb(vals{"vpc_security_group_ids": []any{group}}))
	}

	judgeElsewhere(t, []elsewhereCase{
		{name: "out of a group held elsewhere into an open one, behind a table held elsewhere", prior: from(outTable(openWeb(true)), "sg-0out"), planned: to(from(outTable(openWeb(true)), "sg-0out"), "sg-0a1"), note: table},
		{name: "the same behind a public table", prior: from(openWeb(true), "sg-0out"), planned: to(from(openWeb(true), "sg-0out"), "sg-0a1"), route: webRoute},
		{name: "the same behind a private table", prior: from(hiddenTable(openWeb(true)), "sg-0out"), planned: to(from(hiddenTable(openWeb(true)), "sg-0out"), "sg-0a1")},
		{name: "out of a closed group into an open one, behind a table held elsewhere", prior: shutBefore, planned: to(shutBefore, "sg-0a1"), note: table},
		{name: "into an open group beside one held elsewhere, behind a table held elsewhere", prior: from(outTable(openWeb(true)), "sg-0out"), planned: to(from(outTable(openWeb(true)), "sg-0out"), "sg-0out", "sg-0a1"), note: table},
		{name: "its own group opened beside one held elsewhere, behind a table held elsewhere", prior: having(outTable(closedWeb(true)), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0out", "sg-0a1"}}),
			planned: updated(having(outTable(closedWeb(true)), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0out", "sg-0a1"}}), "aws_security_group.web", vals{"ingress": []any{ingress(22, "0.0.0.0/0")}}), note: table},
		{name: "out of an open group into one held elsewhere, behind a table held elsewhere", prior: outTable(openWeb(true)), planned: to(outTable(openWeb(true)), "sg-0out"), note: "its security group sg-0out" + rulesOut},
		{name: "out of an open group into a closed one, behind a table held elsewhere", prior: with(outTable(openWeb(true)), closedGroupThere()), planned: to(with(outTable(openWeb(true)), closedGroupThere()), "sg-0c1")},
		{name: "its network ACL opened, in a group held elsewhere", prior: under, planned: updated(under, "aws_network_acl.main", all), note: "aws_instance.web: its security group sg-0out" + rulesOut},
		{name: "given an Elastic IP, in a group held elsewhere", prior: addressed(from(openWeb(true), "sg-0out")), planned: with(addressed(from(openWeb(true), "sg-0out")), elastic), note: "its security group sg-0out" + rulesOut},
		{name: "made anew in an open group, out of one held elsewhere, behind a table held elsewhere", prior: from(outTable(openWeb(true)), "sg-0out"), planned: anew(from(outTable(openWeb(true)), "sg-0out"), "sg-0a1"), edit: madeAnew("aws_instance.web"), note: table},
	})

	// The same of a service and of a load balancer, whose groups and subnets are read by a
	// path of their own.
	def := exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 3, "arn": "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app:3", "id": "app", "task_role_arn": webRoleARN})
	net := func(sg string) vals {
		return vals{"network_configuration": []any{vals{"subnets": []any{"subnet-0a1"}, "security_groups": []any{sg}, "assign_public_ip": true}}}
	}
	svc := func(sg string) res {
		return inPlace(service("aws_ecs_service.s", "api", "app:3", nil, true, nil), with0(vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}, net(sg)))
	}
	served := func(l []res) []res { return with(without(l, "aws_instance.web"), def, svc("sg-0out")) }
	fronted := func(l []res) []res {
		return having(with(l, tgKnown(0), inPlace(listenerTo("aws_lb_listener.l", 80, tgARN0, nil), vals{"id": "l-1", "arn": "l-1"}),
			exists("aws_lb_target_group_attachment.web", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": "i-0a1", "port": 8080})), "aws_lb.edge", vals{"security_groups": []any{"sg-0out"}})
	}
	opened := vals{"security_groups": []any{"sg-0lb"}}
	judgeElsewhere(t, []elsewhereCase{
		{name: "a service, behind a table held elsewhere", prior: served(outTable(openWeb(true))), planned: updated(served(outTable(openWeb(true))), "aws_ecs_service.s", net("sg-0a1")),
			note: "ECS service api: its subnet's route table rtb-0out" + routesOut},
		{name: "a service, behind a public table", prior: served(openWeb(true)), planned: updated(served(openWeb(true)), "aws_ecs_service.s", net("sg-0a1")), route: "introduced: api -> web -> account-admin (effective)"},
		{name: "a service, behind a private table", prior: served(hiddenTable(openWeb(true))), planned: updated(served(hiddenTable(openWeb(true))), "aws_ecs_service.s", net("sg-0a1"))},
		{name: "a load balancer, behind a table held elsewhere", prior: fronted(outTable(lbEdge())), planned: updated(fronted(outTable(lbEdge())), "aws_lb.edge", opened),
			note: "load balancer edge: its subnet's route table rtb-0out" + routesOut},
		{name: "a load balancer, behind a public table", prior: fronted(lbEdge()), planned: updated(fronted(lbEdge()), "aws_lb.edge", opened), route: "introduced: edge -> web-1 -> web -> account-admin (effective)"},
		{name: "a load balancer, behind a private table", prior: fronted(hiddenTable(lbEdge())), planned: updated(fronted(hiddenTable(lbEdge())), "aws_lb.edge", opened)},
	})
}

// What a plan takes away opens nothing, though the plan then holds less of what is left: a
// target group it no longer forwards to may be forwarded to elsewhere, as it was.
func TestAPlanThatOnlyClosesIsClean(t *testing.T) {
	listener := inPlace(listenerTo("aws_lb_listener.l", 80, tgARN0, nil), vals{"id": "l-1", "arn": "l-1"})
	registered := exists("aws_lb_target_group_attachment.web", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": "i-0a1", "port": 8080})
	shared := policyOn("web", iamARN+"policy/shared") // what web may do is not known
	base := with(without(lbEdge(), "aws_iam_role_policy_attachment.admin"), shared)
	front := with(base, tgKnown(0), listener, registered)
	outside := with(base, listener, registered) // the target group is another configuration's
	fromEdge := having(front, "aws_security_group.web", vals{"ingress": []any{vals{"from_port": 8080, "to_port": 8080, "protocol": "tcp", "cidr_blocks": []any{}, "security_groups": []any{"sg-0lb"}}}})

	stage := exists("aws_apigatewayv2_stage.default", vals{"id": "$default", "api_id": "http1", "name": "$default"})
	api := with(ordersFn(), exists("aws_apigatewayv2_api.http", vals{"id": "http1", "name": "orders-http", "protocol_type": "HTTP"}), stage,
		inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", ordersARN, nil), vals{"id": "int1"}))
	route := func(auth string) res {
		return inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r1", "authorization_type": auth})
	}
	rest := with(ordersFn(), restAPIRes(), restResource(0, false), inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"}),
		inPlace(method("aws_api_gateway_method.m", restID, "res0", "AWS_IAM", nil), vals{"id": "agm-1"}), inPlace(integration("aws_api_gateway_integration.g", restID, "res0", ordersInvoke(), nil), vals{"id": "agi-1"}))
	acl := with(openWeb(true), exists("aws_network_acl_association.web", vals{"id": "aclassoc-1", "network_acl_id": "acl-0out", "subnet_id": "subnet-0a1"}))
	deny := func(port int) res {
		return creates("aws_network_acl_rule.deny", vals{"network_acl_id": "acl-0out", "rule_number": 50, "egress": false, "protocol": "tcp", "rule_action": "deny",
			"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "from_port": port, "to_port": port}, vals{"id": true}, nil)
	}

	judgeElsewhere(t, []elsewhereCase{
		{name: "a target taken out of a group held elsewhere", prior: outside, planned: without(outside, "aws_lb_target_group_attachment.web")},
		{name: "a target taken out of a group with no other", prior: front, planned: without(front, "aws_lb_target_group_attachment.web")},
		{name: "a target put in that group", prior: without(outside, "aws_lb_target_group_attachment.web"), planned: with(without(outside, "aws_lb_target_group_attachment.web"),
			creates("aws_lb_target_group_attachment.web", vals{"target_group_arn": tgARN0, "target_id": "i-0a1", "port": 8080}, vals{"id": true}, nil)), note: "role web: the policy shared attached to it is outside the plan"},
		{name: "a listener taken away", prior: front, planned: without(front, "aws_lb_listener.l")},
		{name: "a listener that answers itself", prior: front, planned: updated(front, "aws_lb_listener.l", vals{"default_action": []any{vals{"type": "fixed-response", "fixed_response": []any{vals{"content_type": "text/plain", "status_code": "503"}}}}})},
		{name: "a load balancer taken away with its group, which another still names", prior: fromEdge, planned: without(fromEdge, "aws_lb.edge", "aws_lb_listener.l", "aws_security_group.lb")},
		{name: "the last route of an API taken away", prior: with(api, route("JWT")), planned: api},
		{name: "the last route of an API and what it led to", prior: with(api, route("JWT")), planned: without(api, "aws_apigatewayv2_integration.i")},
		{name: "an open route of an API taken away", prior: with(api, route("NONE")), planned: api},
		{name: "a route that asks for a token, of an API held elsewhere", prior: []res{route("NONE")}, planned: updated([]res{route("NONE")}, "aws_apigatewayv2_route.r", vals{"authorization_type": "JWT"})},
		{name: "a method taken away from an API", prior: rest, planned: without(rest, "aws_api_gateway_method.m", "aws_api_gateway_integration.g")},
		{name: "a denial added to a network ACL held elsewhere", prior: acl, planned: with(acl, deny(22))},
		{name: "a denial of another port added to it", prior: acl, planned: with(acl, deny(3389))},
	})
}

// A resource the plan makes anew is under another id, and what was not known of the old one
// is not known of it.
func TestWhatIsMadeAnewIsNotNews(t *testing.T) {
	office := vals{"name": "own", "ingress": []any{vals{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": []any{}, "prefix_list_ids": []any{"pl-0a1"}}}}
	listed := with(having(openWeb(true), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0own"}}), exists("aws_security_group.own", with0(office, vals{"id": "sg-0own"})))
	own := creates("aws_security_group.own", office, vals{"id": true, "arn": true}, nil)
	own.actions = []string{"delete", "create"}
	inOwn := updates("aws_instance.web", webValues(nil), vals{"vpc_security_group_ids": true}, refs{"vpc_security_group_ids": refTo("aws_security_group.own", "id")})
	delete(inOwn.values, "vpc_security_group_ids")
	const shared = iamARN + "policy/shared"
	task := func(role string) res {
		return exists("aws_ecs_task_definition."+role, vals{"family": role, "revision": 3, "arn": "arn:aws:ecs:eu-north-1:" + account + ":task-definition/" + role + ":3", "id": role, "task_role_arn": iamARN + "role/" + role})
	}
	svc := func(def string) res {
		return inPlace(service("aws_ecs_service.s", "api", def+":3", nil, true, nil), vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"})
	}
	roleOf := func(role, policy string) []res {
		return with(without(openWeb(false), "aws_instance.web"), roleRes("aws_iam_role."+role, role, ec2Trust), policyOn(role, policy), task(role))
	}

	judgeElsewhere(t, []elsewhereCase{
		{name: "a group that lets in a prefix list held elsewhere", prior: listed, planned: with(without(listed, "aws_security_group.own", "aws_instance.web"), own, inOwn)},
		{name: "a role with a policy held elsewhere", prior: with(roleOf("one", shared), svc("one")), planned: with(roleOf("two", shared), updated([]res{svc("one")}, "aws_ecs_service.s", vals{"task_definition": "two:3"})[0])},
		{name: "a role with another policy held elsewhere", prior: with(roleOf("one", shared), svc("one")),
			planned: with(roleOf("two", iamARN+"policy/second"), updated([]res{svc("one")}, "aws_ecs_service.s", vals{"task_definition": "two:3"})[0]),
			note:    "role two: the policy second attached to it is outside the plan"},
	})

	// So of a service, a function or an API made anew under another name: what was not known of
	// the one it replaces is not known of it either.
	const outside = "arn:aws:lambda:eu-north-1:" + account + ":function:billing"
	renamed := func(l []res, addr string, change vals) []res {
		out := without(l, addr)
		for _, r := range l {
			if r.addr == addr {
				next := creates(addr, with0(r.values, change), vals{"id": true, "arn": true, "invoke_arn": true, "execution_arn": true}, nil)
				delete(next.values, "id")
				delete(next.values, "arn")
				next.actions = []string{"delete", "create"}
				out = with(out, next)
			}
		}
		return out
	}
	serving := with(roleOf("one", shared), svc("one"))
	job := with(without(openWeb(false), "aws_instance.web"), roleRes("aws_iam_role.one", "one", lambdaTrust), policyOn("one", shared), exists("aws_lambda_function.job", vals{"id": "job", "function_name": "job", "arn": strings.Replace(outside, "billing", "job", 1), "role": iamARN + "role/one"}))
	url := func(name string) res {
		return exists("aws_lambda_function_url.job", vals{"id": name, "function_name": name, "authorization_type": "NONE"})
	}
	shop := func(id string) []res {
		return with([]res{inPlace(v2Integration("aws_apigatewayv2_integration.i", id, outside, nil), vals{"id": "int1"})}, inPlace(v2Route("aws_apigatewayv2_route.r", id, "integrations/int1", nil), vals{"id": "r-1"}), inPlace(v2Stage("aws_apigatewayv2_stage.default", id, nil), vals{"id": "$default"}))
	}
	api := with(shop("http1"), httpAPIRes(nil))
	judgeElsewhere(t, []elsewhereCase{
		{name: "a service, under another name", prior: serving, planned: renamed(serving, "aws_ecs_service.s", vals{"name": "api-2"})},
		{name: "a function, under another name", prior: with(job, url("job")), planned: with(renamed(job, "aws_lambda_function.job", vals{"function_name": "job-2"}), inPlace(url("job"), vals{"function_name": "job-2"}))},
		{name: "an API", prior: api, planned: with(renamed(api, "aws_apigatewayv2_api.http", nil)[3:], anewOn(shop("http1"), "aws_apigatewayv2_api.http")...)},
	})

	// The service keeps the revision it runs where it ignores the one the plan registers.
	kept := with(without(openWeb(false), "aws_instance.web"), roleRes("aws_iam_role.one", "one", ec2Trust), task("one"), svc("one"))
	revision := func(change vals) []res {
		return with(without(kept, "aws_ecs_task_definition.one"), creates("aws_ecs_task_definition.one", with0(vals{"family": "one", "task_role_arn": iamARN + "role/one"}, change),
			vals{"id": true, "arn": true, "revision": true}, nil))
	}
	judgeElsewhere(t, []elsewhereCase{
		{name: "a revision the service ignores", prior: kept, planned: revision(nil)},
		{name: "a revision the service ignores, whose own holds the account", prior: with(kept, policyOn("one", shared)), planned: with(revision(nil), policyOn("one", shared), adminAttach("aws_iam_role_policy_attachment.now", "one")),
			route: "introduced: api -> one -> account-admin (effective)"},
	})
}

// anewOn are the parts of an API, each made anew on the one the plan creates at addr.
func anewOn(parts []res, addr string) []res {
	var out []res
	for _, r := range parts {
		next := creates(r.addr, with0(r.values, nil), vals{"api_id": true}, refs{"api_id": refTo(addr, "id")})
		delete(next.values, "api_id")
		next.actions = []string{"delete", "create"}
		out = append(out, next)
	}
	return out
}

// appTask is the family of task definitions that api runs, in the cases on revisions.
const appTask = "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app"

// trusting is a trust policy that lets in an AWS service.
func trusting(service string) string { return strings.Replace(ec2Trust, "ec2", service, 1) }

// apiRuns is a service open to the internet that runs the task definition given, beside the
// revision 7 of app, whose tasks hold a role of the three there are for tasks: quiet, task
// and boss, which holds the account.
func apiRuns(runs, role string) []res {
	return with(without(openWeb(false), "aws_instance.web"), roleRes("aws_iam_role.quiet", "quiet", trusting("ecs-tasks")), roleRes("aws_iam_role.task", "task", trusting("ecs-tasks")),
		roleRes("aws_iam_role.boss", "boss", trusting("ecs-tasks")), adminAttach("aws_iam_role_policy_attachment.boss", "boss"),
		exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 7, "arn": appTask + ":7", "id": "app", "task_role_arn": iamARN + "role/" + role}),
		inPlace(service("aws_ecs_service.s", "api", runs, nil, true, nil), vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}))
}

// inGroup is a service's network, in one group.
func inGroup(id string) []any {
	return []any{vals{"subnets": []any{"subnet-0a1"}, "security_groups": []any{id}, "assign_public_ip": true}}
}

// registering is l with another revision of app that the plan registers, whose role is the
// one given, or known only after apply.
func registering(l []res, role any) []res {
	next := creates("aws_ecs_task_definition.app", vals{"family": "app"}, vals{"id": true, "arn": true, "revision": true}, nil)
	if next.actions = []string{"delete", "create"}; role != nil {
		next.values["task_role_arn"] = role
	} else {
		next.unknown["task_role_arn"], next.refs = true, refs{"task_role_arn": {"module.roles.task", "module.roles"}}
	}
	return with(without(l, "aws_ecs_task_definition.app"), next)
}

// attached is l with a policy that the plan attaches to a role.
func attached(l []res, role, policy string) []res {
	return with(l, creates("aws_iam_role_policy_attachment.now", vals{"role": role, "policy_arn": policy}, vals{"id": true}, nil))
}

// A service runs one revision of its task definition, and a pipeline registers others beside
// those of the plan: the role of one the plan does not hold is most often that of the one it
// does, and may be another.
func TestAServiceRunsTheRevisionItIsGiven(t *testing.T) {
	const readOnly = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	const route = "introduced: api -> task -> account-admin (effective)"
	held, other := apiRuns(appTask+":7", "quiet"), apiRuns(appTask+":9", "quiet")
	runs := "aws_ecs_service.s: it runs the task definition " + appTask + ":9, which is outside the plan"
	stays := func(td string) string {
		return "aws_ecs_service.s: it stays on the task definition " + td + " while the plan registers another revision"
	}
	// The service in a group closed to the internet, and put by the plan in the open one; and
	// one whose role another configuration defines.
	shut := func(runs, role string) []res {
		return having(with(apiRuns(runs, role), closedGroupThere()), "aws_ecs_service.s", vals{"network_configuration": inGroup("sg-0c1")})
	}
	opened := func(runs, role string) []res {
		return updated(shut(runs, role), "aws_ecs_service.s", vals{"network_configuration": inGroup("sg-0a1")})
	}
	// named is l with the service naming what it runs as the configuration writes it: the state
	// says the revision.
	named := func(l []res, td string) []res {
		return updated(l, "aws_ecs_service.s", vals{"task_definition": td})
	}
	borrowed := having(held, "aws_ecs_task_definition.app", vals{"task_role_arn": iamARN + "role/shared"})
	latest := exists("data.aws_ecs_task_definition.latest", vals{"id": appTask + ":9", "family": "app", "revision": 9, "arn": appTask + ":9", "task_role_arn": iamARN + "role/boss"})
	// An instance and a function whose role another configuration gives them.
	ops := with(having(openWeb(false), "aws_instance.web", vals{"iam_instance_profile": "platform"}), roleRes("aws_iam_role.ops", "ops", trusting("ec2")))
	const orders = "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	fn := with(without(openWeb(false), "aws_instance.web"), roleRes("aws_iam_role.fn", "fn", trusting("lambda")),
		exists("aws_lambda_function_url.u", vals{"id": "orders", "function_name": "orders", "function_arn": orders, "authorization_type": "NONE"}),
		exists("aws_lambda_permission.url", vals{"id": "url", "function_name": "orders", "action": "lambda:InvokeFunctionUrl", "principal": "*", "function_url_auth_type": "NONE"}),
		exists("aws_lambda_permission.fn", vals{"id": "fn", "function_name": "orders", "action": "lambda:InvokeFunction", "principal": "*"}))

	judgeElsewhere(t, []elsewhereCase{
		{name: "the one the plan holds, its role given everything", prior: apiRuns(appTask+":7", "task"), planned: attached(apiRuns(appTask+":7", "task"), "task", adminARN), route: route},
		{name: "one a pipeline registered, the role of the plan's given everything", prior: apiRuns(appTask+":9", "task"), planned: attached(apiRuns(appTask+":9", "task"), "task", adminARN), route: route},
		{name: "the same named by family and revision", prior: apiRuns("app:9", "task"), planned: attached(apiRuns("app:9", "task"), "task", adminARN), route: route},
		{name: "one a pipeline registered, another role for tasks given everything", prior: other, planned: attached(other, "task", adminARN), note: runs},
		{name: "and that role is named", prior: other, planned: attached(other, "task", adminARN), note: "role task is given more by the plan, and nothing the plan describes holds it"},
		{name: "one a pipeline registered, another role given what does not matter", prior: other, planned: attached(other, "task", readOnly)},
		{name: "one a pipeline registered, a role made with the whole account", prior: other,
			planned: attached(with(other, creates("aws_iam_role.new", vals{"name": "new", "path": "/", "assume_role_policy": trusting("ecs-tasks")}, vals{"id": true, "arn": true}, nil)), "new", adminARN)},
		{name: "a service moved to one the plan does not hold", prior: held, planned: updated(held, "aws_ecs_service.s", vals{"task_definition": appTask + ":9"}),
			note: "aws_ecs_service.s: its task definition " + appTask + ":9 is outside the plan"},

		{name: "the plan registers one with the whole account, and the service stays", prior: held, planned: registering(held, iamARN+"role/boss"), note: stays(appTask + ":7")},
		{name: "the same, on one a pipeline registered", prior: other, planned: registering(other, iamARN+"role/boss"), note: stays(appTask + ":9")},
		{name: "one whose role is held elsewhere", prior: held, planned: registering(held, iamARN+"role/other"),
			note: "aws_ecs_service.s: the plan registers another revision of its task definition, whose role, other, is defined outside the plan"},
		{name: "one whose role is known only after apply", prior: held, planned: registering(held, nil), note: stays(appTask + ":7")},
		{name: "one with the role it had", prior: held, planned: registering(held, iamARN+"role/quiet")},
		{name: "one with no role", prior: held, planned: registering(held, "")},
		{name: "one with the whole account, as it had", prior: apiRuns(appTask+":9", "boss"), planned: registering(apiRuns(appTask+":9", "boss"), iamARN+"role/boss")},
		{name: "a service that runs the latest", prior: apiRuns("app", "quiet"), planned: registering(apiRuns("app", "quiet"), iamARN+"role/boss"), route: "introduced: api -> boss -> account-admin (effective)"},

		{name: "a service on the revision the plan holds, opened", prior: shut(appTask+":7", "quiet"), planned: opened(appTask+":7", "quiet")},
		{name: "a service that names a family, on the revision the plan holds, opened", prior: shut("app:7", "quiet"), planned: named(opened("app:7", "quiet"), "app")},
		{name: "a service that names a family, on a later revision, opened", prior: shut("app:9", "quiet"), planned: named(opened("app:9", "quiet"), "app"),
			note: "aws_ecs_service.s: it runs the task definition app:9, which is outside the plan"},
		{name: "the same by ARN", prior: shut(appTask+":9", "quiet"), planned: named(opened(appTask+":9", "quiet"), appTask),
			note: "aws_ecs_service.s: it runs the task definition " + appTask + ":9, which is outside the plan"},
		{name: "a service that names a family, on an earlier revision, opened", prior: shut("app:5", "quiet"), planned: named(opened("app:5", "quiet"), "app")},
		{name: "a service that names a family, whose latest revision a data source reads, opened", prior: with(shut("app:9", "quiet"), latest), planned: with(named(opened("app:9", "quiet"), "app"), latest),
			route: "introduced: api -> boss -> account-admin (effective)"},
		{name: "a service moved from a pipeline's revision to the one held, whose role holds the account", prior: apiRuns(appTask+":9", "boss"), planned: updated(apiRuns(appTask+":9", "boss"), "aws_ecs_service.s", vals{"task_definition": appTask + ":7"}),
			note: "aws_ecs_service.s: the plan takes it off the task definition " + appTask + ":9"},
		{name: "the same, whose role holds nothing", prior: other, planned: updated(other, "aws_ecs_service.s", vals{"task_definition": appTask + ":7"})},
		{name: "a deployment of a service that stays on its own, its role held elsewhere", prior: borrowed, planned: registering(borrowed, iamARN+"role/shared")},
		{name: "a deployment that gives another role held elsewhere", prior: borrowed, planned: registering(borrowed, iamARN+"role/other"),
			note: "aws_ecs_service.s: the plan registers another revision of its task definition, whose role, other, is defined outside the plan"},

		{name: "an instance with a profile held elsewhere, a role for instances given everything", prior: ops, planned: attached(ops, "ops", adminARN), note: "aws_instance.web: its instance profile platform is outside the plan"},
		{name: "and the role is named", prior: ops, planned: attached(ops, "ops", adminARN), note: "role ops is given more by the plan, and nothing the plan describes holds it"},
		{name: "a function held elsewhere, a role for functions given everything", prior: fn, planned: attached(fn, "fn", adminARN), note: "function orders: it is defined outside the plan, so the role it holds is not known"},
	})
}

// Each route of an API that nobody describes is a way in of its own: beside one that led
// to what nobody describes, a new one is news.
func TestEachRouteOfAnAPIHeldElsewhereIsJudgedOnItsOwn(t *testing.T) {
	elsewhere := strings.Replace(ordersInvoke(), "function:orders", "function:billing", 1)
	open := func(addr, resource string) res { return method(addr, restID, resource, "NONE", nil) }
	there := func(addr, resource, uri string) []res {
		return []res{inPlace(open("aws_api_gateway_method."+addr, resource), vals{"id": "agm-" + resource}),
			inPlace(integration("aws_api_gateway_integration."+addr, restID, resource, uri, nil), vals{"id": "agi-" + resource})}
	}
	stage := restStage("aws_api_gateway_stage.prod", restID, nil)
	held := with(ordersFn(), restAPIRes(), restResource(0, false), restResource(1, false))
	old := with(held, there("old", "res0", elsewhere)...)
	document := `{"openapi":"3.0.1","paths":{"/orders":{"get":{"x-amazon-apigateway-integration":{"type":"aws_proxy","httpMethod":"POST","uri":"` + ordersARN + `"}}}}}`
	written := with(ordersFn(), having([]res{restAPIRes()}, "aws_api_gateway_rest_api.api", vals{"body": document})...)

	judgeElsewhere(t, []elsewhereCase{
		{name: "a route to what holds the account, beside one to a function held elsewhere", prior: old, planned: with(old, open("aws_api_gateway_method.new", "res1"), integration("aws_api_gateway_integration.new", restID, "res1", ordersInvoke(), nil)),
			note: "API " + restID + " has no stage in the plan"},
		{name: "the same with its stage", prior: with(old, inPlace(stage, vals{"id": "stage-1"})),
			planned: with(old, inPlace(stage, vals{"id": "stage-1"}), open("aws_api_gateway_method.new", "res1"), integration("aws_api_gateway_integration.new", restID, "res1", ordersInvoke(), nil)),
			route:   "introduced: orders-rest -> orders -> web -> account-admin (effective)"},
		{name: "a second route to another function held elsewhere", prior: old, note: "API " + restID + " has no stage in the plan",
			planned: with(old, open("aws_api_gateway_method.new", "res1"), integration("aws_api_gateway_integration.new", restID, "res1", strings.Replace(ordersInvoke(), "function:orders", "function:audit", 1), nil))},
		{name: "a description changed", prior: old, planned: updated(old, "aws_api_gateway_rest_api.api", vals{"description": "orders"})},
		{name: "a stage for routes written in a document", prior: written, planned: with(written, stage), note: "its routes are written in an OpenAPI document"},
		{name: "a document whose stage was there", prior: with(written, inPlace(stage, vals{"id": "stage-1"})),
			planned: updated(with(written, inPlace(stage, vals{"id": "stage-1"})), "aws_api_gateway_stage.prod", vals{"description": "orders"})},
	})
}

// A stage serves its API as it was when last deployed: a route the plan takes away, or puts
// behind an authorizer, goes on answering until something deploys the API again.
func TestAStageServesItsAPIAsLastDeployed(t *testing.T) {
	stage := inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"})
	deployment := exists("aws_api_gateway_deployment.d", vals{"id": "dep0", "rest_api_id": restID})
	again := creates("aws_api_gateway_deployment.d", vals{"rest_api_id": restID}, vals{"id": true}, nil)
	stages := exists("aws_api_gateway_deployment.d", vals{"id": "dep0", "rest_api_id": restID, "stage_name": "prod"})
	stagesAgain := creates("aws_api_gateway_deployment.d", vals{"rest_api_id": restID, "stage_name": "prod"}, vals{"id": true}, nil)
	get, calls := inPlace(method("aws_api_gateway_method.m", restID, "res0", "NONE", nil), vals{"id": "agm-1"}), inPlace(integration("aws_api_gateway_integration.m", restID, "res0", ordersInvoke(), nil), vals{"id": "agi-1"})
	base := with(without(ordersFn(), "aws_iam_role_policy_attachment.admin"), restAPIRes(), restResource(0, false))
	rest := with(base, get, calls, deployment, stage)
	signed := inPlace(method("aws_api_gateway_method.signed", restID, "root0", "AWS_IAM", nil), vals{"id": "agm-2"})

	const orders = "arn:aws:lambda:eu-north-1:" + account + ":function:orders"
	route := inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1"})
	leads := inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", orders, nil), vals{"id": "int1"})
	waits := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default", "auto_deploy": false, "deployment_id": "dep1"})
	http := with(without(ordersFn(), "aws_iam_role_policy_attachment.admin"), exists("aws_apigatewayv2_api.http", vals{"id": "http1", "name": "orders-http", "protocol_type": "HTTP"}), route, leads, waits)
	atOnce := having(http, "aws_apigatewayv2_stage.default", vals{"auto_deploy": true})
	quiet := exists("aws_lambda_function.quiet", vals{"function_name": "quiet", "arn": strings.Replace(orders, "orders", "quiet", 1), "role": iamARN + "role/quiet"})
	moved := func(l []res) []res {
		return with(having(l, "aws_apigatewayv2_integration.i", vals{"integration_uri": strings.Replace(orders, "orders", "quiet", 1)}), quiet, roleRes("aws_iam_role.quiet", "quiet", trusting("lambda")))
	}

	const viaREST, viaHTTP = "introduced: orders-rest -> orders -> web -> account-admin (effective)", "introduced: orders-http -> orders -> web -> account-admin (effective)"
	judgeElsewhere(t, []elsewhereCase{
		{name: "a method taken away", prior: rest, planned: with(base, deployment, stage, adminAttached), route: viaREST},
		{name: "a method taken away, and the API deployed again", prior: rest, planned: with(base, again, deployedAgain(stage), adminAttached)},
		{name: "a method taken away, and a deployment no stage takes", prior: rest, planned: with(base, again, stage, adminAttached), route: viaREST},
		{name: "a method taken away with the stage", prior: with(rest, signed), planned: with(base, signed, deployment, adminAttached)},
		{name: "a method taken away with the function it called", prior: rest, planned: with(without(base, "aws_lambda_function.orders"), deployment, stage, adminAttached)},
		{name: "a method put behind an authorizer", prior: rest, planned: with(base, inPlace(get, vals{"authorization": "AWS_IAM"}), calls, deployment, stage, adminAttached), route: viaREST},
		{name: "a method put behind an authorizer, and the API deployed again", prior: rest, planned: with(base, inPlace(get, vals{"authorization": "AWS_IAM"}), calls, again, deployedAgain(stage), adminAttached)},
		{name: "a resource policy that keeps the internet out", prior: rest, planned: with(having(rest, "aws_api_gateway_rest_api.api", vals{"policy": officeOnly}), adminAttached), route: viaREST},
		{name: "a method taken away, of a stage its deployment made", prior: with(base, get, calls, stages), planned: with(base, stages, adminAttached), route: viaREST},
		{name: "the same, and the API deployed again", prior: with(base, get, calls, stages), planned: with(base, stagesAgain, adminAttached)},
		{name: "a method taken away, and nothing else", prior: with(rest, adminAttached), planned: with(base, deployment, stage, adminAttached)},
		{name: "the route of an HTTP API taken away", prior: http, planned: with(without(http, "aws_apigatewayv2_route.r", "aws_apigatewayv2_integration.i"), adminAttached), route: viaHTTP},
		{name: "the route of one that deploys by itself", prior: atOnce, planned: with(without(atOnce, "aws_apigatewayv2_route.r", "aws_apigatewayv2_integration.i"), adminAttached)},
		{name: "the route of an HTTP API led to another function", prior: http, planned: with(moved(http), adminAttached), route: viaHTTP},
	})
}

// The estate knows the instance the plan destroys, and not the one that takes its place:
// what it says of the first settles nothing of the second.
func TestTheEstateSaysNothingOfWhatIsMadeAnew(t *testing.T) {
	outside := vals{"vpc_security_group_ids": []any{"sg-0out"}}
	prior := having(openWeb(false), "aws_instance.web", outside)
	closed := graph.Snapshot{Nodes: []ontology.Node{{ID: ontology.ScopedID(ontology.LabelVirtualMachine, account, "i-0a1"), Label: ontology.LabelVirtualMachine, Name: "web-1",
		Properties: map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false}}}}

	if r := verdictOn(t, planOf(t, prior, with(prior, adminAttached)), closed); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("the instance that was there: routes %v, incomplete %q: the estate says that it is closed", routes(r), r.Incomplete)
	}
	r := verdictOn(t, madeAnew("aws_instance.web")(t, planOf(t, prior, with(without(prior, "aws_instance.web"), newWeb(outside), adminAttached))), closed)
	if want := "aws_instance.web: its security group sg-0out" + rulesOut; !slices.ContainsFunc(r.Outside, func(n string) bool { return strings.Contains(n, want) }) {
		t.Errorf("one made anew: routes %v, notes %q: want %q", routes(r), r.Outside, want)
	}
}

// A text of the plan may list several roles, with nothing but a comma between them, or name
// one by a path it is no longer under: what the plan gives a role by its name is given to
// the one its tasks hold.
func TestARoleNamedByNameIsTheOneThePlanUses(t *testing.T) {
	tasks := with(without(openWeb(false), "aws_iam_role.web", "aws_iam_instance_profile.web", "aws_instance.web"),
		exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 3, "arn": "arn:aws:ecs:eu-north-1:" + account + ":task-definition/app:3", "id": "app", "task_role_arn": webRoleARN}),
		inPlace(service("aws_ecs_service.s", "api", "app:3", nil, true, nil), vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}))
	const route = "introduced: api -> web -> account-admin (effective)"
	text := func(value string) res {
		return exists("aws_ssm_parameter.roles", vals{"id": "/roles", "name": "/roles", "type": "StringList", "value": value})
	}
	var cases []elsewhereCase
	for name, value := range map[string]string{
		"nothing else":                           "",
		"a list with a comma between them":       iamARN + "role/ci," + webRoleARN,
		"a list that ends with one":              iamARN + "role/ci," + webRoleARN + ",",
		"a list with a space between them":       iamARN + "role/ci " + webRoleARN,
		"a role of that name under another path": iamARN + "role/legacy/web",
		"a pattern":                              iamARN + "role/app/*web",
		"another account's":                      "arn:aws:iam::999988887777:role/app/web",
	} {
		cases = append(cases, elsewhereCase{name: name, prior: with(tasks, text(value)), planned: with(tasks, text(value), adminAttached), route: route})
	}
	judgeElsewhere(t, cases)
}

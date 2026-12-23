package terraform_test

// What few configurations write is read as the rest is: a rule for IPv6 alone, a name known
// only after apply, a policy in the encoded text AWS hands out, a launch template of the plan.

import (
	"net/url"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
)

// A rule written as a resource of its own lets in over IPv6 as over IPv4, and only what is
// let in counts: a rule for what goes out opens nothing.
func TestARuleOfItsOwnLetsInOverIPv6(t *testing.T) {
	const everyone = "::/0"
	web := having(having(closedWeb(true), "aws_instance.web", vals{"ipv6_addresses": []any{"2001:db8::10"}, "public_ip": "", "associate_public_ip_address": false}),
		"aws_route_table.main", vals{"route": []any{vals{"cidr_block": "", "ipv6_cidr_block": everyone, "gateway_id": "igw-0a1"}}})
	older := func(typ, cidr string) res {
		return creates("aws_security_group_rule.ssh", vals{"security_group_id": "sg-0a1", "type": typ, "protocol": "tcp", "from_port": 22, "to_port": 22, "ipv6_cidr_blocks": []any{cidr}, "self": false}, vals{"id": true}, nil)
	}
	newer := func(cidr string) res {
		return creates("aws_vpc_security_group_ingress_rule.ssh", vals{"security_group_id": "sg-0a1", "ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": cidr}, vals{"id": true}, nil)
	}
	unsettled := func(attr string) res {
		r := older("ingress", everyone)
		delete(r.values, attr)
		r.unknown[attr], r.refs = true, refs{attr: {"var.of"}}
		return r
	}
	shown := ingress(22, "10.0.0.0/8")
	shown["cidr_blocks"], shown["ipv6_cidr_blocks"] = []any{}, []any{everyone}
	open := having(without(web, "aws_iam_role_policy_attachment.admin"), "aws_security_group.web", vals{"ingress": []any{shown}}) // as the group shows either rule
	was := func(r res) res { return inPlace(r, vals{"id": "rule-1"}) }
	judgeElsewhere(t, []elsewhereCase{
		{name: "opened", prior: web, planned: with(web, older("ingress", everyone)), route: webRoute},
		{name: "opened by the newer resource", prior: web, planned: with(web, newer(everyone)), route: webRoute},
		{name: "opened to one network", prior: web, planned: with(web, newer("2001:db8:1::/48"))},
		{name: "let out", prior: web, planned: with(web, older("egress", everyone))},
		{name: "closed, and more given to the role", prior: with(open, was(older("ingress", everyone))), planned: with(open, adminAttached)},
		{name: "closed by the newer resource, and more given to the role", prior: with(open, was(newer(everyone))), planned: with(open, adminAttached)},
		{name: "in a direction known after apply", prior: web, planned: with(web, unsettled("type")), after: "aws_security_group_rule.ssh: whether it lets traffic in is known only after apply"},
		{name: "opened to addresses known after apply", prior: web, planned: with(web, unsettled("ipv6_cidr_blocks")), after: "aws_security_group_rule.ssh: the addresses it admits are known only after apply"},
		{name: "left open, and more given to the role", prior: with(open, was(newer(everyone))), planned: with(open, was(newer(everyone)), adminAttached), route: webRoute},
	})
}

// A name the plan makes up on apply is the same wherever the configuration refers to it: in a
// function's URL, by its name or its ARN, in a launch template. In a stage's variables, it is
// not known to be a function's.
func TestANameKnownOnlyAfterApplyIsFollowed(t *testing.T) {
	generated := []string{"random_id.suffix.hex", "random_id.suffix"}
	job := creates("aws_lambda_function.job", vals{"role": webRoleARN}, vals{"function_name": true, "id": true, "arn": true, "invoke_arn": true, "qualified_arn": true}, refs{"function_name": generated})
	urlOf := func(attr string) res {
		return creates("aws_lambda_function_url.job", vals{"authorization_type": "NONE"}, vals{"function_name": true, "id": true, "function_url": true}, refs{"function_name": refTo("aws_lambda_function.job", attr)})
	}
	const jobRoute = "introduced: planned:aws_lambda_function.job -> web -> account-admin (effective)"

	by := func(variable string) []res {
		named := "arn:aws:lambda:eu-north-1:" + account + ":function:${stageVariables." + variable + "}"
		return with(adminRole(), httpAPIRes(nil), inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", named, nil), vals{"id": "int1"}))
	}
	api := by("fn")
	stage := func(variable string, from []string) res {
		s := v2Stage("aws_apigatewayv2_stage.default", "http1", refs{"stage_variables": from})
		s.values["stage_variables"], s.unknown["stage_variables"] = vals{}, vals{variable: true}
		return s
	}
	route := v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)

	profile := creates("aws_iam_instance_profile.new", vals{"role": "web", "name_prefix": "web-"}, vals{"name": true, "arn": true, "id": true}, nil)
	template := func(attr string) res {
		return creates("aws_launch_template.web", vals{"name": "web", "iam_instance_profile": []any{vals{}}}, vals{"id": true, "arn": true, "iam_instance_profile": []any{vals{attr: true}}},
			refs{"iam_instance_profile": refTo("aws_iam_instance_profile.new", attr)})
	}
	unsettled := template("name")
	unsettled.refs = refs{"iam_instance_profile": {"module.roles.profile", "module.roles"}}
	launched := newWeb(vals{"launch_template": []any{vals{"version": "$Latest"}}})
	delete(launched.values, "iam_instance_profile")
	launched.unknown["iam_instance_profile"], launched.unknown["launch_template"] = true, []any{vals{"id": true, "name": true}}
	launched.refs = refs{"launch_template": refTo("aws_launch_template.web", "id")}
	none := without(openWeb(true), "aws_instance.web", "aws_iam_instance_profile.web")

	judgeElsewhere(t, []elsewhereCase{
		{name: "a function's URL, by its name", prior: adminRole(), planned: with(adminRole(), job, urlOf("function_name")), route: jobRoute},
		{name: "a function's URL, by its ARN", prior: adminRole(), planned: with(adminRole(), job, urlOf("arn")), route: jobRoute},
		{name: "a stage variable", prior: api, planned: with(api, job, stage("fn", refTo("aws_lambda_function.job", "function_name")), route), note: "calls what a stage variable names"},
		{name: "a stage variable of a name that refers elsewhere to a function", prior: by("function_name"), planned: with(by("function_name"), job, stage("function_name", refTo("aws_lambda_function.job", "function_name")), route), note: "calls what a stage variable names"},
		{name: "a stage variable that names another configuration's", prior: api, planned: with(api, stage("fn", []string{"data.terraform_remote_state.app.outputs", "data.terraform_remote_state.app"}), route), note: "calls what a stage variable names"},
		{name: "a launch template's profile, by its name", prior: none, planned: with(none, profile, template("name"), launched), route: webRoute},
		{name: "a launch template's profile, which the plan does not settle", prior: none, planned: with(none, profile, unsettled, launched), note: "aws_instance.web: the launch template"},
		{name: "a launch template's profile, by its ARN", prior: none, planned: with(none, profile, template("arn"), launched), route: webRoute},
	})
}

// A role read as a data source is capped by the boundary the account gives it, and an ARN is
// of the partition of AWS its Region is in.
func TestAnIdentityIsReadAsTheAccountHasIt(t *testing.T) {
	const allowed = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	read := func(boundary any) []res {
		return with(without(openWeb(false), "aws_iam_role.web"), exists("data.aws_iam_role.web", vals{"id": "web", "name": "web", "path": "/", "arn": webRoleARN, "assume_role_policy": ec2Trust, "permissions_boundary": boundary}),
			exists("aws_iam_policy.cap", vals{"id": iamARN + "policy/cap", "arn": iamARN + "policy/cap", "name": "cap", "path": "/", "policy": allowed}))
	}
	china := func(t *testing.T, plan string) string {
		return edited(t, plan, func(doc map[string]any) {
			doc["configuration"].(map[string]any)["provider_config"] = vals{"aws": vals{"expressions": vals{"region": vals{"constant_value": "cn-north-1"}}}}
		})
	}
	boss := creates("aws_iam_role.boss", vals{"name": "boss", "path": "/", "assume_role_policy": lambdaTrust}, vals{"arn": true, "id": true, "unique_id": true}, nil)
	fn := creates("aws_lambda_function.job", vals{"function_name": "job", "role": "arn:aws-cn:iam::" + account + ":role/boss"}, vals{"id": true, "arn": true, "invoke_arn": true}, nil)
	url := creates("aws_lambda_function_url.job", vals{"function_name": "job", "authorization_type": "NONE"}, vals{"id": true, "function_url": true}, nil)
	admin := creates("aws_iam_role_policy_attachment.boss", vals{"role": "boss", "policy_arn": "arn:aws-cn:iam::aws:policy/AdministratorAccess"}, vals{"id": true}, nil)
	judgeElsewhere(t, []elsewhereCase{
		{name: "with no boundary", prior: read(""), planned: with(read(""), adminAttached), route: webRoute},
		{name: "under a boundary", prior: read(iamARN + "policy/cap"), planned: with(read(iamARN+"policy/cap"), adminAttached)},
		{name: "in China", planned: []res{boss, fn, url, admin}, edit: china, route: "introduced: job -> boss -> account-admin (effective)"},
	})

	// AWS hands policy documents out URL-encoded, every version of them.
	document := func(action string) string {
		return url_(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"*"}]}`)
	}
	policy := func(byFlag bool, inForce, other string) map[string]any {
		versions := []any{map[string]any{"VersionId": "v3", "Document": document(other)}, map[string]any{"VersionId": "v2", "Document": document(inForce)}}
		p := map[string]any{"PolicyName": "shared", "Arn": iamARN + "policy/shared", "PolicyVersionList": versions}
		if byFlag {
			versions[1].(map[string]any)["IsDefaultVersion"] = true
		} else {
			p["DefaultVersionId"] = "v2"
		}
		return p
	}
	network := sharedWebMap([]any{perm(22, "0.0.0.0/0")}, true)
	attach := creates("aws_iam_role_policy_attachment.more", vals{"role": "web", "policy_arn": iamARN + "policy/shared"}, vals{"id": true}, nil)
	for _, byFlag := range []bool{true, false} {
		for inForce, other := range map[string]string{"*": "s3:GetObject", "s3:GetObject": "*"} {
			listing := map[string]any{"UserDetailList": []any{}, "GroupDetailList": []any{}, "Policies": []any{policy(byFlag, inForce, other)},
				"RoleDetailList": []any{map[string]any{"RoleName": "web", "Arn": webRoleARN, "AssumeRolePolicyDocument": url_(ec2Trust)}}}
			r := readBoth(t, planOf(t, openWeb(false), with(openWeb(false), attach)), network, listing, graph.Snapshot{})
			if has(routes(r), webRoute) != (inForce == "*") || r.Incomplete != "" {
				t.Errorf("a policy whose version in force allows %s, the other %s (said by a flag: %v): routes %v, incomplete %q", inForce, other, byFlag, routes(r), r.Incomplete)
			}
		}
	}
}

func url_(s string) string { return url.QueryEscape(s) }

// The integration of a method another configuration defines is the plan's to lead elsewhere:
// read live, the method says what it asks for, and a stage goes on serving what it served
// until the API is deployed again.
func TestAnIntegrationOfAMethodOfTheAccount(t *testing.T) {
	quiet := strings.Replace(ordersInvoke(), "function:orders", "function:quiet", 1)
	calls := func(uri string) res {
		return inPlace(integration("aws_api_gateway_integration.g", restID, "res0", uri, nil), vals{"id": "agi-1"})
	}
	feeds := func(verb, auth, uri string) map[string][]byte {
		return map[string][]byte{"apigateway": marshal(t, map[string]any{"account": account, "region": "eu-north-1", "rest_apis": []any{map[string]any{"id": restID, "name": "orders-rest",
			"endpointTypes": []any{"REGIONAL"}, "stages": []any{"prod"}, "methods": []any{map[string]any{"path": "/p0", "httpMethod": verb, "authorizationType": auth, "integrationType": "AWS_PROXY", "integrationUri": uri}}}}})}
	}
	held := with(twoFns(), restAPIRes(), restResource(0, false))
	notAdmin := without(held, "aws_iam_role_policy_attachment.admin")
	stage := inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"})
	led := func(l []res, uri string) []res { return updated(l, "aws_api_gateway_integration.g", vals{"uri": uri}) }
	for _, c := range []struct {
		name           string
		prior, planned []res
		verb           string // that the account serves; the plan's integration is of GET
		auth, was      string
		route          bool
	}{
		{"led to a function that holds the account", with(held, calls(quiet)), led(with(held, calls(quiet)), ordersInvoke()), "GET", "NONE", quiet, true},
		{"the same, of a method that asks for a signature", with(held, calls(quiet)), led(with(held, calls(quiet)), ordersInvoke()), "GET", "AWS_IAM", quiet, false},
		{"the same, of a method the account has not either", with(held, calls(quiet)), led(with(held, calls(quiet)), ordersInvoke()), "POST", "NONE", quiet, false},
		{"led away from a function that is given the account, and not deployed again", with(notAdmin, stage, calls(ordersInvoke())), with(led(with(notAdmin, stage, calls(ordersInvoke())), quiet), adminAttached), "GET", "NONE", ordersInvoke(), true},
	} {
		r := verdictFeeds(t, planOf(t, c.prior, c.planned), feeds(c.verb, c.auth, c.was), true)
		if has(routes(r), viaREST) != c.route || !c.route && len(r.Blocking) != 0 || (r.Incomplete != "") != (c.verb != "GET") {
			t.Errorf("%s: routes %v, incomplete %q: want a route %v", c.name, routes(r), r.Incomplete, c.route)
		}
	}
}

// A permission names the API that may call a function by a stage's ARN too, one the plan
// makes included.
func TestAPermissionNamesAnAPIByItsStage(t *testing.T) {
	lets := func(from string) res {
		return creates("aws_lambda_permission.api", vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"}, vals{"id": true, "statement_id": true, "source_arn": true},
			refs{"source_arn": refTo(from, "execution_arn")})
	}
	const v2, rest = "aws_apigatewayv2_stage.default", "aws_api_gateway_stage.prod"
	http := with(ordersFn(), httpAPIRes(nil), inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", ordersARN, nil), vals{"id": "int1"}),
		inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1", "authorization_type": "JWT"}))
	made := v2Stage(v2, "http1", nil)
	made.unknown["execution_arn"] = true
	older := with(ordersFn(), restAPIRes(), restResource(0, false), inPlace(method("aws_api_gateway_method.m", restID, "res0", "AWS_IAM", nil), vals{"id": "agm-1"}),
		inPlace(integration("aws_api_gateway_integration.g", restID, "res0", ordersInvoke(), nil), vals{"id": "agi-1"}))
	deployed := restStage(rest, restID, nil)
	deployed.unknown["execution_arn"] = true
	judgeElsewhere(t, []elsewhereCase{
		{name: "an HTTP API held with its route, which asks for a token", prior: http, planned: with(http, made, lets(v2))},
		{name: "a REST API held with its method, which asks for a signature", prior: older, planned: with(older, deployed, lets(rest))},
		{name: "a REST API held without its methods", prior: with(ordersFn(), restAPIRes()), planned: with(ordersFn(), restAPIRes(), deployed, lets(rest)), note: "function orders: the plan lets the API " + restID + " call it, and no route it holds is known to lead there"},
	})
}

// The default group of a VPC may be known by a data source alone, which finds it by its name:
// the plan that takes it on opens the group its instances are in.
func TestADefaultGroupReadByItsName(t *testing.T) {
	in := having(having(closedWeb(true), "aws_instance.web", vals{"vpc_security_group_ids": []any{"sg-0df"}}), "aws_subnet.web", vals{"vpc_id": "vpc-0a1"})
	in = with(without(in, "aws_security_group.web"), exists("data.aws_security_group.default", vals{"id": "sg-0df", "name": "default", "vpc_id": "vpc-0a1"}))
	takes := func(cidr string) res {
		return creates("aws_default_security_group.d", vals{"vpc_id": "vpc-0a1", "ingress": []any{ingress(22, cidr)}}, vals{"id": true, "arn": true, "name": true}, nil)
	}
	judgeElsewhere(t, []elsewhereCase{
		{name: "opened", prior: in, planned: with(in, takes("0.0.0.0/0")), route: webRoute},
		{name: "kept to the private network", prior: in, planned: with(in, takes("10.0.0.0/8"))},
	})
}

// What an OpenAPI document is built from may be read from where the plan does not show it: a
// parameter, an object, a secret. A Region is no function.
func TestADocumentReadFromElsewhere(t *testing.T) {
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	plain := with(twoFns(), httpAPIRes(vals{"body": `{"openapi":"3.0.1","paths":{}}`}), stage)
	for from, listed := range map[string]bool{"data.aws_ssm_parameter.doc.value": true, "data.aws_s3_object.doc.body": true, "data.aws_secretsmanager_secret_version.doc.secret_string": true,
		"data.aws_lambda_function.job.arn": true, "data.http.doc.response_body": true, "data.aws_region.here.name": false, "data.aws_caller_identity.me.account_id": false} {
		planned := updated(plain, "aws_apigatewayv2_api.http", nil)
		for i := range planned {
			if planned[i].addr == "aws_apigatewayv2_api.http" {
				delete(planned[i].values, "body")
				planned[i].unknown, planned[i].refs = vals{"body": true}, refs{"body": {from, from[:strings.LastIndex(from, ".")]}}
			}
		}
		r := verdict(t, planOf(t, plain, planned))
		if got := r.Incomplete != ""; got != listed || len(r.Blocking) != 0 {
			t.Errorf("a document built from %s: routes %v, incomplete %q: want it listed %v", from, routes(r), r.Incomplete, listed)
		}
	}
}

// A map another configuration gives names the functions a document calls, and no other.
func TestADocumentBuiltFromAMapCallsWhatTheMapNames(t *testing.T) {
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	for function, listed := range map[string]bool{"orders": true, "quiet": false} {
		state := exists("data.terraform_remote_state.app", vals{"outputs": vals{"functions": vals{"get": strings.Replace(ordersARN, "orders", function, 1)}, "other": ordersARN}})
		plain := with(twoFns(), state, httpAPIRes(vals{"body": `{"openapi":"3.0.1","paths":{}}`}), stage)
		planned := updated(plain, "aws_apigatewayv2_api.http", nil)
		for i := range planned {
			if planned[i].addr == "aws_apigatewayv2_api.http" {
				delete(planned[i].values, "body")
				planned[i].unknown, planned[i].refs = vals{"body": true}, refs{"body": {"data.terraform_remote_state.app.outputs.functions", "data.terraform_remote_state.app.outputs", "data.terraform_remote_state.app"}}
			}
		}
		if r := verdict(t, planOf(t, plain, planned)); r.Incomplete != "" != listed || len(r.Blocking) != 0 {
			t.Errorf("a map that names %s: routes %v, incomplete %q: want it listed %v", function, routes(r), r.Incomplete, listed)
		}
	}
}

// A stage names by its variables what a document calls too.
func TestADocumentCallsWhatEachStageNames(t *testing.T) {
	doc := `{"openapi":"3.0.1","paths":{"/orders":{"get":{"x-amazon-apigateway-integration":{"type":"aws_proxy","httpMethod":"POST","uri":"` + strings.Replace(ordersARN, "orders", "job-${stageVariables.env}", 1) + `"}}}}}`
	named := func(name string, variables vals) res {
		return inPlace(v2Stage("aws_apigatewayv2_stage."+name, "http1", nil), vals{"id": name, "name": name, "stage_variables": variables})
	}
	live := exists("aws_lambda_function.live", vals{"function_name": "job-live", "arn": strings.Replace(ordersARN, "orders", "job-live", 1), "role": iamARN + "role/quiet"})
	quiet := with(twoFns(), live, httpAPIRes(vals{"body": doc}))
	given := creates("aws_iam_role_policy_attachment.quiet", vals{"role": "quiet", "policy_arn": adminARN}, vals{"id": true}, nil)
	const note = "API http1: "
	var cases []elsewhereCase
	for _, c := range []struct {
		name, note string
		stages     []res
	}{
		{"the function", note, []res{named("prod", vals{"env": "live"})}},
		{"another function", "", []res{named("prod", vals{"env": "test"})}},
		{"the function, in one stage of two", note, []res{named("prod", vals{"env": "live"}), named("dev", vals{"env": "test"})}},
		{"another function, beside a stage that gives no name and so calls nothing", "", []res{named("prod", vals{"env": "test"}), named("dev", nil)}},
	} {
		cases = append(cases, elsewhereCase{name: c.name, note: c.note, prior: with(quiet, c.stages...), planned: with(quiet, append(c.stages, given)...)})
	}
	judgeElsewhere(t, cases)
}

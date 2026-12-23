package terraform_test

// What an API or a load balancer leads to is often said in a roundabout way - by a variable
// of the stage, in a document, through Cloud Map, by a permission alone - or in part, by the
// configuration that owns one route or one rule of it.

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const (
	viaHTTP = "introduced: orders-http -> orders -> web -> account-admin (effective)"
	viaREST = "introduced: orders-rest -> orders -> web -> account-admin (effective)"
	quietFn = "arn:aws:lambda:eu-north-1:" + account + ":function:quiet"
)

// twoFns are two functions: orders, whose role holds the account, and quiet, whose role
// holds nothing.
func twoFns() []res {
	return with(ordersFn(), roleRes("aws_iam_role.quiet", "quiet", lambdaTrust),
		exists("aws_lambda_function.quiet", vals{"function_name": "quiet", "arn": quietFn, "role": iamARN + "role/quiet"}))
}

func httpAPIRes(more vals) res {
	return exists("aws_apigatewayv2_api.http", with0(vals{"id": "http1", "name": "orders-http", "protocol_type": "HTTP"}, more))
}

// A stage names what an integration calls by its variables. Where the plan gives them, the
// API leads to what they name; where it does not, where it leads is not known.
func TestAStageVariableNamesWhatAnAPICalls(t *testing.T) {
	const named = "arn:aws:lambda:eu-north-1:" + account + ":function:${stageVariables.fn}"
	stage := func(fn any) res {
		s := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
		if fn != nil {
			s.values["stage_variables"] = vals{"fn": fn}
		}
		return s
	}
	api := func(uri string, rest ...res) []res {
		return with(with(twoFns(), httpAPIRes(nil), inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", uri, nil), vals{"id": "int1"})), rest...)
	}
	route := v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)
	routed := inPlace(route, vals{"id": "r-1"})
	notAdmin := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") }
	alias := strings.Replace(named, "${", "orders:${", 1)

	restNamed := strings.Replace(ordersInvoke(), "function:orders", "function:${stageVariables.fn}", 1)
	restStageOf := func(fn string) res {
		return inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1", "variables": vals{"fn": fn}})
	}
	rest := with(twoFns(), restAPIRes(), restResource(0, false), inPlace(method("aws_api_gateway_method.m", restID, "res0", "NONE", nil), vals{"id": "agm-1"}),
		inPlace(integration("aws_api_gateway_integration.g", restID, "res0", restNamed, nil), vals{"id": "agi-1"}))

	judgeElsewhere(t, []elsewhereCase{
		{name: "a route to what the stage names", prior: api(named, stage("orders")), planned: api(named, stage("orders"), route), route: viaHTTP},
		{name: "a route to another", prior: api(named, stage("quiet")), planned: api(named, stage("quiet"), route)},
		{name: "a variable that comes to name another", prior: api(named, stage("quiet"), routed), planned: updated(api(named, stage("quiet"), routed), "aws_apigatewayv2_stage.default", vals{"stage_variables": vals{"fn": "orders"}}), route: viaHTTP},
		{name: "a variable of a REST API that comes to name another", prior: with(rest, restStageOf("quiet")), planned: updated(with(rest, restStageOf("quiet")), "aws_api_gateway_stage.prod", vals{"variables": vals{"fn": "orders"}}), route: viaREST},
		{name: "more given to the role of what the stage names", prior: notAdmin(api(named, stage("orders"), routed)), planned: with(notAdmin(api(named, stage("orders"), routed)), adminAttached), route: viaHTTP},
		{name: "more given to the role of another", prior: notAdmin(api(named, stage("quiet"), routed)), planned: with(notAdmin(api(named, stage("quiet"), routed)), adminAttached)},
		{name: "a route to what a stage of the plan does not name", prior: api(named, stage(nil)), planned: api(named, stage(nil), route), note: "API http1: its route GET /orders calls what a stage variable names, whose value the plan does not hold"},
		{name: "the same, of an API the plan makes", prior: twoFns(), note: "its route GET /orders calls what a stage variable names, which no stage of the plan gives a value",
			planned: with(twoFns(), creates("aws_apigatewayv2_api.http", vals{"name": "orders-http", "protocol_type": "HTTP"}, vals{"id": true}, nil), v2Integration("aws_apigatewayv2_integration.i", nil, named, refs{"api_id": refTo("aws_apigatewayv2_api.http", "id")}),
				v2Route("aws_apigatewayv2_route.r", nil, nil, refs{"api_id": refTo("aws_apigatewayv2_api.http", "id"), "target": refTo("aws_apigatewayv2_integration.i", "id")}), v2Stage("aws_apigatewayv2_stage.default", nil, refs{"api_id": refTo("aws_apigatewayv2_api.http", "id")}))},
		{name: "a route to a function whose alias alone is a variable", prior: api(alias, stage(nil)), planned: api(alias, stage(nil), route), route: viaHTTP},
		{name: "the same, of a function that holds nothing", prior: api(strings.Replace(alias, "orders", "quiet", 1), stage(nil)), planned: api(strings.Replace(alias, "orders", "quiet", 1), stage(nil), route)},
	})
}

// An OpenAPI document holds an API's routes, and the gate does not read what they ask for. It
// does see whether the document may call something: a function by its name, one a stage names,
// a load balancer, or what another configuration or a list of functions gives it.
func TestADocumentThatMayCallAFunctionIsListed(t *testing.T) {
	doc := func(uri string) string {
		return `{"openapi":"3.0.1","paths":{"/orders":{"get":{"x-amazon-apigateway-integration":{"type":"aws_proxy","httpMethod":"POST","uri":"` + uri + `"}}}}}`
	}
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	plain := with(twoFns(), httpAPIRes(vals{"body": `{"openapi":"3.0.1","paths":{}}`}), stage)
	body := func(text string) []res { return updated(plain, "aws_apigatewayv2_api.http", vals{"body": text}) }
	later := func(from ...string) []res { // the text of the document known only after apply, and what it is built from
		out := body("")
		for i := range out {
			if out[i].addr == "aws_apigatewayv2_api.http" {
				delete(out[i].values, "body")
				out[i].unknown, out[i].refs = vals{"body": true}, refs{"body": from}
			}
		}
		return out
	}
	const listed = "API http1: its routes are written in an OpenAPI document, which the gate does not read"
	// The same document, given to a REST API by a resource of its own.
	put := func(api any, r refs, text string) res {
		out := creates("aws_api_gateway_rest_api_put.p", vals{"body": text}, vals{"id": true}, r)
		if api == nil {
			out.unknown["rest_api_id"] = true
		} else {
			out.values["rest_api_id"] = api
		}
		return out
	}
	there := with(twoFns(), restAPIRes(), inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"}), inPlace(put(restID, nil, doc(quietFn)), vals{"id": restID}))
	both := func(uri string) []res { // one document on the API, and another by a resource of its own
		return having(there, "aws_api_gateway_rest_api.api", vals{"body": doc(uri)})
	}
	newAPI := []res{creates("aws_api_gateway_rest_api.new", vals{"name": "new", "endpoint_configuration": []any{vals{"types": []any{"REGIONAL"}}}}, vals{"id": true, "root_resource_id": true, "execution_arn": true}, nil),
		restStage("aws_api_gateway_stage.new", nil, refs{"rest_api_id": refTo("aws_api_gateway_rest_api.new", "id")})}
	judgeElsewhere(t, []elsewhereCase{
		{name: "a function, given to an API there already by a resource of its own", prior: there, planned: updated(there, "aws_api_gateway_rest_api_put.p", vals{"body": doc(ordersARN)}),
			note: "API " + restID + ": its routes are written in an OpenAPI document, which the gate does not read"},
		{name: "a function, given to a new API by a resource of its own", prior: twoFns(), planned: with(with(twoFns(), newAPI...), put(nil, refs{"rest_api_id": refTo("aws_api_gateway_rest_api.new", "id")}, doc(ordersARN))),
			note: "its routes are written in an OpenAPI document, which the gate does not read"},
		{name: "a document given by a resource of its own, as it was", prior: there, planned: updated(there, "aws_api_gateway_stage.prod", vals{"xray_tracing_enabled": true})},
		{name: "a function, to an API whose id is known only after apply", prior: twoFns(), planned: with(twoFns(), put(nil, refs{"rest_api_id": {"var.api"}}, doc(ordersARN))),
			after: "aws_api_gateway_rest_api_put.p: the API whose routes it writes is known only after apply"},
		{name: "a function, by a second document beside one of its own", prior: both(quietFn), planned: updated(both(quietFn), "aws_api_gateway_rest_api_put.p", vals{"body": doc(ordersARN)}),
			note: "API " + restID + ": its routes are written in an OpenAPI document, which the gate does not read"},
		{name: "a function, by its own document beside a second one", prior: both(quietFn), planned: updated(both(quietFn), "aws_api_gateway_rest_api.api", vals{"body": doc(ordersARN)}),
			note: "API " + restID + ": its routes are written in an OpenAPI document, which the gate does not read"},
		{name: "a function", prior: plain, planned: body(doc(ordersARN)), note: listed},
		{name: "a function by a variable of the stage", prior: plain, planned: body(doc(strings.Replace(ordersARN, "orders", "${stageVariables.fn}", 1))), note: listed},
		{name: "a load balancer", prior: plain, planned: body(doc("arn:aws:elasticloadbalancing:eu-north-1:" + account + ":listener/app/inner/0abc/0def")), note: listed},
		{name: "nothing", prior: plain, planned: body(doc("https://status.example.com"))},
		{name: "known after apply, from a function", prior: plain, planned: later("aws_lambda_function.orders.arn", "aws_lambda_function.orders"), note: listed},
		{name: "known after apply, from what another configuration gives", prior: plain, planned: later("data.terraform_remote_state.app.outputs.fn", "data.terraform_remote_state.app.outputs", "data.terraform_remote_state.app"),
			after: "aws_apigatewayv2_api.http: the OpenAPI document its routes are written in is known only after apply"},
		{name: "known after apply, from a pool of users", prior: with(plain, exists("aws_cognito_user_pool.p", vals{"id": "pool1", "arn": "arn:aws:cognito-idp:eu-north-1:" + account + ":userpool/pool1"})),
			planned: with(later("aws_cognito_user_pool.p.arn", "aws_cognito_user_pool.p"), exists("aws_cognito_user_pool.p", vals{"id": "pool1", "arn": "arn:aws:cognito-idp:eu-north-1:" + account + ":userpool/pool1"}))},
	})
}

// A permission names the API that may call a function, or every one there is: the plan opens
// a way in where one it does not hold, or does not hold the routes of, asks for nothing.
func TestAPermissionForAnAPIOpensAWayIn(t *testing.T) {
	const anyAPI = "function orders: the plan lets any API call it, so whether one it does not hold asks for nothing is not known"
	lets := func(from vals) res {
		return creates("aws_lambda_permission.api", with0(vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"}, from), vals{"id": true, "statement_id": true}, nil)
	}
	of := func(api string) vals {
		return vals{"source_arn": "arn:aws:execute-api:eu-north-1:" + account + ":" + api + "/*/*"}
	}
	was := inPlace(lets(of("0ther")), vals{"id": "api"})
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	held := with(ordersFn(), httpAPIRes(nil), stage)
	to, on := v2Integration("aws_apigatewayv2_integration.i", "http1", ordersARN, nil), v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)
	asksToken := updatedRoute(v2Route("aws_apigatewayv2_route.r", "http1", nil, refs{"target": refTo("aws_apigatewayv2_integration.i", "id")}))
	whole := with(held, inPlace(to, vals{"id": "int1"}), inPlace(on, vals{"id": "r-1", "authorization_type": "JWT"}))
	notAdmin := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") }
	const noRoute = "function orders: the plan lets the API http1 call it, and no route it holds is known to lead there, so whether one that does asks for nothing is not known"
	apart := with(having(whole, "aws_apigatewayv2_integration.i", vals{"integration_uri": strings.Replace(ordersARN, "orders", "quiet", 1)}), without(twoFns(), "aws_lambda_function.orders", "aws_iam_role.web", "aws_iam_role_policy_attachment.admin")...)
	asks := with(apart, inPlace(lets(of("http1")), vals{"id": "api"}), exists("aws_apigatewayv2_authorizer.a", vals{"id": "auth1", "api_id": "http1", "authorizer_type": "REQUEST", "name": "a",
		"authorizer_uri": "arn:aws:apigateway:eu-north-1:lambda:path/2015-03-31/functions/" + ordersARN + "/invocations"}))
	deploysItself := having(notAdmin(with(whole, inPlace(lets(of("http1")), vals{"id": "api"}))), "aws_apigatewayv2_stage.default", vals{"auto_deploy": true})
	authorizers := inPlace(lets(vals{"source_arn": "arn:aws:execute-api:eu-north-1:" + account + ":http1/authorizers/auth1"}), vals{"id": "api"})
	narrowed := updates("aws_lambda_permission.api", with0(lets(of("0ther")).values, vals{"id": "api"}), nil, nil)
	govCloud := func(_ *testing.T, plan string) string {
		return strings.NewReplacer("arn:aws:", "arn:aws-us-gov:", "eu-north-1", "us-gov-west-1").Replace(plan)
	}
	judgeElsewhere(t, []elsewhereCase{
		{name: "for every API", prior: ordersFn(), planned: with(ordersFn(), lets(nil)), note: anyAPI},
		{name: "for every API of the account", prior: ordersFn(), planned: with(ordersFn(), lets(vals{"source_account": account})), note: anyAPI},
		{name: "for every API by a pattern", prior: ordersFn(), planned: with(ordersFn(), lets(of("*"))), note: anyAPI},
		{name: "for one, widened to every one", prior: with(ordersFn(), was), planned: with(ordersFn(), updates("aws_lambda_permission.api", with0(lets(nil).values, vals{"id": "api"}), nil, nil)), note: anyAPI},
		{name: "for every one, narrowed to one", prior: with(ordersFn(), inPlace(lets(nil), vals{"id": "api"})), planned: with(ordersFn(), narrowed)},
		{name: "for every one, narrowed to one, in another partition", prior: with(ordersFn(), inPlace(lets(nil), vals{"id": "api"})), planned: with(ordersFn(), narrowed), edit: govCloud},
		{name: "for every API, in another partition", prior: ordersFn(), planned: with(ordersFn(), lets(nil)), edit: govCloud, note: anyAPI},
		{name: "for every API, as it was", prior: with(ordersFn(), inPlace(lets(nil), vals{"id": "api"})), planned: updated(with(ordersFn(), inPlace(lets(nil), vals{"id": "api"})), "aws_lambda_function.orders", vals{"timeout": 30})},
		{name: "for every API, as it was, and more given to the role", prior: notAdmin(with(ordersFn(), inPlace(lets(nil), vals{"id": "api"}))), planned: with(notAdmin(with(ordersFn(), inPlace(lets(nil), vals{"id": "api"}))), adminAttached), note: anyAPI},
		{name: "for an API held without its routes", prior: held, planned: with(held, lets(of("http1"))), note: "function orders: the plan lets the API http1 call it, and no route it holds is known to lead there"},
		{name: "for an API held with an integration that calls it, and none of its routes", prior: with(held, inPlace(to, vals{"id": "int1"})), planned: with(held, inPlace(to, vals{"id": "int1"}), lets(of("http1"))), note: noRoute},
		{name: "for an API held with its route, which asks for a token", prior: whole, planned: with(whole, lets(of("http1")))},
		{name: "for an API whose routes lead to another function", prior: apart, planned: with(apart, lets(of("http1"))), note: noRoute},
		{name: "for an API whose routes lead to another function, as it was, and more given to the role", prior: notAdmin(with(apart, inPlace(lets(of("http1")), vals{"id": "api"}))),
			planned: with(notAdmin(with(apart, inPlace(lets(of("http1")), vals{"id": "api"}))), adminAttached), note: noRoute},
		{name: "for an API that asks the function who may call it, as it was, and more given to the role", prior: notAdmin(asks), planned: with(notAdmin(asks), adminAttached)},
		{name: "the same, for its authorizers alone", prior: notAdmin(with(apart, authorizers)), planned: with(notAdmin(with(apart, authorizers)), adminAttached)},
		{name: "for an API that loses its only route there, and more given to the role", prior: notAdmin(with(whole, inPlace(lets(of("http1")), vals{"id": "api"}))),
			planned: with(without(notAdmin(with(whole, inPlace(lets(of("http1")), vals{"id": "api"}))), "aws_apigatewayv2_route.r"), adminAttached)},
		{name: "the same, of one its stage deploys by itself", prior: deploysItself, planned: with(without(deploysItself, "aws_apigatewayv2_route.r"), adminAttached)},
		{name: "the same, with the integration it led to", prior: deploysItself, planned: with(without(deploysItself, "aws_apigatewayv2_route.r", "aws_apigatewayv2_integration.i"), adminAttached)},
		{name: "for an API held, whose route there the plan makes, asking for a token", prior: held, planned: with(held, to, asksToken, lets(of("http1")))},
		{name: "for every API, where one of the plan calls it already", prior: with(whole, inPlace(lets(nil), vals{"id": "api"})), planned: updated(with(whole, inPlace(lets(nil), vals{"id": "api"})), "aws_lambda_permission.api", vals{"source_account": account})},
		{name: "for every API from now on, where one of the plan calls it already", prior: whole, planned: with(whole, lets(nil)), note: anyAPI},
		{name: "for every API, where one of the plan begins to call it", prior: held, planned: with(held, to, asksToken, lets(nil))},
		{name: "for a load balancer held elsewhere", prior: ordersFn(), planned: with(ordersFn(), creates("aws_lambda_permission.lb", vals{"function_name": "orders", "action": "lambda:InvokeFunction",
			"principal": "elasticloadbalancing.amazonaws.com", "source_arn": tgARN0}, vals{"id": true, "statement_id": true}, nil)), note: "target group " + tgARN0 + " is let call function orders"},
		{name: "for load balancers, none named", prior: ordersFn(), planned: with(ordersFn(), creates("aws_lambda_permission.lb", vals{"function_name": "orders", "action": "lambda:InvokeFunction",
			"principal": "elasticloadbalancing.amazonaws.com"}, vals{"id": true, "statement_id": true}, nil))},
		{name: "for a service that is no API", prior: ordersFn(), planned: with(ordersFn(), creates("aws_lambda_permission.events", vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "events.amazonaws.com"}, vals{"id": true, "statement_id": true}, nil))},
	})

	// A graph that holds that API says whether the internet gets to it.
	plan := planOf(t, ordersFn(), with(ordersFn(), lets(of("0ther"))))
	shut := ontology.Node{ID: ingestion.RegionalID(ontology.LabelAPI, account, "eu-north-1", "0ther"), Label: ontology.LabelAPI, Name: "shop",
		Properties: map[string]any{ontology.PropNetworkExposed: false, ontology.PropInternetExposed: false}}
	if r := verdictOn(t, plan, graph.Snapshot{Nodes: []ontology.Node{shut}}); len(r.Blocking) != 0 || r.Incomplete != "" {
		t.Errorf("an API the graph has closed: routes %v, incomplete %q: want none", routes(r), r.Incomplete)
	}
}

// A permission is often for an API the plan makes, or for a path of one, whose ARN is known
// only after apply. What the configuration builds it from says which API that is; where it
// does not, the ARN is of something the plan makes, and the routes it holds say what of that
// calls the function.
func TestAPermissionWhoseARNIsKnownOnlyAfterApply(t *testing.T) {
	lets := func(from ...string) res {
		return creates("aws_lambda_permission.new", vals{"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"},
			vals{"id": true, "statement_id": true, "source_arn": true}, refs{"source_arn": from})
	}
	// A REST API with a method that asks for a signature and calls orders, and another the
	// plan adds to it.
	rest := with(ordersFn(), restAPIRes(), restResource(0, false), inPlace(method("aws_api_gateway_method.m", restID, "res0", "AWS_IAM", nil), vals{"id": "agm-1"}),
		inPlace(integration("aws_api_gateway_integration.g", restID, "res0", ordersInvoke(), nil), vals{"id": "agi-1"}),
		exists("aws_api_gateway_deployment.d", vals{"id": "dep0", "rest_api_id": restID}), inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"}))
	again := with(without(rest, "aws_api_gateway_deployment.d", "aws_api_gateway_stage.prod"), creates("aws_api_gateway_deployment.d", vals{"rest_api_id": restID}, vals{"id": true, "execution_arn": true}, nil),
		deployedAgain(inPlace(restStage("aws_api_gateway_stage.prod", restID, nil), vals{"id": "stage-1"})))
	added := func(auth string, more ...res) []res {
		at := refs{"resource_id": refToIndex("aws_api_gateway_resource.r", 1, "id")}
		return with(with(again, restResource(1, true), method("aws_api_gateway_method.n", restID, nil, auth, at), integration("aws_api_gateway_integration.n", restID, nil, ordersInvoke(), at)), more...)
	}
	path := []string{"aws_api_gateway_method.n.http_method", "aws_api_gateway_method.n", "aws_api_gateway_resource.r[1].path", "aws_api_gateway_resource.r[1]", "aws_api_gateway_resource.r"}
	byARN, byID := lets(append(refTo("aws_api_gateway_rest_api.api", "execution_arn"), path...)...), lets(append(refTo("aws_api_gateway_rest_api.api", "id"), path...)...)
	fromMap := lets("each.value.source_arn", "each.value")
	either := func(other string) res { // the REST API's, or what else it is written from says
		return lets(append(refTo("aws_api_gateway_rest_api.api", "execution_arn"), other, other[:strings.LastIndex(other, ".")])...)
	}
	stack := creates("aws_cloudformation_stack.shop", vals{"name": "shop"}, vals{"id": true, "outputs": true}, nil)
	// A new HTTP API, that calls a function given, on a route that asks for a token.
	partner := func(uri string) []res {
		api := refs{"api_id": refTo("aws_apigatewayv2_api.partner", "id")}
		return []res{creates("aws_apigatewayv2_api.partner", vals{"name": "partner", "protocol_type": "HTTP"}, vals{"id": true, "execution_arn": true}, nil),
			v2Integration("aws_apigatewayv2_integration.partner", nil, uri, api), v2Stage("aws_apigatewayv2_stage.partner", nil, api),
			updatedRoute(v2Route("aws_apigatewayv2_route.partner", nil, nil, refs{"api_id": api["api_id"], "target": refTo("aws_apigatewayv2_integration.partner", "id")}))}
	}
	ofStage := lets("aws_apigatewayv2_api.partner.execution_arn", "aws_apigatewayv2_api.partner", "aws_apigatewayv2_stage.partner.name", "aws_apigatewayv2_stage.partner")
	// A new REST API that asks the function who may call it.
	authorizer := []res{creates("aws_api_gateway_rest_api.b", vals{"name": "b"}, vals{"id": true, "execution_arn": true, "root_resource_id": true}, nil),
		creates("aws_api_gateway_authorizer.b", vals{"name": "b", "type": "TOKEN", "authorizer_uri": ordersInvoke()}, vals{"id": true, "rest_api_id": true}, refs{"rest_api_id": refTo("aws_api_gateway_rest_api.b", "id")}),
		lets("aws_api_gateway_rest_api.b.execution_arn", "aws_api_gateway_rest_api.b", "aws_api_gateway_authorizer.b.id", "aws_api_gateway_authorizer.b")}
	// The same REST API, whose method calls another function.
	leadsAway := having(with(rest, twoFns()[len(ordersFn()):]...), "aws_api_gateway_integration.g", vals{"uri": strings.Replace(ordersInvoke(), "orders", "quiet", 1)})
	caller := exists("data.aws_caller_identity.me", vals{"account_id": account, "id": account})
	const noRoute = "function orders: the plan lets the API " + restID + " call it, and no route it holds is known to lead there"
	const unnamed = "function orders: the plan lets an API call it whose ARN is known only after apply, so whether that one asks for anything is not known"

	judgeElsewhere(t, []elsewhereCase{
		{name: "of a new path of an API that calls it already", prior: rest, planned: added("AWS_IAM", byARN)},
		{name: "the same, that asks for nothing", prior: rest, planned: added("NONE", byARN), route: viaREST},
		{name: "of a new path, written with the API's id", prior: rest, planned: added("AWS_IAM", byID)},
		{name: "of a new path of an API whose methods call another function, written with its id", prior: leadsAway,
			planned: with(leadsAway, restResource(1, true), lets(append(refTo("aws_api_gateway_rest_api.api", "id"), append(refTo("aws_api_gateway_method.m", "http_method"), path[2:]...)...)...)), note: noRoute},
		{name: "the same, where nothing else it is built from is known", prior: leadsAway,
			planned: with(leadsAway, restResource(1, true), lets(append(refTo("aws_api_gateway_rest_api.api", "id"), path[2:]...)...)), note: noRoute},
		{name: "of an API nothing says, in the account", prior: with(ordersFn(), caller), planned: with(ordersFn(), caller, lets("data.aws_caller_identity.me.account_id", "data.aws_caller_identity.me", "data.external.api.result")), note: unnamed},
		{name: "of a deployment made anew", prior: rest, planned: with(again, lets(refTo("aws_api_gateway_deployment.d", "execution_arn")...))},
		{name: "of a new API, by its stage", prior: rest, planned: with(rest, append(partner(ordersARN), ofStage)...)},
		{name: "of a new API that calls another function", prior: with(rest, twoFns()[len(ordersFn()):]...), planned: with(with(rest, twoFns()[len(ordersFn()):]...), append(partner(quietFn), ofStage)...)},
		{name: "of a new API that asks the function who may call it", prior: rest, planned: with(rest, authorizer...)},
		{name: "out of a map, where an API that calls it is held", prior: rest, planned: added("AWS_IAM", fromMap)},
		{name: "out of a map, where the plan makes the API that calls it", prior: ordersFn(), planned: with(ordersFn(), append(partner(ordersARN), fromMap)...)},
		{name: "out of a map, where the plan makes another API", prior: with(rest, twoFns()[len(ordersFn()):]...), planned: with(with(rest, twoFns()[len(ordersFn()):]...), append(partner(quietFn), fromMap)...), note: unnamed},
		{name: "out of a map, where nothing held calls it", prior: ordersFn(), planned: with(ordersFn(), fromMap), note: unnamed},
		{name: "of an API that calls it already or another, read on apply", prior: rest, planned: with(rest, either("data.aws_apigatewayv2_api.shop.execution_arn")), note: unnamed},
		{name: "or another a stack makes", prior: rest, planned: with(rest, either("aws_cloudformation_stack.shop.outputs")), note: unnamed},
		{name: "or another a provider of its own makes", prior: rest, planned: with(rest, either("restapi_object.shop.api_response")), note: unnamed},
		{name: "or another such a provider reads", prior: rest, planned: with(rest, either("data.external.shop.result")), note: unnamed},
		{name: "with a random part", prior: rest, planned: with(rest, either("random_id.part.hex"))},
		{name: "by a local value, where an API that calls it is held", prior: rest, planned: with(rest, lets("local.source_arn"))},
		{name: "the same, where the plan makes a stack", prior: rest, planned: with(rest, stack, lets("local.source_arn")), note: unnamed},
		{name: "handed to a module, which a stack may make", prior: rest, planned: with(rest, stack, lets("var.source_arn")),
			edit: inModule("aws_lambda_permission.new", refs{"source_arn": either("aws_cloudformation_stack.shop.outputs").refs["source_arn"]}, nil), note: unnamed},
		{name: "handed to a module", prior: rest, planned: with(rest, stack, lets("var.source_arn")),
			edit: inModule("aws_lambda_permission.new", refs{"source_arn": refTo("aws_api_gateway_rest_api.api", "execution_arn")}, nil)},
		{name: "or another a module gives, of a stack it makes", prior: rest, planned: with(rest, stack, either("module.m.source_arn")),
			edit: inModule("aws_cloudformation_stack.shop", nil, refs{"source_arn": {"aws_cloudformation_stack.shop.outputs", "aws_cloudformation_stack.shop"}}), note: unnamed},
		{name: "or another a module gives, of what makes none", prior: rest, planned: with(rest, creates("random_id.part", vals{"byte_length": 4}, vals{"id": true, "hex": true}, nil), either("module.m.source_arn")),
			edit: inModule("random_id.part", nil, refs{"source_arn": {"random_id.part.hex", "random_id.part"}})},
	})

	// An API a data source reads on apply was there already, and a read of the account's APIs
	// has it: they are closed here. One a stack makes is there only afterwards.
	read := map[string][]byte{"apigateway": marshal(t, map[string]any{"account": account, "region": "eu-north-1", "rest_apis": []any{}, "http_apis": []any{}})}
	for _, c := range []struct{ from, live string }{{"data.aws_apigatewayv2_api.shop.execution_arn", ""}, {"aws_cloudformation_stack.shop.outputs", unnamed}} {
		plan := planOf(t, ordersFn(), with(ordersFn(), lets(c.from, c.from[:strings.LastIndex(c.from, ".")])))
		for how, want := range map[string]string{"alone": unnamed, "with the account's APIs read": c.live} {
			r := verdictFeeds(t, plan, read, how != "alone")
			if len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, want) || want == "" && r.Incomplete != "" {
				t.Errorf("from %s, %s: routes %v, incomplete %q: want %q", c.from, how, routes(r), r.Incomplete, want)
			}
		}
	}
}

// inModule moves a resource of a plan into a module called with the arguments given, that gives
// out the outputs given.
func inModule(addr string, args, outputs refs) func(*testing.T, string) string {
	written := func(r refs, in func(any) any) map[string]any {
		out := map[string]any{}
		for name, from := range r {
			out[name] = in(vals{"references": from})
		}
		return out
	}
	return func(t *testing.T, plan string) string {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal([]byte(plan), &doc); err != nil {
			t.Fatal(err)
		}
		take := func(root map[string]any) (moved []any) {
			root["resources"] = slices.DeleteFunc(root["resources"].([]any), func(r any) bool {
				if r.(map[string]any)["address"] != addr {
					return false
				}
				moved = append(moved, r)
				return true
			})
			return moved
		}
		cfg, planned := doc["configuration"].(map[string]any)["root_module"].(map[string]any), doc["planned_values"].(map[string]any)["root_module"].(map[string]any)
		cfg["module_calls"] = vals{"m": vals{"expressions": written(args, func(x any) any { return x }),
			"module": vals{"resources": take(cfg), "outputs": written(outputs, func(x any) any { return vals{"expression": x} })}}}
		moved := take(planned)
		planned["child_modules"] = []any{vals{"address": "module.m", "resources": moved}}
		for _, r := range append(moved, doc["resource_changes"].([]any)...) {
			if r := r.(map[string]any); r["address"] == addr {
				r["address"] = "module.m." + addr
			}
		}
		return string(marshal(t, doc))
	}
}

// A block for each of several services has a permission for each, and an expression that names
// all their APIs: each is for the one that leads to its function. An API that leads to none
// of the functions may have its routes in another configuration, and stands for more than a
// few in one note.
func TestAPermissionForEachOfSeveralAPIs(t *testing.T) {
	// n HTTP APIs, whose route asks for a token and leads to the function given by its place.
	apis := func(n int, leads ...string) []res {
		held := twoFns()
		for i := range n {
			id := fmt.Sprintf("http%d", i)
			held = append(held, exists(fmt.Sprintf("aws_apigatewayv2_api.h[%d]", i), vals{"id": id, "name": id, "protocol_type": "HTTP", "execution_arn": "arn:aws:execute-api:eu-north-1:" + account + ":" + id}))
			if i < len(leads) {
				held = append(held, inPlace(v2Integration(fmt.Sprintf("aws_apigatewayv2_integration.h[%d]", i), id, leads[i], nil), vals{"id": "int" + id}),
					inPlace(updatedRoute(v2Route(fmt.Sprintf("aws_apigatewayv2_route.h[%d]", i), id, "integrations/int"+id, nil)), vals{"id": "r-" + id}),
					inPlace(v2Stage(fmt.Sprintf("aws_apigatewayv2_stage.h[%d]", i), id, nil), vals{"id": "$default"}))
			}
		}
		return held
	}
	from := refs{"source_arn": {"aws_apigatewayv2_api.h", "each.key", "aws_api_gateway_resource.new.path", "aws_api_gateway_resource.new"}}
	lets := func(fns ...string) []res {
		out := []res{creates("aws_api_gateway_resource.new", vals{"path_part": "refunds", "rest_api_id": "0ther", "parent_id": "root0"}, vals{"id": true, "path": true}, nil)}
		for i, fn := range fns {
			out = append(out, creates(fmt.Sprintf("aws_lambda_permission.new[%d]", i), vals{"function_name": fn, "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"},
				vals{"id": true, "statement_id": true, "source_arn": true}, from))
		}
		return out
	}
	const noRoute = " call it, and no route it holds is known to lead there, so whether one that does asks for nothing is not known"
	judgeElsewhere(t, []elsewhereCase{
		{name: "each leads to its own function", prior: apis(2, ordersARN, quietFn), planned: with(apis(2, ordersARN, quietFn), lets("orders", "quiet")...)},
		{name: "one leads to none", prior: apis(2, ordersARN), planned: with(apis(2, ordersARN), lets("orders", "orders")...), note: "function orders: the plan lets the API http1" + noRoute},
		{name: "one leads to a function they are not for", prior: apis(2, ordersARN, quietFn), planned: with(apis(2, ordersARN, quietFn), lets("orders", "orders")...), note: "function orders: the plan lets the API http1" + noRoute},
		{name: "none of eight leads there", prior: apis(8), planned: with(apis(8), lets("orders")...), note: "function orders: the plan lets the API http7" + noRoute},
		{name: "none of nine leads there", prior: apis(9), planned: with(apis(9), lets("orders")...), note: "function orders: the plan lets one of 9 APIs call it, http0 among them, and no route it holds is known to lead there"},
		{name: "one of ten leads there", prior: apis(10, ordersARN), planned: with(apis(10, ordersARN), lets("orders")...), note: "function orders: the plan lets one of 9 APIs call it, http1 among them"},
		{name: "none of nine leads to a function that may do nothing", prior: apis(9), planned: with(apis(9), lets("quiet")...)},
	})

	// A permission for each of 300 functions, by the ARNs of 300 APIs, is 90,000 links when
	// each is taken for each: what is put in goes by the size of the plan.
	const many = 300
	arn := func(i int) string { return strings.Replace(ordersARN, "orders", fmt.Sprintf("orders%d", i), 1) }
	var names []string
	var fns []res
	for i := range many {
		names = append(names, fmt.Sprintf("orders%d", i))
		fns = append(fns, exists(fmt.Sprintf("aws_lambda_function.f[%d]", i), vals{"function_name": names[i], "arn": arn(i), "role": webRoleARN}))
	}
	plan := planOf(t, with(apis(many), fns...), with(with(apis(many), fns...), lets(names...)...))
	ch, err := terraform.New().ParseChange(strings.NewReader(plan), ingestion.Options{RepoSlug: "acme/infra", CommitSHA: "c0ffee", Account: account})
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, s := range ch.Supposed {
		links += len(s.Before.Edges) + len(s.After.Edges)
	}
	if want := 4 * many; links == 0 || links > want {
		t.Errorf("%d functions and %d APIs: %d links supposed, want no more than %d", many, many, links, want)
	}
}

// updatedRoute is a route that asks for a token.
func updatedRoute(r res) res {
	r.values = with0(r.values, vals{"authorization_type": "JWT"})
	return r
}

// The Region is part of the ARN of a function the plan creates, by which its API calls it, and
// a plan does not always say it: the provider takes it from a variable, or from its
// environment.
func TestANewAPIOfARegionThePlanDoesNotSay(t *testing.T) {
	role := with([]res{}, creates("aws_iam_role.web", vals{"name": "web", "path": "/", "assume_role_policy": lambdaTrust}, vals{"id": true, "arn": true}, nil),
		creates("aws_iam_role_policy_attachment.admin", vals{"policy_arn": adminARN, "role": "web"}, vals{"id": true}, nil),
		creates("aws_lambda_function.orders", vals{"function_name": "orders"}, vals{"id": true, "arn": true, "invoke_arn": true, "qualified_arn": true, "role": true}, refs{"role": refTo("aws_iam_role.web", "arn")}))
	invoke := refTo("aws_lambda_function.orders", "invoke_arn")
	http, rest := refs{"api_id": refTo("aws_apigatewayv2_api.http", "id")}, refs{"rest_api_id": refTo("aws_api_gateway_rest_api.api", "id")}
	root := refs{"rest_api_id": rest["rest_api_id"], "resource_id": refTo("aws_api_gateway_rest_api.api", "root_resource_id")}
	apis := map[string][]res{
		viaHTTP: with(role, creates("aws_apigatewayv2_api.http", vals{"name": "orders-http", "protocol_type": "HTTP"}, vals{"id": true}, nil), v2Stage("aws_apigatewayv2_stage.default", nil, http),
			v2Integration("aws_apigatewayv2_integration.i", nil, nil, refs{"api_id": http["api_id"], "integration_uri": invoke}),
			v2Route("aws_apigatewayv2_route.r", nil, nil, refs{"api_id": http["api_id"], "target": refTo("aws_apigatewayv2_integration.i", "id")})),
		viaREST: with(role, creates("aws_api_gateway_rest_api.api", vals{"name": "orders-rest", "endpoint_configuration": []any{vals{"types": []any{"REGIONAL"}}}}, vals{"id": true, "root_resource_id": true}, nil),
			restStage("aws_api_gateway_stage.prod", nil, rest), method("aws_api_gateway_method.m", nil, nil, "NONE", root),
			integration("aws_api_gateway_integration.g", nil, nil, nil, refs{"rest_api_id": root["rest_api_id"], "resource_id": root["resource_id"], "uri": invoke})),
	}
	for how, region := range map[string]map[string]any{
		"written":                    {"region": map[string]any{"constant_value": "eu-north-1"}},
		"a variable":                 {"region": map[string]any{"references": []any{"var.region"}}},
		"a variable without a value": {"region": map[string]any{"references": []any{"var.unset"}}},
		"not said":                   {},
	} {
		for route, planned := range apis {
			plan := edited(t, planOf(t, nil, planned), func(doc map[string]any) {
				doc["configuration"].(map[string]any)["provider_config"] = map[string]any{"aws": map[string]any{"expressions": region}}
				doc["variables"] = map[string]any{"region": map[string]any{"value": "eu-north-1"}}
			})
			if r := verdict(t, plan); !has(routes(r), route) {
				t.Errorf("the provider's Region %s: routes %v, incomplete %q: want %q", how, routes(r), r.Incomplete, route)
			}
		}
	}
}

// A route goes with the integration it led to: what is changed of one the plan leaves behind
// is asked about where another route may lead to it still.
func TestAnIntegrationLosesItsRoute(t *testing.T) {
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	to := inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", quietFn, nil), vals{"id": "int1"})
	on := inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1"})
	moved := func(l []res) []res {
		return updated(l, "aws_apigatewayv2_integration.i", vals{"integration_uri": ordersARN})
	}
	held := with(twoFns(), httpAPIRes(nil), stage, to)
	judgeElsewhere(t, []elsewhereCase{
		{name: "led elsewhere, with its route held", prior: with(held, on), planned: moved(with(held, on)), route: viaHTTP},
		{name: "led elsewhere, its route held by another configuration", prior: held, planned: moved(held), note: "API http1: the plan holds its integration int1 and no route to it"},
		{name: "led elsewhere, its route taken away", prior: with(held, on), planned: moved(held)},
	})
}

// A private integration through Cloud Map leads to the services that register there: those
// of the plan, and others it does not know of.
func TestAnIntegrationThroughCloudMapLeadsToTheServicesRegistered(t *testing.T) {
	const discovery = "arn:aws:servicediscovery:eu-north-1:" + account + ":service/srv-1"
	const route = "introduced: orders-http -> api -> task -> account-admin (effective)"
	registry := exists("aws_service_discovery_service.api", vals{"id": "srv-1", "arn": discovery, "name": "api"})
	link := inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", discovery, nil), vals{"id": "int1", "integration_type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "vpclink-1"})
	stage := inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"})
	open := v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil)
	behind := func(registries ...any) []res { // api, on the private network, whose tasks hold task
		return with(having(having(apiRuns(appTask+":7", "task"), "aws_security_group.web", vals{"ingress": []any{ingress(22, "10.0.0.0/8")}}), "aws_ecs_service.s", vals{"service_registries": registries}), registry, link, stage, httpAPIRes(nil))
	}
	unsettled := func(attr string, what any) []res {
		l := updated(behind(), "aws_ecs_service.s", nil)
		for i := range l {
			if l[i].addr == "aws_ecs_service.s" {
				delete(l[i].values, attr)
				if _, inside := what.([]any); inside {
					l[i].values[attr] = []any{vals{}}
				}
				l[i].unknown, l[i].refs = vals{attr: what}, refs{attr: {"var.registry"}}
			}
		}
		return l
	}
	in := vals{"registry_arn": discovery}
	opened := inPlace(open, vals{"id": "r-1"})
	holds := adminAttach("aws_iam_role_policy_attachment.task", "task")
	judgeElsewhere(t, []elsewhereCase{
		{name: "a new route to a service that holds the account", prior: with(behind(in), holds), planned: with(behind(in), holds, open), route: route},
		{name: "a new route to one that holds nothing", prior: behind(in), planned: with(behind(in), open)},
		{name: "more given to the role of the service", prior: with(behind(in), opened), planned: attached(with(behind(in), opened), "task", adminARN), route: route},
		{name: "a service that registers there", prior: with(behind(), holds, opened), planned: updated(with(behind(), holds, opened), "aws_ecs_service.s", vals{"service_registries": []any{in}}), route: route},
		{name: "a new route, and what the service registers in is known after apply", prior: behind(), planned: with(unsettled("service_registries", true), open), after: "aws_ecs_service.s: the Cloud Map services it registers in are known only after apply"},
		{name: "a new route, and one it registers in is known after apply", prior: behind(), planned: with(unsettled("service_registries", []any{vals{"registry_arn": true}}), open), after: "aws_ecs_service.s: a Cloud Map service it registers in is known only after apply"},
		{name: "a new route, and nothing registers there", prior: behind(), planned: with(behind(), open), note: "leads to the Cloud Map service srv-1, in which no ECS service that is read registers"},
		{name: "a new route over the internet", prior: having(behind(), "aws_apigatewayv2_integration.i", vals{"connection_type": "INTERNET", "integration_uri": "https://status.example.com"}),
			planned: with(having(behind(), "aws_apigatewayv2_integration.i", vals{"connection_type": "INTERNET", "integration_uri": "https://status.example.com"}), open)},
	})

	// In the account, those that register there are the network feed's.
	bare := []res{httpAPIRes(nil), stage, link}
	feeds := func(registries []any, registered map[string]any) map[string][]byte {
		return map[string][]byte{"cloudnet": marshal(t, map[string]any{"security_groups": []any{}, "instances": []any{}, "ecs_services": []any{map[string]any{"serviceArn": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api", "serviceName": "api",
			"clusterArn": "arn:aws:ecs:eu-north-1:" + account + ":cluster/main", "taskRoleArn": iamARN + "role/task", "serviceRegistries": registries}}}),
			"apigateway": marshal(t, map[string]any{"account": account, "region": "eu-north-1", "registered": registered, "http_apis": []any{map[string]any{"apiId": "http1", "name": "orders-http", "protocolType": "HTTP", "stages": []any{"$default"}, "autoDeploy": []any{"$default"},
				"routes": []any{}, "integrations": []any{map[string]any{"integrationId": "int1", "integrationType": "HTTP_PROXY", "connectionType": "VPC_LINK", "integrationUri": discovery}}}}})}
	}
	task := []res{roleRes("aws_iam_role.task", "task", trusting("ecs-tasks")), holds}
	for name, c := range map[string]struct {
		registries  []any
		registered  map[string]any
		route, note string
	}{
		"a service of the account registers there":                             {[]any{discovery}, map[string]any{discovery: []any{"arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}}, route, ""},
		"a service of the account registers there, whose network was not read": {nil, map[string]any{discovery: []any{"arn:aws:ecs:eu-north-1:" + account + ":service/main/api"}}, "", "leads to the Cloud Map service srv-1, in which no ECS service that is read registers"},
		"none does": {nil, nil, "", "leads to the Cloud Map service srv-1, in which no ECS service that is read registers"},
	} {
		read := feeds(c.registries, c.registered)
		if c.registered != nil && c.registries == nil {
			delete(read, "cloudnet")
		}
		r := verdictFeeds(t, planOf(t, with(bare, task...), with(with(bare, task...), open)), read, true)
		if c.route != "" && !has(routes(r), c.route) || c.route == "" && len(r.Blocking) != 0 || !strings.Contains(r.Incomplete, c.note) || c.note == "" && r.Incomplete != "" {
			t.Errorf("read live, %s: routes %v, incomplete %q: want %q, %q", name, routes(r), r.Incomplete, c.route, c.note)
		}
	}
}

// A private integration leads to a load balancer of the account, and on to what that leads to.
func TestAnIntegrationLeadsToALoadBalancerOfTheAccount(t *testing.T) {
	const inner = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":loadbalancer/app/inner/0abc"
	link := inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", strings.Replace(inner, "loadbalancer", "listener", 1)+"/0def", nil), vals{"id": "int1", "integration_type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "vpclink-1"})
	api := with(adminRole(), httpAPIRes(nil), inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"}), link)
	for target, route := range map[string]string{"i-0live": "introduced: orders-http -> inner -> web-1 -> web -> account-admin (effective)", "": ""} {
		m := sharedWebMap([]any{perm(8080, "10.0.0.0/8")}, true)
		targets := []any{}
		if target != "" {
			targets = append(targets, map[string]any{"Id": target, "Port": 8080})
		}
		m["load_balancers"] = []any{map[string]any{"LoadBalancerArn": inner, "LoadBalancerName": "inner", "Type": "application", "Scheme": "internal", "SecurityGroups": []any{"sg-0live"},
			"AvailabilityZones": []any{map[string]any{"SubnetId": "subnet-0live"}}, "Listeners": []any{map[string]any{"Protocol": "HTTP", "Port": 80}},
			"TargetGroups": []any{map[string]any{"TargetGroupArn": tgARN0, "TargetType": "instance", "Protocol": "HTTP", "Port": 8080, "Targets": targets}}}}
		r := verdictLive(t, planOf(t, api, with(api, v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil))), marshal(t, m))
		if route != "" && !has(routes(r), route) || route == "" && len(r.Blocking) != 0 || r.Incomplete != "" {
			t.Errorf("a load balancer that leads to %q: routes %v, incomplete %q: want %q", target, routes(r), r.Incomplete, route)
		}
	}
}

// A service in bridge or host mode has no network of its own: its tasks are on the instances
// they run on, and the load balancer it registers with leads there.
func TestAServiceOnItsInstancesNetworkIsBehindItsLoadBalancer(t *testing.T) {
	const route = "introduced: edge -> api -> web -> account-admin (effective)"
	def := exists("aws_ecs_task_definition.app", vals{"family": "app", "revision": 3, "arn": appTask + ":3", "id": "app", "task_role_arn": webRoleARN, "network_mode": "bridge"})
	front := with(lbEdge(), tgKnown(0), inPlace(listenerTo("aws_lb_listener.l", 80, tgARN0, nil), vals{"id": "listener-1", "arn": "listener-1"}), def)
	bridge := func(tg any) res {
		r := service("aws_ecs_service.s", "api", appTask+":3", tg, false, nil)
		r.values["network_configuration"] = []any{}
		return r
	}
	there := func(tg any) res {
		return inPlace(bridge(tg), vals{"id": "arn:aws:ecs:eu-north-1:" + account + ":service/main/api"})
	}
	notAdmin := func(l []res) []res { return without(l, "aws_iam_role_policy_attachment.admin") }
	judgeElsewhere(t, []elsewhereCase{
		{name: "a new one", prior: front, planned: with(front, bridge(tgARN0)), route: route},
		{name: "more given to its role", prior: notAdmin(with(front, there(tgARN0))), planned: with(notAdmin(with(front, there(tgARN0))), adminAttached), route: route},
		{name: "in a target group held elsewhere", prior: without(front, "aws_lb_target_group.tg[0]", "aws_lb_listener.l"), planned: with(without(front, "aws_lb_target_group.tg[0]", "aws_lb_listener.l"), bridge(tgARN0)),
			note: "target group " + tgARN0 + " gains target ECS service api"},
		{name: "a new one nothing leads to", prior: front, planned: with(front, bridge(nil))},
	})
}

// Two networks may use the same addresses: a target named by its address is the instance that
// has it in the network of its target group, and no other.
func TestATargetIsFoundInItsOwnNetwork(t *testing.T) {
	placed := func(vpc string) []res { // edge, whose target group is in vpc, and web-1 in vpc-0a1
		l := having(lbEdge(), "aws_subnet.web", vals{"vpc_id": "vpc-0a1", "cidr_block": "10.0.1.0/24"})
		tg := ipTG(tgKnown(0))
		return with(l, inPlace(tg, vals{"vpc_id": vpc}), exists("aws_lb_target_group_attachment.web", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": "10.0.1.10", "port": 8080}))
	}
	listens := listenerTo("aws_lb_listener.l", 80, tgARN0, nil)
	same := exists("aws_subnet.other", vals{"id": "subnet-0other", "vpc_id": "vpc-0other", "cidr_block": "10.0.1.0/24"})
	inOther := exists("aws_network_interface.second", vals{"id": "eni-0second", "subnet_id": "subnet-0other", "private_ip": "10.0.1.10", "private_ips": []any{"10.0.1.10"}, "security_groups": []any{"sg-0a1"}})
	plugged := exists("aws_network_interface_attachment.second", vals{"id": "eni-attach-1", "instance_id": "i-0a1", "network_interface_id": "eni-0second", "device_index": 1})
	taken := creates("aws_default_vpc.d", nil, vals{"id": true, "arn": true, "default_security_group_id": true, "default_route_table_id": true, "default_network_acl_id": true}, nil)
	inTaken := ipTG(tgCreated(0))
	inTaken.unknown["vpc_id"], inTaken.refs = true, refs{"vpc_id": refTo("aws_default_vpc.d", "id")}
	registered := creates("aws_lb_target_group_attachment.web", vals{"target_id": "10.0.1.10", "port": 8080}, vals{"id": true, "target_group_arn": true}, refs{"target_group_arn": refTo("aws_lb_target_group.tg[0]", "arn")})
	forwards := listenerTo("aws_lb_listener.l", 80, nil, refs{"default_action": refTo("aws_lb_target_group.tg[0]", "arn")})
	inside := creates("aws_subnet.new", vals{"cidr_block": "10.0.1.0/24"}, vals{"id": true, "vpc_id": true}, refs{"vpc_id": refTo("aws_default_vpc.d", "id")})
	launched := newWeb(vals{"private_ip": "10.0.1.10"})
	delete(launched.values, "subnet_id")
	delete(launched.unknown, "private_ip")
	launched.unknown["subnet_id"], launched.refs = true, refs{"subnet_id": refTo("aws_subnet.new", "id")}
	node := having(placed("vpc-0a1"), "aws_instance.web", vals{"private_ip": "10.0.1.99", "secondary_private_ips": []any{"10.0.1.10"}, "tags": vals{"Name": "web-1", "kubernetes.io/cluster/main": "owned"}})
	const route = "introduced: edge -> web-1 -> web -> account-admin (effective)"
	judgeElsewhere(t, []elsewhereCase{
		{name: "in its network", prior: placed("vpc-0a1"), planned: with(placed("vpc-0a1"), listens), route: route},
		{name: "in another that has the same addresses", prior: with(placed("vpc-0other"), same), planned: with(placed("vpc-0other"), same, listens), note: "load balancer edge: it leads to the address 10.0.1.10, which no instance the plan describes has"},
		{name: "in another, where it has an interface too", prior: with(placed("vpc-0other"), same, inOther, plugged), planned: with(placed("vpc-0other"), same, inOther, plugged, listens), route: route},
		{name: "in the default one, which the plan takes on", prior: without(placed("vpc-0a1"), "aws_lb_target_group.tg[0]", "aws_lb_target_group_attachment.web"), planned: with(without(placed("vpc-0a1"), "aws_lb_target_group.tg[0]", "aws_lb_target_group_attachment.web"), taken, inTaken, registered, forwards), route: route},
		{name: "of a pod on an instance of a cluster", prior: node, planned: with(node, listens), note: "load balancer edge: it leads to the address 10.0.1.10, which no instance the plan describes has"},
		{name: "in the default one, which the subnet is in from now on", prior: without(placed("vpc-0a1"), "aws_instance.web"), planned: with(without(placed("vpc-0a1"), "aws_instance.web"), taken, inside, launched, listens), route: route},
		{name: "in another that may reach it", prior: placed("vpc-0other"), planned: with(placed("vpc-0other"), listens), route: route},
	})
}

// A configuration often holds one listener rule of a load balancer that others share. A way
// in to it leads to what they put behind it too.
func TestASharedLoadBalancerLeadsToMoreThanThePlanHolds(t *testing.T) {
	const innerLB = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":loadbalancer/app/inner/0abc"
	const inner = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":listener/app/inner/0abc/0def"
	quiet := with(without(closedWeb(false), "aws_iam_role_policy_attachment.admin"), tgKnown(0), exists("aws_lb_target_group_attachment.web", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": "i-0a1", "port": 8080}),
		exists("aws_lb_listener_rule.app", vals{"id": "rule-1", "arn": "rule-1", "listener_arn": inner, "priority": 10, "action": []any{vals{"type": "forward", "target_group_arn": tgARN0}}}))
	api := with(quiet, httpAPIRes(nil), inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"}))
	link := v2Integration("aws_apigatewayv2_integration.i", "http1", inner, nil)
	link.values["integration_type"], link.values["connection_type"], link.values["connection_id"] = "HTTP_PROXY", "VPC_LINK", "vpclink-1"
	routed := v2Route("aws_apigatewayv2_route.r", "http1", nil, refs{"target": refTo("aws_apigatewayv2_integration.i", "id")})
	const opened = "load balancer inner: the plan opens a way in to it, and what other configurations put behind it"
	own := exists("aws_lb.inner", vals{"id": innerLB, "arn": innerLB, "name": "inner", "internal": true, "load_balancer_type": "application", "security_groups": []any{"sg-0a1"}, "subnets": []any{"subnet-0a1"}})
	judgeElsewhere(t, []elsewhereCase{
		{name: "through an API", prior: api, planned: with(api, link, routed), note: opened},
		{name: "through an API, to one whose load balancer the plan holds too", prior: with(api, own), planned: with(api, own, link, routed), note: opened},
		{name: "another rule on it", prior: quiet, planned: with(quiet, creates("aws_lb_listener_rule.more", vals{"listener_arn": inner, "priority": 20, "action": []any{vals{"type": "forward", "target_group_arn": tgARN0}}}, vals{"id": true, "arn": true}, nil))},
	})
}

// More given to a role reaches what a load balancer or an API of the plan leads to and
// another configuration defines, whose role that may be.
func TestMoreGivenToARoleOfWhatIsBehind(t *testing.T) {
	const outsideFn = "arn:aws:lambda:eu-north-1:" + account + ":function:billing"
	jobs := without(ordersFn(), "aws_lambda_function.orders", "aws_iam_role_policy_attachment.admin")
	jobs = having(jobs, "aws_iam_role.web", vals{"assume_role_policy": lambdaTrust})
	fnTG := exists("aws_lb_target_group.tg[0]", vals{"arn": tgARN0, "id": tgARN0, "name": "tg-0", "target_type": "lambda"})
	listening := inPlace(listenerTo("aws_lb_listener.l", 80, tgARN0, nil), vals{"id": "listener-1", "arn": "listener-1"})
	edge := without(lbEdge(), "aws_iam_role.web", "aws_iam_role_policy_attachment.admin", "aws_instance.web", "aws_iam_instance_profile.web")
	registered := func(id string) res {
		return exists("aws_lb_target_group_attachment.t", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": id})
	}
	served := with(jobs, httpAPIRes(nil), inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"}), inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", outsideFn, nil), vals{"id": "int1"}),
		inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1"}))
	ec2s := without(edge, "x")
	ec2s = with(ec2s, roleRes("aws_iam_role.web", "web", ec2Trust), tgKnown(0), listening, registered("i-0other"))
	fns := with(with(edge, jobs...), fnTG, listening, registered(outsideFn))
	// orders, whose role the plan changes, and what a data source read of it before.
	rolesOf := func(role string) []res {
		return with(having(twoFns(), "aws_lambda_function.orders", vals{"role": iamARN + "role/" + role}), httpAPIRes(nil), inPlace(v2Stage("aws_apigatewayv2_stage.default", "http1", nil), vals{"id": "$default"}))
	}
	stays := func(role string) []res {
		return []res{exists("data.aws_lambda_function.orders", vals{"id": "orders", "function_name": "orders", "arn": ordersARN, "role": iamARN + "role/" + role}), inPlace(v2Integration("aws_apigatewayv2_integration.i", "http1", ordersARN, nil), vals{"id": "int1"}),
			inPlace(v2Route("aws_apigatewayv2_route.r", "http1", "integrations/int1", nil), vals{"id": "r-1"})}
	}
	known := with(fns, exists("data.aws_lambda_function.billing", vals{"id": "billing", "function_name": "billing", "arn": outsideFn, "role": webRoleARN}))
	closed := with(having(served, "aws_iam_role.web", vals{"assume_role_policy": ec2Trust}), without(closedWeb(false), "aws_iam_role.web")...)
	const gains = "role web is given more by the plan, and nothing the plan describes holds it"
	judgeElsewhere(t, []elsewhereCase{
		{name: "a function behind a load balancer", prior: fns, planned: with(fns, adminAttached), note: "load balancer edge: it leads to the function billing, which is outside the plan"},
		{name: "and the role is named", prior: fns, planned: with(fns, adminAttached), note: gains},
		{name: "a function behind a load balancer, which a data source reads", prior: known, planned: with(known, adminAttached), route: "introduced: edge -> billing -> web -> account-admin (effective)"},
		{name: "an instance behind a load balancer", prior: ec2s, planned: with(ec2s, adminAttached), note: "load balancer edge: it leads to the instance i-0other, which is outside the plan"},
		{name: "a function behind an API", prior: served, planned: with(served, adminAttached), note: "it leads to the function billing, which is outside the plan"},
		{name: "a function behind an API, which the plan gives another role and a data source reads", prior: with(rolesOf("quiet"), stays("quiet")...), planned: with(rolesOf("web"), stays("quiet")...), route: viaHTTP},
		{name: "a function, and a role of instances, that a closed one holds", prior: closed, planned: with(closed, adminAttached)},
	})
}

// What names a role or a function the plan destroys leads nowhere: that is no thing defined
// elsewhere.
func TestWhatNamesSomethingThePlanDestroys(t *testing.T) {
	trusts := func(arn string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + arn + `"},"Action":"sts:AssumeRole"}]}`
	}
	ci := roleRes("aws_iam_role.ci", "ci", ec2Trust)
	boss := with(openWeb(false), roleRes("aws_iam_role.boss", "boss", trusts(iamARN+"role/ci")))
	bucket := with(openWeb(false), pii("acme-exports"))
	fnTG := exists("aws_lb_target_group.tg[0]", vals{"arn": tgARN0, "id": tgARN0, "name": "tg-0", "target_type": "lambda"})
	front := with(lbEdge(), fnTG, exists("aws_lb_target_group_attachment.t", vals{"id": "tga-1", "target_group_arn": tgARN0, "target_id": ordersARN}))
	listens := listenerTo("aws_lb_listener.l", 80, tgARN0, nil)
	judgeElsewhere(t, []elsewhereCase{
		{name: "a trust policy, of a role given everything", prior: with(boss, ci), planned: attached(boss, "boss", adminARN)},
		{name: "the same, of a role held elsewhere", prior: boss, planned: attached(boss, "boss", adminARN), note: "it trusts role/ci, which is defined outside the plan"},
		{name: "a bucket policy the plan writes", prior: with(bucket, ci), planned: with(bucket, readable("acme-exports", iamARN+"role/ci"))},
		{name: "the same, for a role held elsewhere", prior: bucket, planned: with(bucket, readable("acme-exports", iamARN+"role/ci")), note: "role ci is let into the bucket acme-exports"},
		{name: "a target group a new listener forwards to, of a function held elsewhere", prior: front, planned: with(front, listens), note: "load balancer edge: it leads to the function orders, which is outside the plan"},
	})
}

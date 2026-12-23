package apigateway

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const (
	acct = "123456789012"
	fn   = "arn:aws:lambda:eu-west-1:" + acct + ":function:"
	inv  = "arn:aws:apigateway:eu-west-1:lambda:path/2015-03-31/functions/" + fn
)

// An API is an entry point when it is deployed, not private, lets everyone in, and has a
// route that asks for nothing; only those routes lead anywhere.
func TestAnAPIRouteWithoutCredentialsIsAnEntryPoint(t *testing.T) {
	method := func(verb, path, auth string, key bool, target string) string {
		k := "false"
		if key {
			k = "true"
		}
		return `{"path":"` + path + `","httpMethod":"` + verb + `","authorizationType":"` + auth + `","apiKeyRequired":` + k +
			`,"integrationType":"AWS_PROXY","integrationUri":"` + inv + target + `/invocations"}`
	}
	rest := func(id, types, stages, policy string, methods ...string) string {
		s := `{"id":"` + id + `","name":"` + id + `","endpointTypes":[` + types + `],"stages":[` + stages + `],"methods":[` + strings.Join(methods, ",") + `]`
		if policy != "" {
			s += `,"policy":` + policy
		}
		return s + `}`
	}
	allowAll := `{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke","Resource":"*"}`
	// As GetRestApis hands it back: a string whose quotes and slashes are escaped.
	officeOnly := `"{\\\"Version\\\":\\\"2012-10-17\\\",\\\"Statement\\\":[{\\\"Effect\\\":\\\"Allow\\\",\\\"Principal\\\":\\\"*\\\",\\\"Action\\\":\\\"execute-api:Invoke\\\",\\\"Resource\\\":\\\"arn:aws:execute-api:eu-west-1:` + acct + `:office\\\/*\\\"},{\\\"Effect\\\":\\\"Deny\\\",\\\"Principal\\\":\\\"*\\\",\\\"Action\\\":\\\"execute-api:Invoke\\\",\\\"Resource\\\":\\\"arn:aws:execute-api:eu-west-1:` + acct + `:office\\\/*\\\",\\\"Condition\\\":{\\\"NotIpAddress\\\":{\\\"aws:SourceIp\\\":\\\"203.0.113.0\\\/24\\\"}}}]}"`
	partner := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999999999999:root"},"Action":"execute-api:Invoke","Resource":"*"}]}`
	bundle := `{"account":"` + acct + `","region":"eu-west-1","rest_apis":[` + strings.Join([]string{
		rest("orders", `"REGIONAL"`, `"prod"`, "",
			method("GET", "/orders", "NONE", false, "orders:live"),
			method("POST", "/orders", "AWS_IAM", false, "orders-write"),
			method("GET", "/admin", "NONE", true, "admin")),
		rest("internal", `"PRIVATE"`, `"prod"`, "", method("GET", "/", "NONE", false, "internal")),
		rest("draft", `"REGIONAL"`, ``, "", method("GET", "/", "NONE", false, "draft")),
		rest("office", `"REGIONAL"`, `"prod"`, officeOnly, method("GET", "/", "NONE", false, "office")),
		rest("partner", `"REGIONAL"`, `"prod"`, partner, method("GET", "/", "NONE", false, "partner")),
		rest("published", `"EDGE"`, `"prod"`, `{"Statement":[`+allowAll+`]}`, method("GET", "/", "NONE", false, "published")),
		rest("authorized", `"REGIONAL"`, `"prod"`, "", method("GET", "/", "CUSTOM", false, "authorized"), method("PUT", "/", "COGNITO_USER_POOLS", false, "authorized")),
	}, ",") + `],"http_apis":[
	  {"apiId":"shop","name":"shop","protocolType":"HTTP","stages":["$default"],
	   "routes":[{"routeKey":"GET /items","authorizationType":"NONE","target":"integrations/i1"},
	             {"routeKey":"POST /items","authorizationType":"JWT","target":"integrations/i2"},
	             {"routeKey":"$default","authorizationType":"NONE","target":"integrations/i3"}],
	   "integrations":[{"integrationId":"i1","integrationType":"AWS_PROXY","integrationUri":"` + fn + `items"},
	                   {"integrationId":"i2","integrationType":"AWS_PROXY","integrationUri":"` + fn + `items-write"},
	                   {"integrationId":"i3","integrationType":"HTTP_PROXY","connectionType":"VPC_LINK",
	                    "integrationUri":"arn:aws:elasticloadbalancing:eu-west-1:` + acct + `:listener/app/internal-web/50dc6c49/4b9e1c2d"}]},
	  {"apiId":"later","name":"later","protocolType":"HTTP","stages":[],
	   "routes":[{"routeKey":"GET /","authorizationType":"NONE","target":"integrations/i9"}],
	   "integrations":[{"integrationId":"i9","integrationType":"AWS_PROXY","integrationUri":"` + fn + `later"}]}
	]}`
	events, err := New().Parse(strings.NewReader(bundle), ingestion.Options{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	apis := map[string]ontology.Node{}
	for _, n := range events[0].Nodes {
		if n.Label == ontology.LabelAPI {
			apis[n.Name] = n
		}
	}
	for name, want := range map[string]string{
		"orders": "GET /orders", "shop": "$default, GET /items", "published": "GET /",
		"internal": "", "draft": "", "office": "", "partner": "", "authorized": "", "later": "",
	} {
		n, ok := apis[name]
		if !ok {
			t.Fatalf("API %s not drawn", name)
		}
		v, written := n.Properties[ontology.PropNetworkExposed]
		if !written || v != (want != "") || n.Properties["open_routes"] != want {
			t.Errorf("%s: exposed=%v (written=%v) open=%q, want %q (%v)", name, v, written, n.Properties["open_routes"], want, n.Properties["exposure"])
		}
	}
	if want := ingestion.RegionalID(ontology.LabelAPI, acct, "eu-west-1", "orders"); apis["orders"].ID != want {
		t.Errorf("an API is keyed by account, Region and id: got %s", apis["orders"].ID)
	}
	edges := map[string]string{}
	for _, e := range events[0].Edges {
		edges[e.From+">"+e.To] = e.Properties["routes"].(string)
	}
	fnID := func(name string) string { return ontology.NewID(ontology.LabelFunction, fn+name) }
	for _, want := range []struct{ from, to, routes string }{
		{apis["orders"].ID, fnID("orders"), "GET /orders"}, // the alias falls away: one function
		{apis["shop"].ID, fnID("items"), "GET /items"},
		{apis["shop"].ID, ingestion.RegionalID(ontology.LabelLoadBalancer, acct, "eu-west-1", "internal-web"), "$default"},
		{apis["published"].ID, fnID("published"), "GET /"},
	} {
		if got, ok := edges[want.from+">"+want.to]; !ok || got != want.routes {
			t.Errorf("missing route %s -> %s on %q (got %q, present=%v)", want.from, want.to, want.routes, got, ok)
		}
	}
	if len(edges) != 4 {
		t.Errorf("edges = %v: only open routes of open APIs lead anywhere", edges)
	}
	// Two routes to one function are one way to it.
	if got := leadsTo(t, `{"account":"`+acct+`","region":"eu-west-1","http_apis":[{"apiId":"two","name":"two","protocolType":"HTTP","stages":["$default"],
	  "routes":[{"routeKey":"GET /a","authorizationType":"NONE","target":"integrations/i"},{"routeKey":"GET /b","authorizationType":"NONE","target":"integrations/i"}],
	  "integrations":[{"integrationId":"i","integrationType":"AWS_PROXY","integrationUri":"`+fn+`orders"}]}]}`); !slices.Equal(got, []string{"orders"}) {
		t.Errorf("two routes to one function lead to %q", got)
	}
}

// An integration may name what it calls by a variable of the stage that serves it: the API
// leads to what each stage names, and to nothing where no stage does. A variable that names a
// version or an alias leaves the function known.
func TestAnIntegrationNamesItsFunctionByAStageVariable(t *testing.T) {
	const named = fn + "${stageVariables.fn}"
	stages := func(byStage map[string]string) map[string]map[string]string {
		out := map[string]map[string]string{}
		for stage, value := range byStage {
			out[stage] = map[string]string{"fn": value}
		}
		return out
	}
	for _, c := range []struct {
		name, uri string
		stages    map[string]map[string]string
		in        []string
		leads     []string // to the functions, by name
	}{
		{"no variable", fn + "orders", stages(map[string]string{"prod": "x"}), []string{fn + "orders"}, []string{"orders"}},
		{"one stage", named, stages(map[string]string{"prod": "orders"}), []string{fn + "orders"}, []string{"orders"}},
		{"two stages, one function each", named, stages(map[string]string{"prod": "orders", "dev": "orders-dev"}), []string{fn + "orders-dev", fn + "orders"}, []string{"orders-dev", "orders"}},
		{"two stages, one function", named, stages(map[string]string{"prod": "orders", "dev": "orders"}), []string{fn + "orders"}, []string{"orders"}},
		{"a stage that does not give it", named, stages(map[string]string{"prod": "orders", "dev": ""}), []string{named, fn + "orders"}, []string{"orders"}},
		{"no stage gives it", named, nil, []string{named}, nil},
		{"a part of the name", fn + "orders-${stageVariables.fn}", stages(map[string]string{"prod": "live"}), []string{fn + "orders-live"}, []string{"orders-live"}},
		{"a part of the name no stage gives", fn + "orders-${stageVariables.fn}", nil, []string{fn + "orders-${stageVariables.fn}"}, nil},
		{"the alias, which no stage gives", fn + "orders:${stageVariables.fn}", nil, []string{fn + "orders:${stageVariables.fn}"}, []string{"orders"}},
		{"the alias, another in each stage", fn + "orders:${stageVariables.fn}", stages(map[string]string{"prod": "live", "dev": "beta"}), []string{fn + "orders:beta", fn + "orders:live"}, []string{"orders"}},
		{"the whole ARN", "${stageVariables.fn}", stages(map[string]string{"prod": fn + "orders"}), []string{fn + "orders"}, []string{"orders"}},
		{"in the path of a REST API", inv + "${stageVariables.fn}/invocations", stages(map[string]string{"prod": "orders"}), []string{inv + "orders/invocations"}, []string{"orders"}},
	} {
		if got := InStages(c.uri, c.stages); !slices.Equal(got, c.in) {
			t.Errorf("%s: calls %q, want %q", c.name, got, c.in)
		}
		if got := Unnamed(c.uri) && len(c.stages) == 0; got != (len(c.stages) == 0 && c.leads == nil) {
			t.Errorf("%s: unnamed %v", c.name, got)
		}
		vars, err := json.Marshal(c.stages)
		if err != nil {
			t.Fatal(err)
		}
		uri, err := json.Marshal(c.uri)
		if err != nil {
			t.Fatal(err)
		}
		if got := leadsTo(t, `{"account":"`+acct+`","region":"eu-west-1","rest_apis":[{"id":"r","name":"r","endpointTypes":["REGIONAL"],"stages":["prod"],"stageVariables":`+string(vars)+`,
		  "methods":[{"path":"/","httpMethod":"GET","authorizationType":"NONE","integrationType":"AWS_PROXY","integrationUri":`+string(uri)+`}]}]}`); !slices.Equal(got, c.leads) {
			t.Errorf("%s: a REST API leads to %q, want %q", c.name, got, c.leads)
		}
		if got := leadsTo(t, `{"account":"`+acct+`","region":"eu-west-1","http_apis":[{"apiId":"h","name":"h","protocolType":"HTTP","stages":["prod"],"stageVariables":`+string(vars)+`,
		  "routes":[{"routeKey":"$default","authorizationType":"NONE","target":"integrations/i"}],
		  "integrations":[{"integrationId":"i","integrationType":"AWS_PROXY","integrationUri":`+string(uri)+`}]}]}`); !slices.Equal(got, c.leads) {
			t.Errorf("%s: an HTTP API leads to %q, want %q", c.name, got, c.leads)
		}
	}
	if got := StageVariables("${stageVariables.host}/${stageVariables.path}"); !slices.Equal(got, []string{"host", "path"}) {
		t.Errorf("the variables a URI names = %q", got)
	}
}

// A private integration leads to the ECS services registered in the Cloud Map service it
// names, whatever it asks of them; to none where the feed says of none.
func TestAPrivateIntegrationLeadsToTheServicesOfCloudMap(t *testing.T) {
	const discovery = "arn:aws:servicediscovery:eu-west-1:" + acct + ":service/srv-"
	const ecs = "arn:aws:ecs:eu-west-1:" + acct + ":service/prod/"
	for _, c := range []struct {
		name, uri, connection, registered string
		leads                             []string
	}{
		{"registered", discovery + "1", "VPC_LINK", `{"` + discovery + `1":["` + ecs + `api","` + ecs + `worker"]}`, []string{"api", "worker"}},
		{"registered, asked by a parameter", discovery + "1?stage=prod", "VPC_LINK", `{"` + discovery + `1":["` + ecs + `api"]}`, []string{"api"}},
		{"registered in another", discovery + "1", "VPC_LINK", `{"` + discovery + `2":["` + ecs + `api"]}`, nil},
		{"none said", discovery + "1", "VPC_LINK", `null`, nil},
		{"over the internet", discovery + "1", "INTERNET", `{"` + discovery + `1":["` + ecs + `api"]}`, nil},
	} {
		if got := leadsTo(t, `{"account":"`+acct+`","region":"eu-west-1","registered":`+c.registered+`,"http_apis":[{"apiId":"h","name":"h","protocolType":"HTTP","stages":["$default"],
		  "routes":[{"routeKey":"$default","authorizationType":"NONE","target":"integrations/i"}],
		  "integrations":[{"integrationId":"i","integrationType":"HTTP_PROXY","connectionType":"`+c.connection+`","integrationUri":"`+c.uri+`"}]}]}`); !slices.Equal(got, c.leads) {
			t.Errorf("%s: leads to %q, want %q", c.name, got, c.leads)
		}
	}
	for uri, want := range map[string]string{discovery + "1?stage=prod": discovery + "1", discovery + "1": discovery + "1",
		"arn:aws:elasticloadbalancing:eu-west-1:" + acct + ":listener/app/web/1/2": "", "": ""} {
		if got := CloudMapService(uri); got != want {
			t.Errorf("CloudMapService(%q) = %q, want %q", uri, got, want)
		}
	}
}

// leadsTo are the names of what the APIs of a bundle lead to, in the order of its edges.
func leadsTo(t *testing.T, bundle string) (out []string) {
	t.Helper()
	events, err := New().Parse(strings.NewReader(bundle), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, n := range events[0].Nodes {
		names[n.ID] = n.Name
	}
	for _, e := range events[0].Edges {
		out = append(out, names[e.To])
	}
	return out
}

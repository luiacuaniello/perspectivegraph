package terraform

import (
	"strings"
)

// API Gateway, in the shape the apigateway collector reads: per REST API its endpoint
// types, resource policy, stages and methods with their integrations; per HTTP or
// WebSocket API its stages, routes and integrations. A REST method is named by its
// resource's path, which a plan that creates the resource knows only as the chain of
// path parts up to the API's root.

type apiBundle struct {
	Account  string          `json:"account,omitempty"`
	Region   string          `json:"region,omitempty"`
	RestAPIs []restAPIRecord `json:"rest_apis"`
	HTTPAPIs []httpAPIRecord `json:"http_apis"`
	// described are the APIs the configuration defines, rather than only routes or
	// stages added to them.
	described map[string]bool
}

type restAPIRecord struct {
	ID                        string       `json:"id"`
	Name                      string       `json:"name,omitempty"`
	EndpointTypes             []string     `json:"endpointTypes,omitempty"`
	DisableExecuteAPIEndpoint bool         `json:"disableExecuteApiEndpoint,omitempty"`
	Policy                    any          `json:"policy,omitempty"`
	Stages                    []string     `json:"stages"`
	Methods                   []restMethod `json:"methods"`
}

type restMethod struct {
	Path              string `json:"path"`
	HTTPMethod        string `json:"httpMethod"`
	AuthorizationType string `json:"authorizationType"`
	APIKeyRequired    bool   `json:"apiKeyRequired,omitempty"`
	IntegrationType   string `json:"integrationType,omitempty"`
	IntegrationURI    string `json:"integrationUri,omitempty"`
}

type httpAPIRecord struct {
	APIID                     string            `json:"apiId"`
	Name                      string            `json:"name,omitempty"`
	ProtocolType              string            `json:"protocolType,omitempty"`
	DisableExecuteAPIEndpoint bool              `json:"disableExecuteApiEndpoint,omitempty"`
	Stages                    []string          `json:"stages"`
	Routes                    []httpRoute       `json:"routes"`
	Integrations              []httpIntegration `json:"integrations"`
}

type httpRoute struct {
	RouteKey          string `json:"routeKey"`
	AuthorizationType string `json:"authorizationType"`
	APIKeyRequired    bool   `json:"apiKeyRequired,omitempty"`
	Target            string `json:"target,omitempty"`
}

type httpIntegration struct {
	IntegrationID   string `json:"integrationId"`
	IntegrationType string `json:"integrationType,omitempty"`
	IntegrationURI  string `json:"integrationUri,omitempty"`
	ConnectionType  string `json:"connectionType,omitempty"`
}

func (p *Plan) apis(v View) (apiBundle, []string) {
	b := apiBundle{Account: p.Account, Region: p.Region, RestAPIs: []restAPIRecord{}, HTTPAPIs: []httpAPIRecord{}, described: map[string]bool{}}
	var notes []string

	rest := map[string]*restAPIRecord{}
	var restOrder []string
	staged := map[[2]string]bool{} // (API, stage), REST and HTTP alike
	restAPI := func(id string) *restAPIRecord {
		if a, ok := rest[id]; ok {
			return a
		}
		a := &restAPIRecord{ID: id, Stages: []string{}, Methods: []restMethod{}}
		rest[id] = a
		restOrder = append(restOrder, id)
		return a
	}
	roots := map[string]bool{}
	for _, r := range p.Resources(v, "aws_api_gateway_rest_api") {
		if !r.Managed() {
			continue
		}
		a := restAPI(p.id(v, r))
		a.Name, _ = r.Values["name"].(string)
		a.EndpointTypes = p.Strs(v, r, "endpoint_configuration", 0, "types")
		a.DisableExecuteAPIEndpoint, _ = r.Values["disable_execute_api_endpoint"].(bool)
		if s, _ := r.Values["policy"].(string); s != "" && !unknownAt(r.Unknown, "policy") {
			a.Policy = s
		} else if unknownAt(r.Unknown, "policy") {
			if cfg := p.configOf(r); cfg != nil {
				if _, set := cfg.Expressions["policy"]; set {
					notes = append(notes, r.Address+": its resource policy is known only after apply")
				}
			}
		}
		root, _ := r.Values["root_resource_id"].(string)
		if root == "" {
			root = p.placeholder(v, r, "root_resource_id")
		}
		roots[root] = true
		b.described[a.ID] = true
	}
	for _, r := range p.Resources(v, "aws_api_gateway_rest_api_policy") {
		if !r.Managed() {
			continue
		}
		id := p.Str(v, r, "rest_api_id")
		if id == "" {
			continue
		}
		if s, _ := r.Values["policy"].(string); s != "" && !unknownAt(r.Unknown, "policy") {
			restAPI(id).Policy = s
			continue
		}
		notes = append(notes, r.Address+": the resource policy of API "+id+" is known only after apply")
	}

	type node struct{ parent, part, path string }
	resources := map[string]node{}
	for _, r := range p.Resources(v, "aws_api_gateway_resource") {
		if !r.Managed() {
			continue
		}
		n := node{parent: p.Str(v, r, "parent_id")}
		n.part, _ = r.Values["path_part"].(string)
		if !unknownAt(r.Unknown, "path") {
			n.path, _ = r.Values["path"].(string)
		}
		resources[p.id(v, r)] = n
	}
	var pathOf func(id string, depth int) string
	pathOf = func(id string, depth int) string {
		n, ok := resources[id]
		switch {
		case roots[id] || !ok || depth > maxDepth:
			// The API's root - or a resource the plan does not hold, read as the root.
			return "/"
		case n.path != "":
			return n.path
		}
		return strings.TrimSuffix(pathOf(n.parent, depth+1), "/") + "/" + n.part
	}

	type key struct{ api, resource, method string }
	methods := map[key]*restMethod{}
	var methodOrder []key
	for _, r := range p.Resources(v, "aws_api_gateway_method") {
		if !r.Managed() {
			continue
		}
		k := key{p.Str(v, r, "rest_api_id"), p.Str(v, r, "resource_id"), strings.ToUpper(p.Str(v, r, "http_method"))}
		if k.api == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		if k.resource == "" {
			// Read at the API's root, where it may stand in for another method.
			notes = append(notes, r.Address+": the resource it is on is known only after apply")
		}
		if k.method == "" && p.unsettled(r, "http_method") {
			notes = append(notes, r.Address+": the HTTP method it answers is known only after apply")
		}
		m := &restMethod{Path: pathOf(k.resource, 0), HTTPMethod: k.method, AuthorizationType: strings.ToUpper(p.Str(v, r, "authorization"))}
		if m.AuthorizationType == "" {
			m.AuthorizationType = "NONE"
		}
		m.APIKeyRequired, _ = r.Values["api_key_required"].(bool)
		methods[k] = m
		methodOrder = append(methodOrder, k)
	}
	for _, r := range p.Resources(v, "aws_api_gateway_integration") {
		if !r.Managed() {
			continue
		}
		k := key{p.Str(v, r, "rest_api_id"), p.Str(v, r, "resource_id"), strings.ToUpper(p.Str(v, r, "http_method"))}
		if k.api == "" || k.resource == "" || (k.method == "" && p.unsettled(r, "http_method")) {
			notes = append(notes, r.Address+": the method it integrates is known only after apply")
		}
		if m, ok := methods[k]; ok {
			m.IntegrationType = strings.ToUpper(p.Str(v, r, "type"))
			if m.IntegrationType == "" && p.unsettled(r, "type") {
				notes = append(notes, r.Address+": its integration type is known only after apply")
			}
			uri, settled := p.Single(v, r, "uri")
			m.IntegrationURI = uri
			if !settled && reachesIn(m.IntegrationType, "") {
				notes = append(notes, r.Address+": what it calls is known only after apply")
			}
			if a := p.mayName(v, "aws_lambda_function", "function_name", lambdaNameIn(uri)); a != "" {
				notes = append(notes, r.Address+": what it calls may be "+a+", whose name is known only after apply")
			}
		}
	}
	for _, k := range methodOrder {
		a := restAPI(k.api)
		a.Methods = append(a.Methods, *methods[k])
	}
	for _, r := range p.Resources(v, "aws_api_gateway_stage", "aws_api_gateway_deployment") {
		if !r.Managed() {
			continue
		}
		id, stage := p.Str(v, r, "rest_api_id"), p.Str(v, r, "stage_name")
		if id == "" {
			notes = append(notes, r.Address+": the API it deploys is known only after apply")
			continue
		}
		if stage == "" && p.unsettled(r, "stage_name") {
			notes = append(notes, r.Address+": the stage it deploys is known only after apply")
		}
		if stage != "" && !staged[[2]string{id, stage}] {
			staged[[2]string{id, stage}] = true
			a := restAPI(id)
			a.Stages = append(a.Stages, stage)
		}
	}

	httpAPIs := map[string]*httpAPIRecord{}
	var httpOrder []string
	httpAPI := func(id string) *httpAPIRecord {
		if a, ok := httpAPIs[id]; ok {
			return a
		}
		a := &httpAPIRecord{APIID: id, Stages: []string{}, Routes: []httpRoute{}, Integrations: []httpIntegration{}}
		httpAPIs[id] = a
		httpOrder = append(httpOrder, id)
		return a
	}
	for _, r := range p.Resources(v, "aws_apigatewayv2_api") {
		if !r.Managed() {
			continue
		}
		a := httpAPI(p.id(v, r))
		a.Name, _ = r.Values["name"].(string)
		a.ProtocolType, _ = r.Values["protocol_type"].(string)
		a.DisableExecuteAPIEndpoint, _ = r.Values["disable_execute_api_endpoint"].(bool)
		b.described[a.APIID] = true
		// Quick create: a target on the API itself is a default route, integration and
		// stage, created with it and asking for nothing.
		t, settled := p.Single(v, r, "target")
		if !settled {
			notes = append(notes, r.Address+": what its default route calls is known only after apply")
		}
		if a := p.mayName(v, "aws_lambda_function", "function_name", lambdaNameIn(t)); a != "" {
			notes = append(notes, r.Address+": what its default route calls may be "+a+", whose name is known only after apply")
		}
		if t != "" {
			typ := "HTTP_PROXY"
			if strings.Contains(t, ":lambda:") {
				typ = "AWS_PROXY"
			}
			routeKey, _ := r.Values["route_key"].(string)
			if routeKey == "" {
				routeKey = "$default"
			}
			a.Integrations = append(a.Integrations, httpIntegration{IntegrationID: "quick-create", IntegrationType: typ, IntegrationURI: t})
			a.Routes = append(a.Routes, httpRoute{RouteKey: routeKey, AuthorizationType: "NONE", Target: "integrations/quick-create"})
			a.Stages = append(a.Stages, "$default")
			staged[[2]string{a.APIID, "$default"}] = true
		}
	}
	for _, r := range p.Resources(v, "aws_apigatewayv2_integration") {
		if !r.Managed() {
			continue
		}
		id := p.Str(v, r, "api_id")
		if id == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		uri, settled := p.Single(v, r, "integration_uri")
		in := httpIntegration{IntegrationID: p.id(v, r), IntegrationType: strings.ToUpper(p.Str(v, r, "integration_type")),
			IntegrationURI: uri, ConnectionType: strings.ToUpper(p.Str(v, r, "connection_type"))}
		if !settled && reachesIn(in.IntegrationType, in.ConnectionType) {
			notes = append(notes, r.Address+": what it calls is known only after apply")
		}
		if in.IntegrationType == "" && p.unsettled(r, "integration_type") {
			notes = append(notes, r.Address+": its integration type is known only after apply")
		}
		if a := p.mayName(v, "aws_lambda_function", "function_name", lambdaNameIn(uri)); a != "" {
			notes = append(notes, r.Address+": what it calls may be "+a+", whose name is known only after apply")
		}
		a := httpAPI(id)
		a.Integrations = append(a.Integrations, in)
	}
	for _, r := range p.Resources(v, "aws_apigatewayv2_route") {
		if !r.Managed() {
			continue
		}
		id := p.Str(v, r, "api_id")
		if id == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		target, settled := p.routeTarget(v, r)
		if !settled {
			notes = append(notes, r.Address+": the integration it routes to is known only after apply")
		}
		rt := httpRoute{RouteKey: p.Str(v, r, "route_key"), AuthorizationType: strings.ToUpper(p.Str(v, r, "authorization_type")), Target: target}
		if rt.AuthorizationType == "" {
			rt.AuthorizationType = "NONE"
		}
		rt.APIKeyRequired, _ = r.Values["api_key_required"].(bool)
		a := httpAPI(id)
		a.Routes = append(a.Routes, rt)
	}
	for _, r := range p.Resources(v, "aws_apigatewayv2_stage") {
		if !r.Managed() {
			continue
		}
		id, name := p.Str(v, r, "api_id"), p.Str(v, r, "name")
		if id == "" {
			notes = append(notes, r.Address+": the API it deploys is known only after apply")
			continue
		}
		if name == "" && p.unsettled(r, "name") {
			notes = append(notes, r.Address+": the stage it deploys is known only after apply")
		}
		if name != "" && !staged[[2]string{id, name}] {
			staged[[2]string{id, name}] = true
			a := httpAPI(id)
			a.Stages = append(a.Stages, name)
		}
	}

	for _, id := range restOrder {
		b.RestAPIs = append(b.RestAPIs, *rest[id])
	}
	for _, id := range httpOrder {
		b.HTTPAPIs = append(b.HTTPAPIs, *httpAPIs[id])
	}
	return b, notes
}

// routeTarget is a route's integration, integrations/<id>. A configuration writes it as
// a template around the integration's id, which a plan that creates the integration
// leaves unknown: the template's reference names the integration. settled is false when
// it names none of the plan's integrations, or more than one - each instance, when the
// route picks one by count.index or each.key.
func (p *Plan) routeTarget(v View, r *Resource) (target string, settled bool) {
	if !unknownAt(r.Unknown, "target") {
		s, _ := r.Values["target"].(string)
		return s, true
	}
	cfg := p.configOf(r)
	if cfg == nil {
		return "", false
	}
	refs := p.targetRefs(cfg)
	if len(refs) == 0 {
		return "", !p.written(r, "target")
	}
	var ids []string
	for _, x := range p.resolveAll(v, r.Module, refs, 0) {
		if id, _ := x.(string); id != "" && !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 {
		return "", false
	}
	return "integrations/" + ids[0], true
}

// reachesIn reports whether an integration of this type, over this connection, can call
// what the graph holds: a function, or a load balancer through a VPC link. An HTTP or
// mock integration over the internet calls nothing it holds, whatever its URI.
func reachesIn(integrationType, connection string) bool {
	switch strings.ToUpper(integrationType) {
	case "HTTP", "HTTP_PROXY", "MOCK":
		return strings.EqualFold(connection, "VPC_LINK")
	}
	return true
}

// targetRefs are the integrations a route block's target is written with, the most
// specific (mostSpecific), worked out once for the block however many routes it declares:
// worked out for each route, they cost the routes times the references, and in full
// before the budget could stop anything.
func (p *Plan) targetRefs(cfg *configResource) []string {
	integrations, done := p.targets[cfg]
	if !done {
		if p.overBudget() { // the reading has stopped: no block is worked out anew
			return nil
		}
		refs, _ := p.refsOf(cfg, cfg.Expressions, "target")
		p.stepRefs(refs)
		for _, ref := range refs {
			if strings.HasPrefix(ref, "aws_apigatewayv2_integration.") {
				integrations = append(integrations, ref)
			}
		}
		integrations = mostSpecific(integrations)
		p.targets[cfg] = integrations
	}
	return integrations
}

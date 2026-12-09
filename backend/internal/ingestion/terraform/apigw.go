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
		a.Name, _ = p.Single(v, r, "name") // shown only, settled or not
		// Unsettled, the API reads as public, with its endpoint on, which errs toward
		// reporting.
		a.EndpointTypes, _ = p.All(v, r, "endpoint_configuration", 0, "types")
		a.DisableExecuteAPIEndpoint, _, _ = p.Flag(v, r, "disable_execute_api_endpoint") // unsettled: on
		if pol, settled := p.Single(v, r, "policy"); pol != "" {
			a.Policy = pol
		} else if !settled {
			notes = append(notes, r.Address+": its resource policy is known only after apply")
		}
		// Unsettled, it is an identifier assigned on apply, which the placeholder stands for.
		root, _ := p.Assigned(v, r, "root_resource_id")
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
		id, settled := p.Single(v, r, "rest_api_id")
		if !settled {
			notes = append(notes, r.Address+": the API whose resource policy it sets is known only after apply")
		}
		if id == "" {
			continue
		}
		if pol, settled := p.Single(v, r, "policy"); settled && pol != "" {
			restAPI(id).Policy = pol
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
		var parentSettled, partSettled bool
		n := node{}
		n.parent, parentSettled = p.Single(v, r, "parent_id")
		n.part, partSettled = p.Single(v, r, "path_part")
		// Unsettled, the path is worked out from the resource's parent and part.
		n.path, _ = p.Assigned(v, r, "path")
		if n.path == "" && (!parentSettled || !partSettled) {
			notes = append(notes, r.Address+": the path it serves is known only after apply")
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

	methods := map[methodKeyOf]*restMethod{}
	var methodOrder []methodKeyOf
	for _, r := range p.Resources(v, "aws_api_gateway_method") {
		if !r.Managed() {
			continue
		}
		k, apiSettled, resourceSettled, methodSettled := p.methodKey(v, r)
		if !apiSettled || k.api == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		if !resourceSettled || k.resource == "" {
			// Read at the API's root, where it may stand in for another method.
			notes = append(notes, r.Address+": the resource it is on is known only after apply")
		}
		if !methodSettled {
			notes = append(notes, r.Address+": the HTTP method it answers is known only after apply")
		}
		// Unsettled, it asks for no authorization and no API key, which errs toward
		// reporting.
		auth, _ := p.Single(v, r, "authorization")
		m := &restMethod{Path: pathOf(k.resource, 0), HTTPMethod: k.method, AuthorizationType: strings.ToUpper(auth)}
		if m.AuthorizationType == "" {
			m.AuthorizationType = "NONE"
		}
		m.APIKeyRequired, _, _ = p.Flag(v, r, "api_key_required") // unsettled: none
		methods[k] = m
		methodOrder = append(methodOrder, k)
	}
	for _, r := range p.Resources(v, "aws_api_gateway_integration") {
		if !r.Managed() {
			continue
		}
		k, apiSettled, resourceSettled, methodSettled := p.methodKey(v, r)
		if !apiSettled || !resourceSettled || !methodSettled || k.api == "" || k.resource == "" {
			notes = append(notes, r.Address+": the method it integrates is known only after apply")
		}
		if m, ok := methods[k]; ok {
			typ, settled := p.Single(v, r, "type")
			m.IntegrationType = strings.ToUpper(typ)
			if !settled {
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
		id, idSettled := p.Single(v, r, "rest_api_id")
		stage, stageSettled := p.Single(v, r, "stage_name")
		if !idSettled || id == "" {
			notes = append(notes, r.Address+": the API it deploys is known only after apply")
			continue
		}
		if !stageSettled {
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
		// Shown only, settled or not: the name, and whether the API is an HTTP or a WebSocket
		// one, name it and decide nothing.
		a.Name, _ = p.Single(v, r, "name")
		a.ProtocolType, _ = p.Single(v, r, "protocol_type")                              // shown only, settled or not
		a.DisableExecuteAPIEndpoint, _, _ = p.Flag(v, r, "disable_execute_api_endpoint") // unsettled: on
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
			// Shown only, settled or not: the key names the route, which asks for nothing
			// whatever it is.
			routeKey, _ := p.Single(v, r, "route_key")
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
		id, settled := p.Single(v, r, "api_id")
		if !settled || id == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		uri, settled := p.Single(v, r, "integration_uri")
		typ, typSettled := p.Single(v, r, "integration_type")
		conn, connSettled := p.Single(v, r, "connection_type")
		in := httpIntegration{IntegrationID: p.id(v, r), IntegrationType: strings.ToUpper(typ),
			IntegrationURI: uri, ConnectionType: strings.ToUpper(conn)}
		if !settled && reachesIn(in.IntegrationType, in.ConnectionType) {
			notes = append(notes, r.Address+": what it calls is known only after apply")
		}
		if !typSettled {
			notes = append(notes, r.Address+": its integration type is known only after apply")
		}
		if !connSettled {
			// Over a VPC link, it calls what the graph holds; over the internet, nothing.
			notes = append(notes, r.Address+": how it connects is known only after apply")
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
		id, settled := p.Single(v, r, "api_id")
		if !settled || id == "" {
			notes = append(notes, r.Address+": the API it belongs to is known only after apply")
			continue
		}
		target, settled := p.routeTarget(v, r)
		if !settled {
			notes = append(notes, r.Address+": the integration it routes to is known only after apply")
		}
		// Shown only, settled or not: the key names the route. Unsettled, the route asks
		// for no authorization and no API key, which errs toward reporting.
		key, _ := p.Single(v, r, "route_key")
		auth, _ := p.Single(v, r, "authorization_type") // unsettled: none
		rt := httpRoute{RouteKey: key, AuthorizationType: strings.ToUpper(auth), Target: target}
		if rt.AuthorizationType == "" {
			rt.AuthorizationType = "NONE"
		}
		rt.APIKeyRequired, _, _ = p.Flag(v, r, "api_key_required") // unsettled: none
		a := httpAPI(id)
		a.Routes = append(a.Routes, rt)
	}
	for _, r := range p.Resources(v, "aws_apigatewayv2_stage") {
		if !r.Managed() {
			continue
		}
		id, idSettled := p.Single(v, r, "api_id")
		name, nameSettled := p.Single(v, r, "name")
		if !idSettled || id == "" {
			notes = append(notes, r.Address+": the API it deploys is known only after apply")
			continue
		}
		if !nameSettled {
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
	if target, settled = p.Raw(v, r, "target"); settled {
		return target, true // known, or the provider's to fill
	}
	cfg := p.configOf(r)
	if cfg == nil {
		return "", false
	}
	refs := p.targetRefs(cfg) // worked out once for the block
	if len(refs) == 0 {
		return "", false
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

// methodKey is what names a REST method, or the method an integration is for - its API,
// its resource and its HTTP method - and whether the plan settles each.
func (p *Plan) methodKey(v View, r *Resource) (k methodKeyOf, apiSettled, resourceSettled, settled bool) {
	k.api, apiSettled = p.Single(v, r, "rest_api_id")
	k.resource, resourceSettled = p.Single(v, r, "resource_id")
	method, settled := p.Single(v, r, "http_method")
	k.method = strings.ToUpper(method)
	return k, apiSettled, resourceSettled, settled
}

// methodKeyOf names a REST method: its API, resource and HTTP method.
type methodKeyOf struct{ api, resource, method string }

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

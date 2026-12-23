package terraform

import (
	"cmp"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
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
	// Registered are the ECS services registered in each Cloud Map service, all by ARN, which a
	// private integration that names the Cloud Map service leads to.
	Registered map[string][]string `json:"registered,omitempty"`
	// described are the APIs the configuration defines, rather than only routes or
	// stages added to them.
	described map[string]bool
	// unpolicied are the APIs whose resource policy the plan takes away: what the API itself
	// says of it, and what the account does, is the policy it had.
	unpolicied map[string]bool
	// documents are the APIs whose routes the configuration writes in an OpenAPI document.
	documents map[string]document
	// asked are the functions each API asks who may call it: its authorizers.
	asked map[string][]string
	// loose are the methods the configuration writes the integration of, and does not hold.
	loose []looseMethod
	// unsettled says that something of an API is known only after apply.
	unsettled bool
	// Of the state the plan leads to: deployed are the APIs a stage of the plan serves as the
	// configuration then has them, and undeployed those one goes on serving as it did.
	deployed, undeployed map[string]bool
}

// looseMethod is a REST method held elsewhere, as one that asks for nothing.
type looseMethod struct {
	api    string
	method restMethod
}

// document is an API's OpenAPI document, which the reader does not read route by route:
// what tells it from another, what the integrations in it call, and whether one calls what
// a stage variable names, which nobody gives.
type document struct {
	mark    string
	calls   []string
	unnamed bool
}

// variables are the variables of each stage of an API, as far as they are known.
type variables map[string]map[string]string

// set gives them with those of one stage.
func (vars variables) set(stage string, given map[string]string) variables {
	if vars == nil {
		vars = variables{}
	}
	vars[stage] = given
	return vars
}

// nameless reports whether an integration calls what a stage variable names, in a stage
// that does not say what.
func (vars variables) nameless(integrationType, connection, uri string) bool {
	return reachesIn(integrationType, connection) && slices.ContainsFunc(apigateway.InStages(uri, vars), apigateway.Unnamed)
}

// unregistered is the Cloud Map service an integration leads to, by name, where the state
// holds no ECS service registered in it: "" where it holds one, or it leads elsewhere.
func (b apiBundle) unregistered(connection, uri string) string {
	arn := apigateway.CloudMapService(uri)
	if arn == "" || !strings.EqualFold(connection, "VPC_LINK") || len(b.Registered[arn]) > 0 {
		return ""
	}
	return arn[strings.LastIndex(arn, "/")+1:]
}

// registered are the ECS services registered in each Cloud Map service.
func registered(services []ecsRecord) map[string][]string {
	out := map[string][]string{}
	for _, svc := range services {
		for _, arn := range svc.Registries {
			out[arn] = append(out[arn], svc.ServiceArn)
		}
	}
	return out
}

type restAPIRecord struct {
	ID                        string       `json:"id"`
	Name                      string       `json:"name,omitempty"`
	EndpointTypes             []string     `json:"endpointTypes,omitempty"`
	DisableExecuteAPIEndpoint bool         `json:"disableExecuteApiEndpoint,omitempty"`
	Policy                    any          `json:"policy,omitempty"`
	Stages                    []string     `json:"stages"`
	StageVariables            variables    `json:"stageVariables,omitempty"`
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

// key tells the methods of an API apart.
func (m restMethod) key() string { return m.Path + " " + strings.ToUpper(m.HTTPMethod) }

type httpAPIRecord struct {
	APIID                     string            `json:"apiId"`
	Name                      string            `json:"name,omitempty"`
	ProtocolType              string            `json:"protocolType,omitempty"`
	DisableExecuteAPIEndpoint bool              `json:"disableExecuteApiEndpoint,omitempty"`
	Stages                    []string          `json:"stages"`
	AutoDeploy                []string          `json:"autoDeploy,omitempty"` // those of them that deploy by themselves
	StageVariables            variables         `json:"stageVariables,omitempty"`
	Routes                    []httpRoute       `json:"routes"`
	Integrations              []httpIntegration `json:"integrations"`
}

// integration is the one a route of the API leads to.
func (a httpAPIRecord) integration(rt httpRoute) (httpIntegration, bool) {
	for _, in := range a.Integrations {
		if "integrations/"+in.IntegrationID == rt.Target {
			return in, true
		}
	}
	return httpIntegration{}, false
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

// open reports whether a method, or a route, asks for nothing.
func (m restMethod) open() bool {
	return strings.EqualFold(m.AuthorizationType, "NONE") && !m.APIKeyRequired
}

func (r httpRoute) open() bool {
	return strings.EqualFold(r.AuthorizationType, "NONE") && !r.APIKeyRequired
}

// takes notes whether a stage of the plan serves its API as the configuration then has it.
func (b apiBundle) takes(api string, does bool) {
	if does {
		b.deployed[api] = true
	} else {
		b.undeployed[api] = true
	}
}

// deploys reports whether a stage, or a deployment that names one, serves from the plan on
// what the configuration then holds of its API: it takes a deployment the plan makes, of
// those made are of, or deploys by itself.
func (p *Plan) deploys(r *Resource, api string, made map[string]bool) bool {
	switch r.Type {
	case "aws_api_gateway_deployment":
		return contains(r.Actions, "create")
	case "aws_apigatewayv2_stage":
		if auto, _, _ := p.Flag(Planned, r, "auto_deploy"); auto { // unsettled: it may not
			return true
		}
	}
	_, settled := p.Single(Planned, r, "deployment_id")
	return !settled && made[api]
}

// still is what the APIs serve from the plan on: AWS has a stage serve its API as it was when
// last deployed, so what the plan takes away of one, or puts behind an authorizer, goes on
// answering until something deploys it again. Of an API with such a stage - one of the
// plan's, or one of the account read live, which says those it has; one elsewhere, where the
// plan never held any and nobody says - the open routes stay, but to a function the plan
// destroys, and so does a policy that let everyone in. What the plan opens is read as served
// at once, which errs toward reporting.
func (b apiBundle) still(was apiBundle, live *liveState, gone map[string]bool) apiBundle {
	account := apiBundle{}
	if live != nil && live.api != nil {
		account = *live.api
	}
	mine := was.stages()
	staged := map[string]bool{} // the APIs the plan held a stage of
	for s := range mine {
		id, _, _ := strings.Cut(s, "\x00")
		staged[id] = true
	}
	maps.Copy(mine, b.stages())
	served := func(id string, held, auto []string, there bool) bool {
		switch {
		case was.described[id] && !b.described[id]:
			return false // destroyed
		case b.undeployed[id]:
			return true
		case !there:
			return !b.deployed[id] && !staged[id]
		}
		return slices.ContainsFunc(held, func(s string) bool { return !mine[id+"\x00"+s] && !slices.Contains(auto, s) })
	}
	stays := func(id string) {
		b.undeployed[id] = true
		doc, now := was.documents[id], b.documents[id]
		if len(doc.calls) > 0 || doc.unnamed {
			b.documents[id] = document{mark: cmp.Or(now.mark, doc.mark), calls: dedupe(append(slices.Clone(now.calls), doc.calls...)), unnamed: now.unnamed || doc.unnamed}
		}
	}
	for _, old := range was.RestAPIs {
		i := slices.IndexFunc(account.RestAPIs, func(a restAPIRecord) bool { return a.ID == old.ID })
		var stages []string
		if i >= 0 {
			stages = account.RestAPIs[i].Stages
		}
		if !served(old.ID, stages, nil, i >= 0) {
			continue
		}
		stays(old.ID)
		at := slices.IndexFunc(b.RestAPIs, func(a restAPIRecord) bool { return a.ID == old.ID })
		now := restAPIRecord{ID: old.ID, Stages: []string{}, Methods: []restMethod{}}
		if at >= 0 {
			now = b.RestAPIs[at]
		}
		for _, m := range old.Methods {
			if m.open() && !gone[functionARN.FindString(m.IntegrationURI)] && !slices.Contains(now.Methods, m) {
				now.Methods = append(now.Methods, m)
			}
		}
		if in := letsIn(old.Policy); in == noPolicy && !b.unpolicied[old.ID] || in == letsAnyone {
			if to := letsIn(now.Policy); to == letsNobody || to == letsSome {
				now.Policy = old.Policy
			}
		}
		switch {
		case at >= 0:
			b.RestAPIs[at] = now
		case len(now.Methods) > 0:
			b.RestAPIs = append(b.RestAPIs, now)
		}
	}
	for _, old := range was.HTTPAPIs {
		i := slices.IndexFunc(account.HTTPAPIs, func(a httpAPIRecord) bool { return a.APIID == old.APIID })
		var stages, auto []string
		if i >= 0 {
			stages, auto = account.HTTPAPIs[i].Stages, account.HTTPAPIs[i].AutoDeploy
		}
		if !served(old.APIID, stages, auto, i >= 0) {
			continue
		}
		stays(old.APIID)
		at := slices.IndexFunc(b.HTTPAPIs, func(a httpAPIRecord) bool { return a.APIID == old.APIID })
		now := httpAPIRecord{APIID: old.APIID, Stages: []string{}, Routes: []httpRoute{}, Integrations: []httpIntegration{}}
		if at >= 0 {
			now = b.HTTPAPIs[at]
		}
		for _, rt := range old.Routes {
			led, held := old.integration(rt)
			to, there := now.integration(rt)
			if !rt.open() || gone[functionARN.FindString(led.IntegrationURI)] || slices.Contains(now.Routes, rt) && (to == led || !held) {
				continue
			}
			// Led to what it was, under an identifier of its own where another has taken that.
			if held && there && to != led {
				led.IntegrationID += " as deployed"
				rt.Target = "integrations/" + led.IntegrationID
				_, there = now.integration(rt)
			}
			if held && !there {
				now.Integrations = append(now.Integrations, led)
			}
			now.Routes = append(now.Routes, rt)
		}
		switch {
		case at >= 0:
			b.HTTPAPIs[at] = now
		case len(now.Routes) > 0:
			b.HTTPAPIs = append(b.HTTPAPIs, now)
		}
	}
	return b
}

// callees are the functions and the listeners the APIs of a state lead to by routes it holds,
// asking for something or not, or name in their documents, by API, and those they ask who may
// call them.
func (b apiBundle) callees(documents map[string]document, asked map[string][]string) map[string][]string {
	callees := map[string][]string{}
	add := func(api, uri string, vars variables) {
		for _, in := range apigateway.InStages(uri, vars) {
			calls, _ := calledIn(in)
			callees[api] = append(callees[api], calls...)
		}
	}
	for _, a := range b.RestAPIs {
		for _, m := range a.Methods {
			add(a.ID, m.IntegrationURI, a.StageVariables)
		}
	}
	for _, a := range b.HTTPAPIs {
		for _, rt := range a.Routes {
			if in, held := a.integration(rt); held {
				add(a.APIID, in.IntegrationURI, a.StageVariables)
			}
		}
		for _, in := range a.Integrations {
			if IsPlaceholder(in.IntegrationID) { // no route elsewhere names one the plan makes
				add(a.APIID, in.IntegrationURI, a.StageVariables)
			}
		}
	}
	for id, doc := range documents {
		callees[id] = append(callees[id], doc.calls...)
	}
	for id, calls := range asked {
		callees[id] = append(callees[id], calls...)
	}
	return callees
}

func (p *Plan) apis(v View) (apiBundle, []string) {
	b := apiBundle{Account: p.Account, Region: p.Region, RestAPIs: []restAPIRecord{}, HTTPAPIs: []httpAPIRecord{}, described: map[string]bool{},
		unpolicied: map[string]bool{}, documents: map[string]document{}, asked: map[string][]string{}, deployed: map[string]bool{}, undeployed: map[string]bool{}}
	var notes []string
	made := map[string]bool{} // the APIs the plan makes a deployment of
	if v == Planned {
		for _, r := range p.Resources(v, "aws_api_gateway_deployment", "aws_apigatewayv2_deployment") {
			if r.Managed() && contains(r.Actions, "create") {
				rest, _ := p.Single(v, r, "rest_api_id") // unsettled: that of an API the plan creates
				http, _ := p.Single(v, r, "api_id")      // unsettled: that of an API the plan creates
				made[cmp.Or(rest, http)] = true
			}
		}
		for _, r := range p.Resources(Prior, "aws_api_gateway_rest_api_policy") {
			if r.Managed() && contains(p.actions[r.Address], "delete") {
				id, _ := p.Single(Prior, r, "rest_api_id") // settled: the state holds every value
				b.unpolicied[id] = true
			}
		}
	}
	var fns map[string]string // the functions of the state, by name and by id
	readBody := func(r *Resource, id string) {
		doc, settled := p.openAPI(v, r, func(name string) string {
			if fns == nil {
				fns = map[string]string{}
				for _, f := range p.Resources(v, "aws_lambda_function") {
					fns[p.nameOf(v, f)], fns[p.id(v, f)] = p.arnOf(v, f), p.arnOf(v, f)
				}
				delete(fns, "")
			}
			return fns[name]
		})
		if doc != nil {
			had := b.documents[id]
			b.documents[id] = document{mark: had.mark + doc.mark, calls: dedupe(append(had.calls, doc.calls...)), unnamed: had.unnamed || doc.unnamed}
		}
		if !settled {
			notes = append(notes, r.Address+": the OpenAPI document its routes are written in is known only after apply")
		}
	}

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
			// Of an API another configuration defines, a data source says which resource is the
			// root. Unsettled, a path that starts there is read as that of a resource outside.
			root, _ := p.Assigned(v, r, "root_resource_id")
			roots[root] = true
			continue
		}
		a := restAPI(p.id(v, r))
		a.Name, _ = p.Single(v, r, "name") // shown only, settled or not
		// Unsettled, the API reads as public, with its endpoint on, which errs toward
		// reporting.
		a.EndpointTypes, _ = p.All(v, r, "endpoint_configuration", 0, "types")
		a.DisableExecuteAPIEndpoint, _, _ = p.Flag(v, r, "disable_execute_api_endpoint") // unsettled: on
		pol, settled := p.Single(v, r, "policy")
		switch {
		case b.unpolicied[a.ID] && !p.configured(r, "policy"):
			// It still says the policy that a resource the plan deletes had put on it.
		case pol != "":
			a.Policy = pol
		case !settled:
			notes = append(notes, r.Address+": its resource policy is known only after apply")
		}
		readBody(r, a.ID)
		// Unsettled, it is an identifier assigned on apply, which the placeholder stands for.
		root, _ := p.Assigned(v, r, "root_resource_id")
		if root == "" {
			root = p.placeholder(v, r, "root_resource_id")
		}
		roots[root] = true
		b.described[a.ID] = true
	}
	for _, r := range p.Resources(v, "aws_api_gateway_rest_api_put") {
		if !r.Managed() {
			continue
		}
		id, settled := p.Single(v, r, "rest_api_id")
		if !settled || id == "" {
			notes = append(notes, r.Address+": the API whose routes it writes is known only after apply")
			continue
		}
		restAPI(id)
		readBody(r, id)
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
		delete(b.unpolicied, id)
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
			// Unsettled, its path is read as that of a resource outside the plan.
			if path, _ := p.Assigned(v, r, "path"); path != "" {
				resources[p.id(v, r)] = node{path: path}
			}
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
		case roots[id] || id == "" || depth > maxDepth:
			return "/"
		case !ok:
			// A resource the plan does not hold: two of them are two paths.
			return "/(resource " + id + ")"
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
		settled := apiSettled && resourceSettled && methodSettled && k.api != "" && k.resource != ""
		if !settled {
			notes = append(notes, r.Address+": the method it integrates is known only after apply")
		}
		m, held := methods[k]
		if !held && !settled {
			continue
		} else if !held {
			m = &restMethod{Path: pathOf(k.resource, 0), HTTPMethod: k.method, AuthorizationType: "NONE"}
		}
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
		if !held {
			b.loose = append(b.loose, looseMethod{k.api, *m})
		}
	}
	for _, k := range methodOrder {
		a := restAPI(k.api)
		a.Methods = append(a.Methods, *methods[k])
	}
	for _, r := range p.Resources(v, "aws_api_gateway_authorizer", "aws_apigatewayv2_authorizer") {
		if !r.Managed() {
			continue
		}
		rest, _ := p.Single(v, r, "rest_api_id")   // unsettled: of no API
		http, _ := p.Single(v, r, "api_id")        // unsettled: of no API
		uri, _ := p.Single(v, r, "authorizer_uri") // unsettled: no function is known to be asked
		calls, _ := calledIn(uri)
		b.asked[cmp.Or(rest, http)] = append(b.asked[cmp.Or(rest, http)], calls...)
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
		if v == Planned && (stage != "" || r.Type == "aws_api_gateway_stage") {
			b.takes(id, p.deploys(r, id, made))
		}
		if stage != "" && !staged[[2]string{id, stage}] {
			staged[[2]string{id, stage}] = true
			a := restAPI(id)
			a.Stages, a.StageVariables = append(a.Stages, stage), a.StageVariables.set(stage, p.Map(r, "variables"))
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
		readBody(r, a.APIID)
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
			b.takes(a.APIID, true) // the stage it comes with deploys by itself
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
		if v == Planned {
			b.takes(id, p.deploys(r, id, made))
		}
		if name != "" && !staged[[2]string{id, name}] {
			staged[[2]string{id, name}] = true
			a := httpAPI(id)
			a.Stages, a.StageVariables = append(a.Stages, name), a.StageVariables.set(name, p.Map(r, "stage_variables"))
		}
	}

	given := map[string]variables{}
	for _, id := range restOrder {
		b.RestAPIs = append(b.RestAPIs, *rest[id])
		given[id] = rest[id].StageVariables
	}
	for _, id := range httpOrder {
		b.HTTPAPIs = append(b.HTTPAPIs, *httpAPIs[id])
		given[id] = httpAPIs[id].StageVariables
	}
	for id, doc := range b.documents {
		b.documents[id] = doc.inStages(given[id])
	}
	b.unsettled = len(notes) > 0
	return b, notes
}

// inStages is a document with what it calls by the variables of the stages that serve it.
func (doc document) inStages(vars variables) document {
	if len(apigateway.StageVariables(doc.mark)) == 0 {
		return doc
	}
	doc.calls = nil
	for _, text := range apigateway.InStages(doc.mark, vars) {
		calls, unnamed := calledIn(text)
		doc.calls, doc.unnamed = append(doc.calls, calls...), doc.unnamed || unnamed
	}
	doc.calls = dedupe(doc.calls)
	return doc
}

// functionARN finds a function's ARN in a text, without the version or alias after it, and
// listenerARN that of a load balancer's listener. A plan need not say its Region.
var (
	functionARN = regexp.MustCompile(`arn:aws[a-z-]*:lambda:[a-z0-9-]*:[0-9a-z]+:function:[A-Za-z0-9_-]+`)
	listenerARN = regexp.MustCompile(`arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]*:[0-9a-z]*:listener/[^/"\s]+/[^/"\s]+/[^/"\s]+`)
)

// calledIn is what a text names that an integration may call: functions, and the listeners of
// load balancers, by ARN. unnamed says that it names a function by a stage variable.
func calledIn(text string) (calls []string, unnamed bool) {
	for _, at := range functionARN.FindAllStringIndex(text, -1) {
		if strings.HasPrefix(text[at[1]:], "${") {
			unnamed = true // its name goes on with a variable
			continue
		}
		calls = append(calls, text[at[0]:at[1]])
	}
	return dedupe(append(calls, listenerARN.FindAllString(text, -1)...)), unnamed || strings.Contains(text, ":function:${")
}

// openAPI is the OpenAPI document an API's routes are written in, nil where it has none: what
// it calls, by ARN in its text or, where that is known only after apply, by the references it
// is built from, those to a function by its name included (named). settled is false when it is
// known only after apply and is built from something that may name what the plan does not say.
func (p *Plan) openAPI(v View, r *Resource, named func(string) string) (doc *document, settled bool) {
	text, settled := p.Single(v, r, "body")
	if text != "" {
		calls, unnamed := calledIn(text)
		return &document{mark: text, calls: calls, unnamed: unnamed}, true
	}
	if settled {
		return nil, true
	}
	cfg := p.configOf(r)
	if cfg == nil {
		return nil, false
	}
	refs, ok := p.specific(cfg, cfg.Expressions, "", "body")
	if !ok || len(refs) == 0 {
		return nil, false
	}
	doc, settled = &document{mark: "known only after apply"}, true
	for _, ref := range refs {
		var calls []string
		vals := p.textsOf(v, r.Module, ref)
		for _, text := range vals {
			in, _ := calledIn(text) // a variable's name is written in the document, not in what it is built from
			if arn := named(text); arn != "" {
				in = append(in, arn)
			}
			calls = append(calls, in...)
		}
		doc.calls = append(doc.calls, calls...)
		settled = settled && (len(calls) > 0 || !mayCall(ref, len(vals) > 0))
	}
	doc.calls = dedupe(doc.calls)
	return doc, settled
}

// textsOf are the texts a reference stands for, those in a map or a list it reads included.
func (p *Plan) textsOf(v View, module, ref string) []string {
	var out []string
	for _, x := range p.resolveAll(v, module, []string{ref}, 0) {
		in := []any{x}
		if _, isMap := x.(map[string]any); isMap {
			_, steps, _ := strings.Cut(ref, ".outputs") // of a remote state, the output it reads
			in = p.valueAt(x, steps)
		}
		for _, x := range in {
			if s, _ := x.(string); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// builtFrom is what an attribute known only after apply is built from, as far as the plan holds
// it - the texts its references stand for, and, for each.value, those the block's for_each is
// written from - and the APIs it may name besides (unshown).
func (p *Plan) builtFrom(v View, r *Resource, attr string) *built {
	cfg := p.configOf(r)
	if cfg == nil {
		return &built{}
	}
	refs, _ := p.specific(cfg, cfg.Expressions, "", attr)
	perEach := func(ref string) bool { return strings.HasPrefix(ref, "each.") }
	if slices.ContainsFunc(refs, perEach) {
		each, _ := refsIn(cfg.ForEachExpression)
		refs = append(slices.DeleteFunc(slices.Clone(refs), perEach), mostSpecific(each)...)
	}
	out := &built{}
	for _, ref := range refs {
		out.texts = append(out.texts, p.textsOf(v, r.Module, ref)...)
		out.unshown = out.or(p.notShown(v, r.Module, ref, 0))
	}
	out.texts, out.other = dedupe(out.texts), out.read || out.made
	if out.unsaid {
		out.unshown = out.or(p.anyUnshown())
	}
	return out
}

// unshown is what a value known only after apply may name, of APIs the plan does not hold: one
// that is there, read on apply by a data source that waits for something else; one the apply
// makes by other means than API Gateway's resources, as a stack does; and whatever a local
// value, or an element of a map, is written from, which the plan does not say.
type unshown struct{ read, made, unsaid bool }

func (u unshown) or(o unshown) unshown {
	return unshown{u.read || o.read, u.made || o.made, u.unsaid || o.unsaid}
}

// notShown is what a reference comes down to of that kind, through the variables a module is
// called with and the outputs of one.
func (p *Plan) notShown(v View, module, ref string, depth int) unshown {
	t, ok := parseRef(ref)
	k := followKey{v: v, module: module, t: t}
	if had, done := p.hidden[k]; done && ok {
		return had
	}
	if depth > maxDepth || !p.step(len(module)+len(ref)) {
		return unshown{}
	}
	var out unshown
	switch {
	case strings.HasPrefix(ref, "local.") || strings.HasPrefix(ref, "each."):
		return unshown{unsaid: true}
	case !ok || len(p.textsOf(v, module, ref)) > 0 && t.kind != "var" && t.kind != "module":
	case t.kind == "var":
		if call := p.calls[keyless(module)]; module != "" && call != nil {
			refs, _ := p.specific(call, call.Expressions, "", t.name)
			for _, from := range refs {
				out = out.or(p.notShown(v, parentModule(module), from, depth+1))
			}
		}
	case t.kind == "module":
		child := strings.TrimPrefix(module+".module."+t.name, ".")
		if m := p.config[keyless(child)]; m != nil {
			refs, _ := p.specific(m, map[string]json.RawMessage{t.attr: m.Outputs[t.attr].Expression}, "", t.attr)
			for _, inst := range p.moduleInstances(v, child, t.key) {
				for _, from := range refs {
					out = out.or(p.notShown(v, inst, from, depth+1))
				}
			}
		}
	default:
		out = tellsOfAPIs(t.kind, t.typ)
	}
	if ok {
		p.hidden[k] = out
	}
	return out
}

// anyUnshown is what a value the plan does not follow may name of that kind: anything it reads
// on apply, or makes.
func (p *Plan) anyUnshown() unshown {
	k := followKey{}
	out, done := p.hidden[k]
	if !done {
		for addr, actions := range p.actions {
			parts := strings.Split(keyless(addr), ".") // [module.a.][data.]type.name
			if n := len(parts); n > 1 && (contains(actions, "read") || contains(actions, "create")) {
				mode := ""
				if n > 2 {
					mode = parts[n-3]
				}
				out = out.or(tellsOfAPIs(mode, parts[n-2]))
			}
		}
		p.hidden[k] = out
	}
	return out
}

// tellsOfAPIs is what a resource of a type may tell of APIs the plan does not hold: a data
// source of one that is there - of API Gateway's, a stack's, a parameter - and a stack, or what
// another provider makes, of one it makes.
func tellsOfAPIs(mode, typ string) unshown {
	is := func(types ...string) bool {
		return slices.ContainsFunc(types, func(t string) bool { return strings.HasPrefix(typ, t) })
	}
	made := is("aws_cloudformation_", "aws_cloudcontrolapi_", "aws_serverlessapplicationrepository_", "aws_servicecatalog_", "aws_lambda_invocation") ||
		!is("aws_", "random_", "time_", "null_", "tls_", "archive_", "local_")
	if mode != "data" {
		return unshown{made: made}
	}
	return unshown{read: made || is("aws_api_gateway_", "aws_apigatewayv2_", "aws_ssm_parameter", "aws_s3_object", "aws_secretsmanager_", "aws_resourcegroupstaggingapi_")}
}

// mayCall reports whether a reference that names nothing an integration calls may stand for
// something that does: a function's own attribute; a value handed in, or read from somewhere,
// that the plan does not show. A path, a Region, a user pool or a certificate is none.
func mayCall(ref string, shown bool) bool {
	from, rest, _ := strings.Cut(ref, ".")
	typ, _, _ := strings.Cut(rest, ".")
	switch from {
	case "var", "local", "module", "each":
		return !shown
	case "data":
		return !shown && (!strings.HasPrefix(typ, "aws_") || strings.HasPrefix(typ, "aws_lambda_") ||
			strings.HasPrefix(typ, "aws_ssm_parameter") || typ == "aws_s3_object" || strings.HasPrefix(typ, "aws_secretsmanager_"))
	}
	return strings.HasPrefix(from, "aws_lambda_")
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

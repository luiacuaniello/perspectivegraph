package terraform

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// An API lets the internet in where a stage serves a route that asks for nothing, and its
// policy, if it has one, lets everyone through. A state may not hold the stage or the
// policy; and a route may be written in an OpenAPI document, which is not read, or made by
// another configuration. What is not known of each is asked about on its own (see
// reach.go), and each route nobody describes is a way in of its own, beside those the state
// holds: what one of them leads to is no news of another.

// hole is a route of an API that the state does not hold whole, or, with nothing in what,
// those it does hold, for want of a stage or of the policy.
type hole struct {
	api  string // its id
	what string // tells the hole from the others of the API, the same before the plan as after
	why  string
	// latent, the state holds something in its place, which it is taken at its word on: what
	// would be not known without. A plan that only takes that away leaves it as unknown as
	// it was.
	latent bool
	// The feed is asked about method or route, and in, as one that asks for nothing; and
	// about one stage, where stage is not nil.
	method restMethod
	route  httpRoute
	in     []httpIntegration
	stage  []string
	// calls are what a document names, by node: functions and load balancers.
	calls []string
	// anywhere, where it leads is not known.
	anywhere bool
}

// apiFronts are the APIs of a state.
type apiFronts struct {
	d         *doubts
	rest      map[string]restAPIRecord
	http      map[string]httpAPIRecord
	elsewhere map[string]string // API -> why a stage or a policy the state does not hold may serve it
	holes     []hole
	at        map[[2]string]int // the API's node and what -> the hole
}

func (d *doubts) apiFronts() *apiFronts {
	a := &apiFronts{d: d, rest: map[string]restAPIRecord{}, http: map[string]httpAPIRecord{}, elsewhere: map[string]string{}, at: map[[2]string]int{}}
	v := d.b.apiView
	add := func(h hole) {
		k := [2]string{d.p.api(h.api), h.what}
		if _, twice := a.at[k]; !twice {
			a.at[k] = len(a.holes)
			a.holes = append(a.holes, h)
		}
	}
	integrated, vars := map[string]bool{}, map[string]variables{}
	for _, rec := range v.RestAPIs {
		vars[rec.ID] = rec.StageVariables
	}
	for _, l := range v.loose {
		integrated[l.api] = true
		key := l.method.HTTPMethod + " " + l.method.Path
		add(hole{api: l.api, what: "integration\x00" + key, method: l.method, anywhere: vars[l.api].nameless(l.method.IntegrationType, "", l.method.IntegrationURI),
			why: "API " + l.api + ": the plan says what its route " + key + " calls and does not hold that route, so whether it asks for anything is not known"})
		if IsPlaceholder(l.api) || d.b.api.described[l.api] || d.inLive[l.api] {
			continue // its record, if any, says whether a stage serves it
		}
		a.elsewhere[l.api] = d.w.elsewhere("API", l.api, "is changed", "the plan does not describe its stages or resource policy")
	}
	// of is what an API's record, its stages and how many routes the state holds of it say.
	of := func(id string, stages []string, vars variables, routes int) {
		add(hole{api: id})
		doc, documented := d.b.api.documents[id]
		if documented && !d.served[id] && (len(doc.calls) > 0 || doc.unnamed) {
			h := hole{api: id, what: "document\x00" + doc.mark, method: freeMethod, route: freeRoute, anywhere: doc.unnamed,
				why: "API " + id + ": its routes are written in an OpenAPI document, which the gate does not read, so what they ask for, and where they lead, is not known"}
			for _, arn := range doc.calls {
				to := ontology.NewID(ontology.LabelFunction, arn)
				if lb := ingestion.LoadBalancerARNFromListener(arn); lb != arn {
					to = d.p.lbNode(lb, ingestion.LoadBalancerNameFromARN(lb))
				}
				h.calls = append(h.calls, to)
			}
			add(h)
		}
		if IsPlaceholder(id) {
			return // nothing else can have deployed one the plan creates, or given it a route
		}
		if d.inLive[id] {
			return // the account says it all
		}
		if !d.b.api.described[id] {
			a.elsewhere[id] = d.w.elsewhere("API", id, "is changed", "the plan does not describe its stages or resource policy")
			return
		}
		if len(stages) == 0 {
			a.elsewhere[id] = d.w.elsewhere("API", id, "has no stage in the plan", "one it does not describe may serve it")
		}
		for _, stage := range append([]string{""}, stages...) {
			h := hole{api: id, what: "routes\x00" + stage, latent: routes > 0 || integrated[id] || documented, method: freeMethod, route: freeRoute, stage: []string{}, anywhere: true,
				why: "API " + id + ": the plan holds no route of it, so whether one defined elsewhere asks for nothing, and where it leads, is not known"}
			if stage != "" {
				h.stage = []string{stage}
			}
			if given := vars[stage]; len(given) > 0 {
				h.what += "\x00" + fingerprint(given) // by which a route may name what it calls
			}
			add(h)
		}
	}
	for _, rec := range v.RestAPIs {
		a.rest[rec.ID] = rec
		of(rec.ID, rec.Stages, rec.StageVariables, len(rec.Methods))
		for _, m := range rec.Methods {
			if m.IntegrationType+m.IntegrationURI != "" {
				m.AuthorizationType, m.APIKeyRequired = "NONE", false
				add(hole{api: rec.ID, what: "integration\x00" + m.HTTPMethod + " " + m.Path, method: m, latent: true})
			}
		}
	}
	for _, rec := range v.HTTPAPIs {
		a.http[rec.APIID] = rec
		of(rec.APIID, rec.Stages, rec.StageVariables, len(rec.Routes)+len(rec.Integrations))
	}
	for _, rec := range d.b.api.HTTPAPIs {
		used := map[string]bool{}
		for _, rt := range a.http[rec.APIID].Routes {
			used[rt.Target] = true
		}
		for _, in := range rec.Integrations {
			id := "integrations/" + in.IntegrationID
			if IsPlaceholder(in.IntegrationID) || d.inLive[rec.APIID] {
				continue // nothing elsewhere can name one the plan creates
			}
			add(hole{api: rec.APIID, what: "integration\x00" + id, latent: used[id], in: []httpIntegration{in},
				route:    httpRoute{RouteKey: id, AuthorizationType: "NONE", Target: id},
				anywhere: a.http[rec.APIID].StageVariables.nameless(in.IntegrationType, in.ConnectionType, in.IntegrationURI) || v.unregistered(in.ConnectionType, in.IntegrationURI) != "",
				why:      "API " + rec.APIID + ": the plan holds its integration " + in.IntegrationID + " and no route to it, so whether one asks for nothing is not known"})
		}
	}
	return a
}

// freeMethod and freeRoute are a route that asks for nothing.
var (
	freeMethod = restMethod{Path: "/", HTTPMethod: "ANY", AuthorizationType: "NONE"}
	freeRoute  = httpRoute{RouteKey: "$default", AuthorizationType: "NONE"}
)

// How the internet may get in by a hole.
const (
	closedHole    = iota
	openElsewhere // with a stage or a policy the state does not hold too
	openHole
)

// answer is how the internet may get in by a hole, and where that leads.
type answer struct {
	level int
	to    []string
}

// ask gives an answer for each hole.
func (a *apiFronts) ask(holes []hole) ([]answer, error) {
	out := make([]answer, len(holes))
	v := a.d.b.apiView
	b := apiBundle{Account: v.Account, Region: v.Region, RestAPIs: []restAPIRecord{}, HTTPAPIs: []httpAPIRecord{}, Registered: v.Registered}
	type asked struct{ hole, level int }
	by := map[string]asked{}
	for i, h := range holes {
		for _, level := range []int{openElsewhere, openHole} {
			if level == openElsewhere && a.elsewhere[h.api] == "" || level == openHole && h.what == "" {
				continue
			}
			id := "q" + strconv.Itoa(len(by))
			by[a.d.p.api(id)] = asked{i, level}
			a.put(&b, id, h, level == openElsewhere)
		}
		if h.what == "" && !a.d.closed(a.d.p.api(h.api)) {
			out[i].level = openHole
		}
	}
	if len(by) == 0 {
		return out, nil
	}
	open, edges, err := a.d.read(apigateway.New(), b)
	if err != nil {
		return nil, err
	}
	for id, q := range by {
		if open[id] {
			out[q.hole].level = max(out[q.hole].level, q.level)
		}
	}
	for _, e := range edges {
		q := by[e.From]
		out[q.hole].to = append(out[q.hole].to, e.To)
	}
	for i := range out {
		out[i].to = dedupe(append(out[i].to, holes[i].calls...))
	}
	return out, nil
}

// put adds an API to a bundle, by an id of its own, as it is through a hole; with loose, as
// a stage and a policy nobody holds, which let everyone in, would have it.
func (a *apiFronts) put(b *apiBundle, id string, h hole, loose bool) {
	stages := func(held []string) []string {
		switch {
		case loose:
			return []string{"supposed"}
		case h.stage != nil:
			return h.stage
		}
		return held
	}
	if rec, ok := a.http[h.api]; ok {
		rec.APIID, rec.Stages = id, stages(rec.Stages)
		if h.what != "" {
			rec.Routes, rec.Integrations = []httpRoute{h.route}, h.in
		}
		b.HTTPAPIs = append(b.HTTPAPIs, rec)
		return
	}
	rec := a.rest[h.api] // blank, of one the plan only integrates
	rec.ID, rec.Stages = id, stages(rec.Stages)
	if h.what != "" {
		rec.Methods = []restMethod{h.method}
	}
	if loose && !a.d.b.api.described[h.api] {
		rec.Policy, rec.EndpointTypes = nil, nil
	}
	b.RestAPIs = append(b.RestAPIs, rec)
}

// lead is one thing a hole leads to: a node of the graph, or, by the node of what the state
// does not describe, or with none, that this holds the account.
type lead struct {
	to     string
	beyond bool
}

// part is what a hole adds to the graph for one thing it leads to; for nothing, where it is
// the API's own routes, that the internet gets to it.
func (a *apiFronts) part(h hole, l lead) ingestion.Part {
	n := a.node(h.api)
	part := ingestion.Part{}
	if h.what != "" {
		n.ID = ingestion.Apart(n.ID, h.what)
	}
	if h.what != "" || l == (lead{}) {
		part = opened(n)
	}
	switch {
	case l.beyond:
		more := toAdmin(n.ID, cmp.Or(l.to, "what the routes of "+h.api+" call"))
		part.Nodes, part.Edges = append(part.Nodes, more.Nodes...), more.Edges
	case l.to != "":
		part.Edges = []ontology.Edge{{Type: ontology.EdgeRoutesTo, From: n.ID, To: l.to, ExploitProbability: supposeProb}}
	}
	return part
}

// leads are what a hole leads to, as an answer has it. What the state does not describe of
// it may hold the account.
func (a *apiFronts) leads(h hole, by answer) []lead {
	var out []lead
	if h.what == "" && by.level != closedHole {
		out = append(out, lead{})
	}
	if h.anywhere {
		out = append(out, lead{beyond: true})
	}
	for _, to := range by.to {
		out = append(out, lead{to: to})
		if a.d.who[to] == "" {
			out = append(out, lead{to: to, beyond: true})
		}
	}
	return out
}

func (a *apiFronts) node(id string) ontology.Node {
	if n, ok := a.d.nodes[a.d.p.api(id)]; ok {
		return n
	}
	return ontology.Node{ID: a.d.p.api(id), Label: ontology.LabelAPI, Name: id}
}

// apiReaches supposes open each hole of an API the internet may get in by, and what it leads
// to: before the plan as after it, unless the plan is what may open it - a route or a
// document of its own, a stage that serves what only one elsewhere could until then, the
// API's default endpoint.
func (p *Plan) apiReaches(before, after *doubts, asItWas map[string]bool, replaced map[string]string) ([]ingestion.Supposition, error) {
	was, now := before.apiFronts(), after.apiFronts()
	var holes, then []hole
	var which []int // of each hole, the one it was in then
	for _, h := range now.holes {
		node := p.api(h.api)
		i, there := was.at[[2]string{cmp.Or(replaced[node], node), h.what}]
		if h.latent || there && was.holes[i].latent && strings.HasPrefix(h.what, "integration\x00") {
			continue // the second: the plan takes away the route it held, and nothing tells of another
		}
		holes, which = append(holes, h), append(which, -1)
		if there {
			which[len(which)-1] = len(then)
			then = append(then, was.holes[i])
		}
	}
	is, err := now.ask(holes)
	if err != nil {
		return nil, err
	}
	had, err := was.ask(then)
	if err != nil {
		return nil, err
	}
	var out []ingestion.Supposition
	on := turnedOn(before.b.api, after.b.api)
	for i, h := range holes {
		if is[i].level == closedHole || h.what == "" && is[i].level == openHole {
			continue // nobody gets in, or the state itself says who does
		}
		node, why := p.api(h.api), []string{h.why}
		if elsewhere := now.elsewhere[h.api]; h.what == "" {
			why = []string{elsewhere}
		} else if is[i].level == openElsewhere && h.calls != nil {
			why = append(why, elsewhere)
		}
		var old hole
		var led []lead
		switch j := which[i]; {
		case j < 0 || had[j].level < is[i].level:
		case on[h.api] != "":
			why = append(why, on[h.api])
		default:
			old, led = then[j], was.leads(then[j], had[j])
		}
		leads := now.leads(h, is[i])
		for _, l := range leads {
			s := ingestion.Supposition{After: now.part(h, l)}
			if l.beyond && l.to != "" {
				s.Node, s.Of = l.to, ingestion.Reach
			}
			if slices.Contains(led, l) {
				s.Before = was.part(old, l)
				// The estate says where an API leads as long as the plan leaves its reach as it was.
				if s.Node == "" && replaced[node] == "" && (asItWas[node] || !after.closed(node)) {
					s.Node, s.Of = node, ingestion.Reach
				}
			}
			for _, s.Why = range why {
				out = append(out, s)
			}
		}
		for _, l := range led {
			if !slices.Contains(leads, l) {
				out = append(out, ingestion.Supposition{Before: was.part(old, l)})
			}
		}
	}
	return out, nil
}

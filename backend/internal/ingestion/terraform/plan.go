package terraform

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// The plan as `terraform show -json` writes it - the documented machine-readable format
// (https://developer.hashicorp.com/terraform/internals/json-format), read as far as this
// package needs it. Everything else in the document is ignored.
type planJSON struct {
	FormatVersion   string           `json:"format_version"`
	PlannedValues   *valuesRoot      `json:"planned_values"`
	PriorState      *stateJSON       `json:"prior_state"`
	ResourceChanges []resourceChange `json:"resource_changes"`
	Configuration   *configRoot      `json:"configuration"`
	Timestamp       string           `json:"timestamp"`
	// TerraformVersion is the version that wrote the plan; RelevantAttributes, the
	// attributes of resources the plan's changes are built from, followed through local
	// values, variables and module outputs, which Terraform writes from 1.2 on and leaves
	// out when there are none (markKept).
	TerraformVersion   string         `json:"terraform_version"`
	RelevantAttributes []relevantAttr `json:"relevant_attributes"`
	// Variables are the root module's input variables, with the values planned with.
	Variables map[string]struct {
		Value any `json:"value"`
	} `json:"variables"`
	// Errored says that Terraform stopped before it had planned everything.
	Errored bool `json:"errored"`
}

// relevantAttr is an attribute the plan's changes are built from: a resource instance's
// address, and the path to the attribute in it.
type relevantAttr struct {
	Resource  string `json:"resource"`
	Attribute []any  `json:"attribute"`
}

type stateJSON struct {
	Values *valuesRoot `json:"values"`
}

type valuesRoot struct {
	RootModule valuesModule `json:"root_module"`
}

type valuesModule struct {
	Address      string           `json:"address"`
	Resources    []valuesResource `json:"resources"`
	ChildModules []valuesModule   `json:"child_modules"`
}

type valuesResource struct {
	Address      string         `json:"address"`
	Mode         string         `json:"mode"`
	Type         string         `json:"type"`
	Name         string         `json:"name"`
	Index        any            `json:"index"`
	ProviderName string         `json:"provider_name"`
	Values       map[string]any `json:"values"`
	// DeposedKey marks an object the resource has left behind, still to be destroyed.
	DeposedKey string `json:"deposed_key"`
}

type resourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address"`
	Mode          string `json:"mode"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	Index         any    `json:"index"`
	// Deposed marks a change to an object the resource has left behind, not to the one it
	// has now.
	Deposed string `json:"deposed"`
	Change  struct {
		Actions      []string       `json:"actions"`
		AfterUnknown map[string]any `json:"after_unknown"`
	} `json:"change"`
}

type configRoot struct {
	ProviderConfig map[string]struct {
		Name        string                     `json:"name"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"provider_config"`
	RootModule configModule `json:"root_module"`
}

type configModule struct {
	Resources   []configResource      `json:"resources"`
	ModuleCalls map[string]moduleCall `json:"module_calls"`
	Outputs     map[string]struct {
		Expression json.RawMessage `json:"expression"`
		Sensitive  bool            `json:"sensitive"`
	} `json:"outputs"`
	Variables map[string]struct {
		Default   any  `json:"default"`
		Sensitive bool `json:"sensitive"`
	} `json:"variables"`
}

type configResource struct {
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	// ProviderConfigKey is the provider configuration it is planned with, as
	// provider_config names it: aws, aws.data - the one a module is passed, or inherits.
	ProviderConfigKey string                     `json:"provider_config_key"`
	Expressions       map[string]json.RawMessage `json:"expressions"`
	// ForEachExpression is what for_each is written from: what each.value is (eachKnown).
	ForEachExpression json.RawMessage `json:"for_each_expression"`
}

type moduleCall struct {
	Expressions       map[string]json.RawMessage `json:"expressions"`
	ForEachExpression json.RawMessage            `json:"for_each_expression"`
	Module            configModule               `json:"module"`
}

// expression is one attribute's expression in the configuration: a constant, or the
// references it is built from. A nested block is a list of maps of expressions instead.
type expression struct {
	References    []string `json:"references"`
	ConstantValue any      `json:"constant_value"`
}

// View is which state of the configuration's resources is read: as they are before the
// plan is applied, or as the plan leaves them.
type View int

const (
	// Prior is the state the plan starts from: what is deployed now.
	Prior View = iota
	// Planned is the state the plan would leave.
	Planned
)

// Resource is one resource instance of the plan, in one view.
type Resource struct {
	// Address is the instance's full address, module path and index included:
	// module.app.aws_instance.this["a"].
	Address string
	// Module is the module instance it lives in ("" for the root), keys included:
	// module.app["eu"].
	Module string
	Mode   string // managed | data
	Type   string
	Name   string
	Index  any
	// Values are the attributes known in this view. An attribute known only after apply
	// is absent here and present in Unknown.
	Values  map[string]any
	Unknown map[string]any
	// Actions are what the plan does to it (planned view): create, update, delete,
	// no-op, read, forget.
	Actions []string
	// asItWas marks one the plan leads to as it was, without saying so (leave): what the
	// configuration writes of it now is not what it will be.
	asItWas bool
}

// Managed reports whether the configuration manages it, as opposed to reading it.
func (r *Resource) Managed() bool { return r.Mode == "managed" }

// Changed reports whether the plan changes it.
func (r *Resource) Changed() bool {
	for _, a := range r.Actions {
		if a != "no-op" && a != "read" {
			return true
		}
	}
	return false
}

// Plan is a parsed plan, with the configuration it came from.
type Plan struct {
	Timestamp time.Time
	// Account and Region are what the plan's resources say about where they live, unless
	// the caller said so first (see Read).
	Account, Region string
	readIn, apisIn  string // the Region the account was read in, and the one its APIs were, where they were

	views  map[View][]*Resource
	byAddr map[View]map[string]*Resource
	byType map[View]map[string][]*Resource
	// byRef is each view's resources by what a reference names: mode, module, type, name;
	// byKey, by that and the instance key a reference names one of them by, [0] or ["a"].
	byRef   map[View]map[string][]*Resource
	byKey   map[View]map[string][]*Resource
	config  map[string]*configModule // by module path without instance keys
	calls   map[string]*moduleCall   // the call that instantiates a module path
	actions map[string][]string
	// roles is each view's roles by name, and defaultGroups the security group each of its
	// VPCs came with, built on first use (roleARN, adopted).
	roles, defaultGroups map[View]map[string]string
	// account is what a live read of the account says of the identities the plan names and
	// does not define; inPlan the ARNs the plan itself writes such ones by, built on first
	// use (inFull).
	account *identities
	inPlan  map[string]string
	// nameIndexes is, by view, type and attribute, the names the plan gives and one it
	// leaves unsettled, built on first use (mayName).
	nameIndexes map[namedKey]*nameIndex
	// walked is how many resources Resources has handed out: what the parts of the reader
	// have cost in walking the plan, counted so that a test can tell, without a clock, that
	// it grows with the plan and not with its square (TestReadingAPlanGrowsWithItsSize).
	walked int

	// What following references needs, looked up rather than searched: a plan is its
	// author's to write, and a search repeated for each reference costs the square of it.
	//
	// declared is each configuration block by module path (without instance keys) and
	// address (configOf); instances each view's module instances by their path without
	// instance keys, sorted (moduleInstances), built on first use; blocks the
	// configuration's lists of nested blocks, parsed once (refsOf); specifics and targets
	// the references of each expression to follow, worked out once for all the instances
	// of its block (specific, targetRefs).
	declared  map[declKey]*configResource
	instances map[View]map[string][]string
	blocks    map[exprKey]blockList
	specifics map[exprKey]parsedRefs
	targets   map[*configResource][]string
	// referents are the references written, each parsed once (resolveOne).
	referents map[string]referent
	// followed is what each reference has been followed to, by where it was written and
	// how deep (resolveOne): references that meet again are followed once, not once for
	// each way of reaching them.
	followed map[followKey][]any
	// resolved is what an expression's references, all of them, are followed to from a
	// module instance at a depth (resolvedFor): the expression is its block's, the same for
	// every instance of the block that reads it.
	resolved map[resolvedKey][]any
	// vars are the root module's variables, as the plan holds their values; constants the
	// expressions written as one, read once (constant).
	vars      map[string]any
	constants map[exprKey]constVal
	// providers are the expressions of each provider configuration, by its key
	// (defaultTags).
	providers map[string]map[string]json.RawMessage
	regions   map[string]string     // the Region each is known to be set to (saidRegion)
	hidden    map[followKey]unshown // what a reference may name that the plan does not show (notShown)
	// wholes is whether a reference has been followed to all it stands for, by where it was
	// written and how deep (wholeOne): worked out once for every list that names it; and
	// wholeExprs, whether an expression's references all are (wholeAt), once for its block.
	wholes     map[wholeKey]bool
	wholeExprs map[resolvedKey]wholeExpr
	// relevant are the attributes the plan's changes are built from, and relevantSaid
	// whether the plan says which they are (relevantAllKnown). knowns is whether a
	// reference holds a value known when planning (knownOne), and kept whether an
	// attribute is one the provider planned as it was (keptAsItWas), each worked out once.
	relevant     []relevantAttr
	relevantSaid bool
	knowns       map[wholeKey]bool
	kept         map[keptKey]bool
	// cost is what following references has cost, in steps (step); past budget, which
	// grows with the plan's size, the plan is refused (errTooCostly).
	cost, budget int
	// ctx is what the plan is read for, when that can end before the reading does
	// (ParseChangeContext): a request to the gate, whose time runs out or whose caller
	// goes away. Once it has ended nothing more is followed, and stopped says why.
	ctx     context.Context
	stopped error
}

// Read parses a plan. account and region, when given, win over what the plan suggests.
func Read(r io.Reader, account, region string) (*Plan, error) {
	var raw planJSON
	dec := json.NewDecoder(r)
	err := dec.Decode(&raw)
	if err == nil {
		err = ingestion.NothingAfter(dec)
	}
	if err != nil {
		return nil, fmt.Errorf("decode terraform plan: %w", err)
	}
	if raw.PlannedValues == nil && raw.ResourceChanges == nil {
		return nil, fmt.Errorf("not a terraform plan: no planned_values or resource_changes (expected the output of `terraform show -json <planfile>`)")
	}
	if raw.Errored {
		return nil, fmt.Errorf("terraform stopped with an error before it had planned everything, so this plan does not say all it would change: solve that error and plan again")
	}
	p := &Plan{
		views:         map[View][]*Resource{},
		byAddr:        map[View]map[string]*Resource{Prior: {}, Planned: {}},
		byType:        map[View]map[string][]*Resource{Prior: {}, Planned: {}},
		byRef:         map[View]map[string][]*Resource{Prior: {}, Planned: {}},
		byKey:         map[View]map[string][]*Resource{Prior: {}, Planned: {}},
		roles:         map[View]map[string]string{},
		defaultGroups: map[View]map[string]string{},
		nameIndexes:   map[namedKey]*nameIndex{},
		config:        map[string]*configModule{},
		calls:         map[string]*moduleCall{},
		actions:       map[string][]string{},
		declared:      map[declKey]*configResource{},
		instances:     map[View]map[string][]string{},
		blocks:        map[exprKey]blockList{},
		specifics:     map[exprKey]parsedRefs{},
		targets:       map[*configResource][]string{},
		referents:     map[string]referent{},
		followed:      map[followKey][]any{},
		resolved:      map[resolvedKey][]any{},
		vars:          map[string]any{},
		constants:     map[exprKey]constVal{},
		providers:     map[string]map[string]json.RawMessage{},
		regions:       map[string]string{},
		hidden:        map[followKey]unshown{},
		wholes:        map[wholeKey]bool{},
		wholeExprs:    map[resolvedKey]wholeExpr{},
		knowns:        map[wholeKey]bool{},
		kept:          map[keptKey]bool{},
		budget:        followBudget(dec.InputOffset()),
	}
	for name, v := range raw.Variables {
		p.vars[name] = v.Value
	}
	if t, err := time.Parse(time.RFC3339, raw.Timestamp); err == nil {
		p.Timestamp = t.UTC()
	}
	unknown := map[string]map[string]any{}
	for _, rc := range raw.ResourceChanges {
		if rc.Deposed != "" {
			continue
		}
		p.actions[rc.Address] = rc.Change.Actions
		unknown[rc.Address] = rc.Change.AfterUnknown
	}
	// Data sources are read while planning and land in the prior state only; both views
	// see them, since nothing the plan does changes what they read.
	var data []*Resource
	if raw.PriorState != nil && raw.PriorState.Values != nil {
		walkValues(&raw.PriorState.Values.RootModule, func(m string, vr valuesResource) {
			if vr.DeposedKey != "" {
				return
			}
			res := newResource(m, vr)
			if res.Mode == "data" {
				data = append(data, res)
				return
			}
			p.add(Prior, res)
		})
	}
	if raw.PlannedValues != nil {
		walkValues(&raw.PlannedValues.RootModule, func(m string, vr valuesResource) {
			res := newResource(m, vr)
			if res.Mode == "data" {
				return
			}
			res.Unknown = unknown[res.Address]
			res.Actions = p.actions[res.Address]
			p.add(Planned, res)
		})
	}
	p.leave()
	for _, d := range data {
		p.add(Prior, d)
		cp := *d
		p.add(Planned, &cp)
	}
	if raw.Configuration != nil {
		p.indexConfig("", &raw.Configuration.RootModule)
		// What a variable the configuration marks sensitive holds is not read: it is no
		// member to name anywhere, and a list built from it is noted instead (Whole).
		for name, v := range raw.Configuration.RootModule.Variables {
			if v.Sensitive {
				delete(p.vars, name)
			}
		}
		for key, pc := range raw.Configuration.ProviderConfig {
			p.providers[key] = pc.Expressions
		}
	}
	p.relevant = raw.RelevantAttributes
	p.relevantSaid = raw.RelevantAttributes != nil || writesRelevant(raw.TerraformVersion)
	p.markKept()
	p.Account = account
	if p.Account == "" {
		p.Account = p.inferAccount()
	}
	set, known := p.regionSet("aws")
	if !known && region == "" {
		set = cmp.Or(p.inferRegion(), set)
	}
	p.Region = cmp.Or(region, set)
	return p, nil
}

// leave adds to the state the plan leads to what it leaves as it was and does not show there:
// the resources it says nothing about, as a plan made for some targets says nothing of the
// others, and those it forgets, or cannot destroy, which stay in the account.
func (p *Plan) leave() {
	for _, r := range p.views[Prior] {
		actions, said := p.actions[r.Address]
		forgets, shown := contains(actions, "forget") || contains(actions, "delete") && outlives(r), p.byAddr[Planned][r.Address] != nil
		if !forgets && (said || shown) {
			continue
		}
		cp := *r
		cp.asItWas = true
		if !forgets {
			cp.Actions = []string{"no-op"}
			p.add(Planned, &cp)
			continue
		}
		// The configuration names it no longer, and may already have another of its address.
		cp.Actions = []string{"forget"}
		p.views[Planned] = append(p.views[Planned], &cp)
		p.byType[Planned][cp.Type] = append(p.byType[Planned][cp.Type], &cp)
	}
}

// outlives reports whether a resource stays in the account, as it is, when Terraform destroys
// it: what AWS makes with a VPC cannot be deleted, and the provider only stops managing it. So
// it does with the default VPC and its subnets, unless they are to go too (force_destroy).
func outlives(r *Resource) bool {
	switch r.Type {
	case "aws_default_security_group", "aws_default_route_table", "aws_default_network_acl":
		return true
	case "aws_default_vpc", "aws_default_subnet":
		force, _ := r.Values["force_destroy"].(bool)
		return !force
	}
	return false
}

func newResource(module string, vr valuesResource) *Resource {
	values := vr.Values
	if values == nil {
		values = map[string]any{}
	}
	return &Resource{Address: vr.Address, Module: module, Mode: vr.Mode, Type: vr.Type, Name: vr.Name, Index: vr.Index, Values: values}
}

func (p *Plan) add(v View, r *Resource) {
	p.views[v] = append(p.views[v], r)
	p.byAddr[v][r.Address] = r
	p.byType[v][r.Type] = append(p.byType[v][r.Type], r)
	k := refKey(r.Mode, r.Module, r.Type, r.Name)
	p.byRef[v][k] = append(p.byRef[v][k], r)
	if r.Index != nil {
		k = instanceRefKey(k, indexKey(r.Index))
		p.byKey[v][k] = append(p.byKey[v][k], r)
	}
}

func refKey(mode, module, typ, name string) string {
	return mode + "\x00" + module + "\x00" + typ + "\x00" + name
}

// instanceRefKey is refKey for one instance: the resource's, and the key written as a
// reference writes it (indexKey).
func instanceRefKey(resource, key string) string { return resource + "\x00" + key }

// walkValues visits every resource of a module tree with the module instance it lives in.
func walkValues(m *valuesModule, fn func(module string, r valuesResource)) {
	for _, r := range m.Resources {
		fn(m.Address, r)
	}
	for i := range m.ChildModules {
		walkValues(&m.ChildModules[i], fn)
	}
}

func (p *Plan) indexConfig(path string, m *configModule) {
	p.config[path] = m
	for i := range m.Resources {
		// The first of an address, as a search of the module would find it.
		if k := (declKey{path, m.Resources[i].Address}); p.declared[k] == nil {
			p.declared[k] = &m.Resources[i]
		}
	}
	for name, call := range m.ModuleCalls {
		child := "module." + name
		if path != "" {
			child = path + "." + child
		}
		c := call
		p.calls[child] = &c
		p.indexConfig(child, &c.Module)
	}
}

// Resources returns the view's resources of the given types, in address order, those the
// plan forgets before the others: where two write the same thing, the last one read wins. It
// reads only the resources of those types, so a reader asking for one type is not made to
// walk the whole plan each time.
func (p *Plan) Resources(v View, types ...string) []*Resource {
	var out []*Resource
	if len(types) == 0 {
		out = append(out, p.views[v]...)
	}
	seen := map[string]bool{}
	for _, t := range types {
		if !seen[t] {
			seen[t] = true
			out = append(out, p.byType[v][t]...)
		}
	}
	forgotten := func(r *Resource) int {
		if v == Planned && slices.Equal(r.Actions, []string{"forget"}) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(out, func(a, b *Resource) int {
		return cmp.Or(forgotten(a)-forgotten(b), cmp.Compare(a.Address, b.Address))
	})
	p.walked += len(out)
	return out
}

// Changed reports whether the plan changes anything at all.
func (p *Plan) Changed() bool {
	for _, a := range p.actions {
		for _, x := range a {
			if x != "no-op" && x != "read" {
				return true
			}
		}
	}
	return false
}

// keyless strips the instance keys from a module path: module.app["eu"] -> module.app,
// the way the configuration names it.
var instanceKey = regexp.MustCompile(`\[[^\]]*\]`)

func keyless(path string) string { return instanceKey.ReplaceAllString(path, "") }

// configOf is the configuration block a resource instance was declared by.
func (p *Plan) configOf(r *Resource) *configResource {
	if r.asItWas {
		return nil
	}
	want := r.Type + "." + r.Name
	if r.Mode == "data" {
		want = "data." + want
	}
	return p.declared[declKey{keyless(r.Module), want}]
}

// declKey is where a configuration block is declared: its module's path, without instance
// keys, and its address there.
type declKey struct{ module, address string }

// maxDepth bounds how far references are followed. Terraform's own references form no
// cycle, but the plan is input: one written by hand can make two attributes refer to each
// other, and following them without a bound would never end.
const maxDepth = 32

// What following references may cost, in steps (step): one for every stepBytes bytes of
// the plan, and stepFloor more, so that a small plan is not refused for the reader's own
// constant costs.
//
// Each reference is followed once (resolveOne), and each expression once for its block
// (resolvedFor), but what they lead to is handed to every attribute that reads it (handOn),
// and a plan can make that the square of its size: a thousand instances, each in the same
// thousand groups, are a 500 KiB plan and a million values, which took the reader nearly
// four minutes and 195 GiB of allocations. The plans Terraform wrote for the tests take a
// step for every 600 bytes or more; the densest written for them by hand - instances in
// sixteen groups each, the most AWS allows, deep in a module, and nothing else - one for
// every ten. Terraform writes the square too, when one plan creates resources and lists
// them by count.index or each.key: it writes such a reference as the whole resource, so
// vpc_security_group_ids = [aws_security_group.g[count.index].id] puts each instance in
// every group of the block. About 2,500 instances so written, each with its group, reach
// the budget - a 12 MiB plan, read with 5 GiB of allocations - and created by an earlier
// plan, the groups are known and nothing is followed. A single value so written, the
// policy an attachment attaches or the group a rule opens, is worked out once for its
// block and read as unknown: it names no one instance. A plan that takes more than the
// budget is refused (errTooCostly), not read in part, which would answer for a state it
// does not describe.
const (
	stepBytes = 2
	stepFloor = 1 << 16
)

func followBudget(size int64) int { return stepFloor + int(size)/stepBytes }

// step adds a step of following references - a reference followed, a resource it names, a
// value handed back - to what following them has cost: one, and one more for every 64
// bytes it reads, so that a long value handed on often costs what reading it does. It
// reports whether that is still within the budget, and whether what the plan is read for
// is still on: the steps are where reading a plan takes its time, so a request whose time
// is up stops the reading at the next one, not seconds later at the budget.
func (p *Plan) step(bytes int) bool {
	p.cost += 1 + bytes/64
	if p.ctx != nil && p.stopped == nil {
		p.stopped = p.ctx.Err()
	}
	return !p.overBudget()
}

// overBudget reports whether following references has cost more than the budget, or what
// the plan is read for has ended: from then on nothing more is followed, and the plan is
// refused (refusal).
func (p *Plan) overBudget() bool { return p.cost > p.budget || p.stopped != nil }

// stepRefs pays for reading a list of references, a step each, until a step is refused.
func (p *Plan) stepRefs(refs []string) {
	for _, r := range refs {
		if !p.step(len(r)) {
			return
		}
	}
}

// errTooCostly is the reading of a plan whose references lead further than its size
// allows: refused, never read in part. Terraform writes one only when a plan creates
// thousands of resources and lists them by count.index or each.key, and the error says how
// to read it.
var errTooCostly = fmt.Errorf("terraform plan refused: following its references takes more steps than a plan of its size may, one for every %d bytes; a list that names resources the same plan creates by count.index or each.key, such as [aws_security_group.g[count.index].id], is read as all of them for every instance, so create those in an earlier plan, or fewer at a time", stepBytes)

// refusal is why a plan whose reading stopped is not answered: what it was read for has
// ended - the context's error, a deadline passed or a caller gone - or following its
// references took more steps than its size allows (errTooCostly). Either way it was read
// in part, and the part says nothing of the state the plan describes.
func (p *Plan) refusal() error {
	if p.stopped != nil {
		return p.stopped
	}
	return errTooCostly
}

// attr is an attribute of a resource in a view, read depth steps into following
// references: the value when it is known, or, when it is known only after apply, what the
// configuration says it will be built from - another resource's identifier, or a
// placeholder standing for it. The path walks nested blocks: attr(v, r, 0, "route", 0,
// "gateway_id"). The second result is false when nothing can be said: the attribute is
// unknown and its expression cannot be followed (a local value, a function of something
// unknown). Readers do not read it: what it cannot say, it says nothing of (read.go).
func (p *Plan) attr(v View, r *Resource, depth int, path ...any) (any, bool) {
	if len(path) == 0 || depth > maxDepth {
		return nil, false
	}
	known, _ := dig(r.Values, path...)
	if !unknownAt(r.Unknown, path...) {
		return known, known != nil
	}
	// Known only after apply. Its expression's references say what it is built from,
	// which is what it will be only when the expression is a bare reference - an
	// identifier passed along. A document is built by a function of its references, and
	// stays unknown.
	name, _ := path[len(path)-1].(string)
	if !identifierAttr[name] {
		return nil, false
	}
	cfg := p.configOf(r)
	if cfg == nil {
		return nil, false
	}
	expr := exprKey{cfg, pathKey(path)}
	refs, ok := p.specificAt(expr, cfg.Expressions, name, path...)
	if !ok || p.overBudget() {
		return nil, false
	}
	// A list partly known - one group named by its id, one created by the same plan -
	// keeps the elements it has, and the references fill in the rest.
	var vals []any
	if l, ok := known.([]any); ok {
		for _, e := range l {
			if e != nil {
				vals = append(vals, e)
			}
		}
	}
	resolved := p.resolvedFor(v, r.Module, expr, refs, depth)
	if len(vals) == 0 {
		vals = resolved // told apart already
	} else {
		seen := map[string]bool{}
		for _, e := range vals {
			seen[p.valueKey(e)] = true
		}
		for _, x := range resolved {
			if k := p.valueKey(x); !seen[k] {
				seen[k] = true
				vals = append(vals, x)
			}
		}
	}
	switch len(vals) {
	case 0:
		return nil, false
	case 1:
		if isList(r.Values, path...) {
			return []any{vals[0]}, true
		}
		return vals[0], true
	default:
		return vals, true
	}
}

// identifierAttr are the attributes that hold another resource's identifier, name or ARN:
// written in a configuration as a bare reference to it, so that what they will be is
// what that resource's attribute will be.
var identifierAttr = map[string]bool{
	"id": true, "arn": true, "name": true, "bucket": true, "function_name": true, "role": true, "user": true,
	"subnet_id": true, "vpc_id": true, "vpc_security_group_ids": true, "security_groups": true,
	"security_group_id": true, "source_security_group_id": true, "referenced_security_group_id": true,
	"route_table_id": true, "gateway_id": true, "nat_gateway_id": true, "transit_gateway_id": true,
	"vpc_peering_connection_id": true, "egress_only_gateway_id": true, "network_interface_id": true, "network_interface": true,
	"instance": true, "instance_id": true, "roles": true, "users": true, "allocation_id": true, "iam_instance_profile": true,
	"policy_arn": true, "permissions_boundary": true, "managed_policy_arns": true, "source_arn": true,
	"registry_arn":           true,
	"default_route_table_id": true, "main_route_table_id": true, "default_security_group_id": true, "default_network_acl_id": true,
	"network_acl_id": true, "subnet_ids": true, "subnets": true,
	"load_balancer_arn": true, "listener_arn": true, "target_group_arn": true, "target_id": true,
	"cluster": true, "task_definition": true, "task_role_arn": true,
	"rest_api_id": true, "resource_id": true, "parent_id": true, "api_id": true, "uri": true, "integration_uri": true, "authorizer_uri": true, "target": true,
	"cluster_name": true, "role_arn": true, "principal_arn": true,
}

// attrTypes are the resource types an identifier attribute can point at. A reference to
// another type - an argument of a function the attribute is computed with, or another
// route's target in a block written as one expression - is not what it holds.
var attrTypes = map[string][]string{
	"gateway_id":                   {"aws_internet_gateway", "aws_vpn_gateway"},
	"nat_gateway_id":               {"aws_nat_gateway"},
	"transit_gateway_id":           {"aws_ec2_transit_gateway"},
	"vpc_peering_connection_id":    {"aws_vpc_peering_connection"},
	"egress_only_gateway_id":       {"aws_egress_only_internet_gateway"},
	"subnet_id":                    {"aws_subnet", "aws_default_subnet"},
	"route_table_id":               {"aws_route_table", "aws_default_route_table", "aws_vpc"},
	"default_route_table_id":       {"aws_vpc"},
	"vpc_id":                       {"aws_vpc", "aws_default_vpc"},
	"instance":                     {"aws_instance"},
	"instance_id":                  {"aws_instance"},
	"security_groups":              {"aws_security_group", "aws_default_security_group", "aws_vpc"},
	"vpc_security_group_ids":       {"aws_security_group", "aws_default_security_group", "aws_vpc"},
	"security_group_id":            {"aws_security_group", "aws_default_security_group", "aws_vpc"},
	"source_security_group_id":     {"aws_security_group", "aws_default_security_group", "aws_vpc"},
	"referenced_security_group_id": {"aws_security_group", "aws_default_security_group", "aws_vpc"},
	"iam_instance_profile":         {"aws_iam_instance_profile"},
	"role":                         {"aws_iam_role"},
	"roles":                        {"aws_iam_role"},
	"users":                        {"aws_iam_user"},
	"user":                         {"aws_iam_user"},
	"bucket":                       {"aws_s3_bucket"},
	"function_name":                {"aws_lambda_function"},
	"network_acl_id":               {"aws_network_acl", "aws_default_network_acl", "aws_vpc"},
	"subnet_ids":                   {"aws_subnet", "aws_default_subnet"},
	"subnets":                      {"aws_subnet", "aws_default_subnet"},
	"load_balancer_arn":            {"aws_lb", "aws_alb"},
	"listener_arn":                 {"aws_lb_listener", "aws_alb_listener"},
	"target_group_arn":             {"aws_lb_target_group", "aws_alb_target_group"},
	"target_id":                    {"aws_instance", "aws_lambda_function", "aws_lb", "aws_alb"},
	"cluster":                      {"aws_ecs_cluster"},
	"task_definition":              {"aws_ecs_task_definition"},
	"task_role_arn":                {"aws_iam_role"},
	"rest_api_id":                  {"aws_api_gateway_rest_api"},
	"resource_id":                  {"aws_api_gateway_resource", "aws_api_gateway_rest_api"},
	"parent_id":                    {"aws_api_gateway_resource", "aws_api_gateway_rest_api"},
	"api_id":                       {"aws_apigatewayv2_api"},
	"uri":                          {"aws_lambda_function"},
	"integration_uri":              {"aws_lambda_function", "aws_lb_listener", "aws_alb_listener", "aws_service_discovery_service"},
	"authorizer_uri":               {"aws_lambda_function"},
	"registry_arn":                 {"aws_service_discovery_service"},
	"target":                       {"aws_lambda_function"},
	"cluster_name":                 {"aws_eks_cluster"},
	"role_arn":                     {"aws_iam_role"},
	"principal_arn":                {"aws_iam_role", "aws_iam_user"},
}

// fitting keeps the references that can be what attr holds: those to a resource of a
// type it points at, and those through a variable or a module output, whose type cannot
// be told here.
func fitting(refs []string, attr string) []string {
	types, ok := attrTypes[attr]
	if !ok {
		return refs
	}
	var out []string
	for _, r := range refs {
		steps := refStep.FindAllString(r, -1)
		if len(steps) == 0 {
			continue
		}
		typ := steps[0]
		if typ == "data" && len(steps) > 1 {
			typ = steps[1]
		}
		if typ == "var" || typ == "module" {
			out = append(out, r)
			continue
		}
		for _, t := range types {
			if typ == t {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// heldAttr is the attribute of the resource an identifier attribute points at that it
// holds, where that is not the resource's id: by the attribute - or by the attribute of one
// type, aws_lambda_function.role - and the type it points at. A function's role is the
// role's ARN, where a profile's is its name; the route table a route is added to, named
// through its VPC, is the VPC's main table, not the VPC.
var heldAttr = map[string]map[string]string{
	"uri":                          {"aws_lambda_function": "invoke_arn"},
	"integration_uri":              {"aws_lambda_function": "invoke_arn", "aws_service_discovery_service": "arn"},
	"authorizer_uri":               {"aws_lambda_function": "invoke_arn"},
	"registry_arn":                 {"aws_service_discovery_service": "arn"},
	"target":                       {"aws_lambda_function": "arn"},
	"target_id":                    {"aws_lambda_function": "arn"},
	"task_role_arn":                {"aws_iam_role": "arn"},
	"role_arn":                     {"aws_iam_role": "arn"},
	"principal_arn":                {"aws_iam_role": "arn", "aws_iam_user": "arn"},
	"aws_lambda_function.role":     {"aws_iam_role": "arn"},
	"resource_id":                  {"aws_api_gateway_rest_api": "root_resource_id"},
	"parent_id":                    {"aws_api_gateway_rest_api": "root_resource_id"},
	"route_table_id":               {"aws_vpc": "main_route_table_id"},
	"default_route_table_id":       {"aws_vpc": "default_route_table_id"},
	"network_acl_id":               {"aws_vpc": "default_network_acl_id"},
	"default_network_acl_id":       {"aws_vpc": "default_network_acl_id"},
	"security_groups":              {"aws_vpc": "default_security_group_id"},
	"vpc_security_group_ids":       {"aws_vpc": "default_security_group_id"},
	"security_group_id":            {"aws_vpc": "default_security_group_id"},
	"source_security_group_id":     {"aws_vpc": "default_security_group_id"},
	"referenced_security_group_id": {"aws_vpc": "default_security_group_id"},
}

// held names, in the references a resource of type typ builds attr from, the attribute of
// what they point at that attr holds. Terraform writes aws_iam_role.r[count.index].arn - an
// index that is an expression - as the resource alone, aws_iam_role.r, and so it writes a
// splat or a for expression over it: the attribute is gone. Followed as written, such a
// reference reads the resource's id, which is what most identifier attributes hold, and is
// another value for the rest: a role's name where a function holds its ARN, which names
// no role the graph has. A reference no other one extends (mostSpecific) and that names
// no attribute is one of those, and is read as the attribute attr holds (heldAttr): the
// one the configuration can have written there without AWS refusing it, or one naming the
// same thing - an invoke ARN and a function ARN name the same function.
func held(refs []string, typ, attr string) []string {
	byType := heldAttr[typ+"."+attr]
	if byType == nil {
		byType = heldAttr[attr]
	}
	if byType == nil {
		return refs
	}
	var out []string // a copy, made at the first reference completed: refs is remembered
	for i, ref := range refs {
		a := ""
		steps := refStep.FindAllString(ref, -1)
		t := 0
		if len(steps) > 0 && steps[0] == "data" {
			t = 1
		}
		// The resource alone, or one instance of it: type, name and perhaps a key.
		if n := len(steps) - t; n == 2 || (n == 3 && strings.HasPrefix(steps[t+2], "[")) {
			a = byType[steps[t]]
		}
		switch {
		case a != "":
			if out == nil {
				out = append([]string(nil), refs[:i]...)
			}
			out = append(out, ref+"."+a)
		case out != nil:
			out = append(out, ref)
		}
	}
	if out == nil {
		return refs
	}
	return out
}

// str is attr for a single string, "" when there is none - known only after apply, or not
// there at all, which it does not tell apart (Single does). A placeholder built from another
// attribute reads it (arnAt), depth steps into following references.
func (p *Plan) str(v View, r *Resource, depth int, path ...any) string {
	x, _ := p.attr(v, r, depth, path...)
	switch t := x.(type) {
	case string:
		return t
	case []any:
		if len(t) == 1 {
			s, _ := t[0].(string)
			return s
		}
	}
	return ""
}

// strs is attr for a list of strings (a single string counts as a list of one), nil when
// there is none (Members and All say whether that is settled).
func (p *Plan) strs(v View, r *Resource, path ...any) []string {
	x, _ := p.attr(v, r, 0, path...)
	var out []string
	switch t := x.(type) {
	case string:
		if t != "" {
			out = append(out, t)
		}
	case []any:
		if unknownAt(r.Unknown, path...) && !p.handOn(t) {
			return nil
		}
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// handOn pays for handing on a list built by following references (step), a step for each
// of its values: the list is worked out once for its block (resolvedFor), and handed on
// for nothing, it would cost nothing to hand to every reader - a thousand instances, each
// in the same thousand groups, are a million values handed on, which no index makes fewer.
// It reports whether that is still within the budget, and stops paying once it is not.
func (p *Plan) handOn(l []any) bool {
	for _, e := range l {
		s, _ := e.(string)
		if !p.step(len(s)) {
			return false
		}
	}
	return true
}

// Known reports whether an attribute is settled in this view: known now, or known to be
// built from something the plan can name.
func (p *Plan) Known(v View, r *Resource, path ...any) bool {
	_, ok := p.attr(v, r, 0, path...)
	if ok {
		return true
	}
	return !unknownAt(r.Unknown, path...)
}

// resolvedFor is resolveAll for the references of an expression (specific), worked out once
// for every instance of its block that reads it from the same module instance at the same
// depth. A block's instances share its expressions, so what one refers to by count.index
// or each.key - which Terraform lists as the whole resource, aws_instance.web, whatever
// the index is - leads each of them to every instance of that resource, the same values
// for all. Worked out for each instance, a plan that creates n of each and attaches them by
// key cost the square of n, all of it to hand each instance a list of n that names no
// single one (str); a list read whole is handed on, and paid for, by strs.
func (p *Plan) resolvedFor(v View, module string, expr exprKey, refs []string, depth int) []any {
	k := resolvedKey{v, module, expr, depth}
	vals, done := p.resolved[k]
	if !done {
		vals = p.resolveAll(v, module, refs, depth)
		p.resolved[k] = vals
	}
	return vals
}

// resolvedKey is an expression's references followed: in which view, from which module
// instance, how deep.
type resolvedKey struct {
	v      View
	module string
	expr   exprKey
	depth  int
}

// Single is str for a value a reader stands on one of - the group a rule lets in, the
// subnet an association covers - and whether the plan settles it. It does not when the
// value is known only after apply and the configuration builds it from references that
// name none of the plan's resources, or more than one: a reference by count.index or
// each.key, which the plan records as the whole resource, names every instance. A reader
// notes what it then drops, so that a run finding no route through it says it cannot
// tell rather than that there is none. A value the configuration does not write is the
// provider's to fill, and AWS leaves these empty - an instance's profile, the source
// group of a rule that admits addresses - however the plan marks them.
func (p *Plan) Single(v View, r *Resource, path ...any) (s string, settled bool) {
	s = p.str(v, r, 0, path...)
	if s != "" || !unknownAt(r.Unknown, path...) {
		return s, true
	}
	return "", !p.written(r, path...)
}

// Members is strs for a list a reader applies a restriction to - the subnets a network ACL
// covers, the policies attached to a role, the roles a policy is attached to - and whether
// the plan settles what it holds. Known only after apply, it does when each reference the
// configuration builds it from names one member by its identifier (named):
// [aws_subnet.a.id, aws_subnet.b.id]. Other references name what the list may hold, not
// what it holds: a slice of a splat, slice(aws_subnet.s[*].id, 0, 1), is written as the
// whole resource, as the splat is; a reference by count.index names every instance; a
// variable, a local value or a module output can be a list cut short, and a condition
// picks one list of several. Read through them, the list may hold more than it will. More
// of what only lets in errs toward reporting a route; more of what restricts can close one
// that stays open, so a reader notes what it then applies.
func (p *Plan) Members(v View, r *Resource, path ...any) (l []string, settled bool) {
	l = p.strs(v, r, path...)
	if !unknownAt(r.Unknown, path...) {
		return l, true
	}
	cfg := p.configOf(r)
	if cfg == nil {
		return l, false
	}
	refs, ok := p.refsOf(cfg, cfg.Expressions, path...)
	if !ok {
		return l, !p.unshown(r, cfg, path...) // not written: the provider's to fill
	}
	attr, _ := path[len(path)-1].(string)
	return l, p.named(v, r.Module, mostSpecific(refs), attr)
}

// memberRefs are, for a list a reader applies a restriction to, the resources a member is
// one of and the attributes that name one.
var memberRefs = map[string]struct{ types, attrs []string }{
	"subnet_ids":          {[]string{"aws_subnet", "aws_default_subnet"}, []string{"id"}},
	"managed_policy_arns": {[]string{"aws_iam_policy"}, []string{"arn", "id"}},
	"roles":               {[]string{"aws_iam_role"}, []string{"name", "id"}},
	"users":               {[]string{"aws_iam_user"}, []string{"name", "id"}},
}

// named reports whether each of an expression's references, written relative to a module
// instance, names one member of the list at attr: an attribute that names a resource the
// list holds (memberRefs), of one instance the view has - aws_subnet.a.id, or
// aws_subnet.a[0].id where the subnets are counted.
func (p *Plan) named(v View, module string, refs []string, attr string) bool {
	m, ok := memberRefs[attr]
	if !ok {
		return false
	}
	for _, ref := range refs {
		steps := refStep.FindAllString(ref, -1)
		if len(steps) > 0 && steps[0] == "data" {
			steps = steps[1:]
		}
		key := ""
		if len(steps) == 4 && strings.HasPrefix(steps[2], "[") {
			key, steps = steps[2], []string{steps[0], steps[1], steps[3]}
		}
		if len(steps) != 3 || !slices.Contains(m.types, steps[0]) || !slices.Contains(m.attrs, steps[2]) {
			return false
		}
		t, _ := parseRef(ref)
		n := 0
		for _, res := range p.byRef[v][refKey(t.kind, module, t.typ, t.name)] {
			if key == "" || indexKey(res.Index) == key {
				n++
			}
		}
		if n != 1 {
			return false
		}
	}
	return true
}

// written reports whether the configuration builds the attribute at path, or may: with
// any expression the plan shows there (shown) - references; functions of none, uuid() or
// timestamp(), which the plan writes as an expression holding neither references nor a
// constant; blocks, beside which a dynamic block can stand - and wherever the plan's
// configuration does not show what it writes: a resource whose configuration the plan does
// not hold may write anything, and so may a dynamic block (unshown). Asked only of a value
// known only after apply: written, it is the configuration's, and not the provider's to
// fill. Where an expression has references the plan shows it, so they are not parsed here:
// asked of each instance of a block, that cost the square of the references it shares.
func (p *Plan) written(r *Resource, path ...any) bool {
	cfg := p.configOf(r)
	if cfg == nil || p.shown(cfg, path...) {
		return true
	}
	return p.unshown(r, cfg, path...)
}

// shown reports whether the configuration writes an expression at path, whatever it holds:
// references, a constant, a function of none, blocks, or one expression for a whole list
// of them.
func (p *Plan) shown(cfg *configResource, path ...any) bool {
	exprs, top := cfg.Expressions, true
	for len(path) > 0 {
		name, isName := path[0].(string)
		raw, set := exprs[name]
		if !isName || !set {
			return false
		}
		if len(path) == 1 {
			return true
		}
		var l blockList
		if top {
			k := exprKey{cfg, pathKey(path[:1])}
			var done bool
			if l, done = p.blocks[k]; !done {
				l = parseBlocks(raw)
				p.blocks[k] = l
			}
		} else {
			l = parseBlocks(raw)
		}
		if l.asAttr {
			return true // one expression writes all of it
		}
		i, isIndex := path[1].(int)
		if !isIndex || i < 0 || i >= len(l.blocks) {
			return false
		}
		exprs, path, top = l.blocks[i], path[2:], false
	}
	return true
}

// unshown reports whether the configuration writes the value at path, known only after
// apply, where the plan's configuration does not show it: in a dynamic block, which it
// leaves out. So it is in a block no provider fills (configuredBlocks) that the
// configuration does not show, and in an element of a list of blocks that it does not
// show, beside the blocks it does or in their place: a provider fills a list of blocks
// whole - all of it known, or none of it - so an element the plan holds with a value known
// only after apply in it was written by the configuration, from references the plan
// leaves out with the block. In a block written as it is, the same holds of the blocks in
// it. A list written as one attribute shows its references, or is a constant, known.
func (p *Plan) unshown(r *Resource, cfg *configResource, path ...any) bool {
	if name, _ := path[0].(string); configuredBlocks[r.Type][name] {
		if _, shown := cfg.Expressions[name]; !shown {
			return true
		}
	}
	values, exprs, top := any(r.Values), cfg.Expressions, true
	for len(path) >= 3 {
		name, isName := path[0].(string)
		i, isIndex := path[1].(int)
		element, held := dig(values, name, i)
		if _, isBlock := element.(map[string]any); !isName || !isIndex || !held || !isBlock {
			return false
		}
		raw, shown := exprs[name]
		if !shown {
			return true
		}
		var l blockList
		if top {
			k := exprKey{cfg, pathKey(path[:1])}
			var done bool
			if l, done = p.blocks[k]; !done {
				l = parseBlocks(raw)
				p.blocks[k] = l
			}
		} else {
			l = parseBlocks(raw)
		}
		if i >= len(l.blocks) {
			return true // past the blocks written as they are
		}
		values, exprs, path, top = element, l.blocks[i], path[2:], false
	}
	return false
}

// configuredBlocks are blocks no provider fills: a listener's actions, an ECS service's
// network and load balancers. Known only after apply, they come from the configuration -
// from a dynamic block whose for_each is known only after apply, which the plan's
// configuration leaves out - and so does what is in them. Blocks the provider fills when
// the configuration leaves them out, a route table's routes or a security group's rules,
// are not among them: the plan cannot tell those from a dynamic block.
var configuredBlocks = map[string]map[string]bool{
	"aws_lb_listener":       {"default_action": true},
	"aws_alb_listener":      {"default_action": true},
	"aws_lb_listener_rule":  {"action": true},
	"aws_alb_listener_rule": {"action": true},
	"aws_ecs_service":       {"network_configuration": true, "load_balancer": true},
	// A VPC's default ACL keeps only the entries the configuration writes: the provider
	// removes the others.
	"aws_default_network_acl": {"ingress": true, "egress": true},
}

// namedKey is a view, a type and the attribute its resources are named by.
type namedKey struct {
	v         View
	typ, attr string
}

// nameIndex is, for a namedKey, the names the plan's resources give there, and one whose
// name there is unsettled.
type nameIndex struct {
	known     map[string]bool
	unsettled string
}

// mayName is, for a name a literal gives a resource of type typ - the instance profile an
// instance names, the function a URL opens - that none of the plan's resources has, one
// of them whose name (at attr) is unsettled: once applied, the literal may name it. Read
// as a resource the plan does not hold, the literal loses the route through the one it may
// be, so a reader notes it. "" when the name is one the plan gives, or none is unsettled.
// Worked out once per view, type and attribute: every lookup that misses asks.
func (p *Plan) mayName(v View, typ, attr, name string) string {
	if name == "" {
		return ""
	}
	k := namedKey{v, typ, attr}
	ix, done := p.nameIndexes[k]
	if !done {
		ix = &nameIndex{known: map[string]bool{}}
		for _, r := range p.Resources(v, typ) {
			if s, _ := r.Values[attr].(string); s != "" {
				ix.known[s] = true
			} else if ix.unsettled == "" && r.Managed() && p.unsettled(r, attr) {
				ix.unsettled = r.Address
			}
		}
		p.nameIndexes[k] = ix
	}
	if ix.unsettled == "" || ix.known[name] {
		return ""
	}
	return ix.unsettled
}

// lambdaNameIn is the name of the Lambda function an ARN or a URI names - a target's ARN,
// an integration's URI - or "" when it names none.
func lambdaNameIn(s string) string {
	_, name, ok := strings.Cut(s, ":function:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(name, "/:"); i >= 0 {
		name = name[:i]
	}
	return name
}

// unsettled reports whether the value at path is known only after apply and the
// configuration writes it from references (written): what it will hold is the
// configuration's, not the provider's to fill. A reader that reads such a value as absent
// - a route table with no routes, a service with no network of its own, a listener with no
// action - and goes on notes it, since what it will hold can open a route; dropped without
// a note, a plan whose route runs through it passes. TestAValueMadeUnknownNeverPasses
// finds the readers that do.
func (p *Plan) unsettled(r *Resource, path ...any) bool {
	return unknownAt(r.Unknown, path...) && p.written(r, path...)
}

// Whole reports whether a list a reader reads members from is all there in this view:
// known now, not written by the configuration (the provider's to fill), or built from
// references each followed to all it stands for (wholeOne). What the reader cannot follow
// - a local value, each.value, a module's output picked by an expression, a data source
// read only at apply, a resource of a type the list does not hold - stands for members
// missing from what it reads. A list that lets in, an instance's security groups or a load
// balancer's subnets, read without them can hide a route; so can one that restricts,
// missing what it will hold. A reader notes either.
func (p *Plan) Whole(v View, r *Resource, path ...any) bool {
	if !unknownAt(r.Unknown, path...) {
		return true
	}
	if w := p.wholeAt(v, r, 0, path...); w.written {
		return w.whole
	}
	return !p.written(r, path...) // the provider's to fill, or written where the plan does not show it
}

// wholeExpr is, for an attribute known only after apply, whether the configuration writes
// it from references, or may - one whose configuration the plan does not hold may write
// anything - and if so whether each is followed to all it stands for.
type wholeExpr struct{ whole, written bool }

// wholeAt is wholeExpr for the attribute at path, worked out once for every instance of its
// block that reads it from the same module instance at the same depth, as resolvedFor
// works out what its references lead to: a block's instances share its expressions.
func (p *Plan) wholeAt(v View, r *Resource, depth int, path ...any) wholeExpr {
	cfg := p.configOf(r)
	if cfg == nil || depth > maxDepth || p.overBudget() {
		return wholeExpr{false, true}
	}
	k := resolvedKey{v, r.Module, exprKey{cfg, pathKey(path)}, depth}
	w, done := p.wholeExprs[k]
	if !done {
		w = wholeExpr{true, false}
		if refs, ok := p.refsOf(cfg, cfg.Expressions, path...); ok {
			p.stepRefs(refs)
			w.written = true
			attr, _ := path[len(path)-1].(string)
			types := attrTypes[attr]
			if len(path) > 1 && p.blocks[exprKey{cfg, pathKey(path[:1])}].asAttr {
				types = nil // blocks written as one attribute share its references
			}
			for _, ref := range mostSpecific(refs) {
				if !ofTypes(ref, types) || !p.wholeOne(v, r.Module, ref, depth+1) {
					w.whole = false
					break
				}
			}
		}
		p.wholeExprs[k] = w
	}
	return w
}

// ofTypes reports whether a reference can hold members of a list of the given types: a
// resource or data source of one of them, or what is not a resource at all. With no types,
// any.
func ofTypes(ref string, types []string) bool {
	steps := refStep.FindAllString(ref, -1)
	if len(types) == 0 || len(steps) < 2 {
		return true
	}
	typ := steps[0]
	switch typ {
	case "var", "module", "local", "each", "count", "path", "self", "terraform":
		return true
	case "data":
		typ = steps[1]
	}
	return slices.Contains(types, typ)
}

// wholeKey is a reference asked about (wholeOne): in which view, from which module
// instance, how deep.
type wholeKey struct {
	v      View
	module string
	ref    string
	depth  int
}

// wholeOne reports whether a reference, written relative to a module instance, is
// followed to all it stands for, once for each place it is written and depth, as
// resolveOne follows it.
func (p *Plan) wholeOne(v View, module, ref string, depth int) bool {
	if depth > maxDepth || !p.step(len(module)+len(ref)) {
		return false
	}
	k := wholeKey{v, module, ref, depth}
	w, done := p.wholes[k]
	if !done {
		w = p.wholeRef(v, module, ref, depth)
		p.wholes[k] = w
	}
	return w
}

func (p *Plan) wholeRef(v View, module, ref string, depth int) bool {
	steps := refStep.FindAllString(ref, -1)
	if len(steps) == 0 {
		return true
	}
	switch steps[0] {
	case "count", "path", "terraform", "self":
		return true // an index, a path or a name: what picks members, read as such
	case "each":
		return len(steps) > 1 && steps[1] == "key"
	}
	t, parsed := p.referents[ref]
	if !parsed {
		t, _ = parseRef(ref)
		p.referents[ref] = t
	}
	switch t.kind {
	case "":
		return false // a local value, or a module's instance picked by an expression
	case "var":
		if module == "" {
			_, ok := p.vars[t.name]
			return ok
		}
		call := p.calls[keyless(module)]
		if call == nil {
			return false
		}
		refs, ok := p.specific(call, call.Expressions, "", t.name)
		if !ok {
			_, ok := p.passed(call, t.name) // a constant or the variable's default
			return ok
		}
		for _, r := range refs {
			if !p.wholeOne(v, parentModule(module), r, depth+1) {
				return false
			}
		}
		return true
	case "module":
		childBase := "module." + t.name
		if module != "" {
			childBase = module + "." + childBase
		}
		m := p.config[keyless(childBase)]
		if m == nil {
			return false
		}
		out, ok := m.Outputs[t.attr]
		if !ok {
			return false
		}
		exprs := map[string]json.RawMessage{t.attr: out.Expression}
		refs, ok := p.specific(m, exprs, "", t.attr)
		if !ok {
			_, ok := p.constant(m, exprs, t.attr)
			return ok && !out.Sensitive
		}
		for _, inst := range p.moduleInstances(v, childBase, t.key) {
			for _, r := range refs {
				if !p.wholeOne(v, inst, r, depth+1) {
					return false
				}
			}
		}
		return true
	}
	instances := p.byRef[v][refKey(t.kind, module, t.typ, t.name)]
	if t.key != "" {
		instances = p.byKey[v][instanceRefKey(refKey(t.kind, module, t.typ, t.name), t.key)]
	}
	if len(instances) == 0 {
		// None in the view: a resource counted to none holds nothing, but a data source
		// not read while planning is read at apply, and what it holds is not in the plan.
		return t.kind != "data"
	}
	for _, inst := range instances {
		if !p.step(0) {
			return false
		}
		if !unknownAt(inst.Unknown, t.attr) {
			continue
		}
		if identifierAttr[t.attr] {
			if w := p.wholeAt(v, inst, depth+1, t.attr); w.written {
				if !w.whole {
					return false
				}
				continue
			}
		}
		if p.placeholderAt(v, inst, t.attr, depth+1) == "" {
			return false
		}
	}
	return true
}

// The AWS provider plans with the legacy plugin SDK, which takes a set or list the
// configuration writes, but the provider fills when it does not - an instance's security
// groups, a security group's rules, a role's managed policies, a load balancer's subnets -
// for one the configuration leaves out when the whole of its value is known only after
// apply: built by a for expression over a list that is, by a conditional whose results
// differ in length, by concat with one, read from a data source read at apply. It plans
// such a list as the one the resource has, and Terraform, which lets that SDK plan so, plans
// the resource again on apply, with the value known. Where the list would change on a
// resource the plan changes in place, Terraform stops on it ("Provider produced inconsistent
// final plan"), and the list changes when the apply is run again, from a new plan: a plan
// whose route ran through it passed, read as leaving the list as it was. One it does not
// change is not applied, and keeps what it has; one it creates or replaces is planned as
// known only after apply. A real plan, by Terraform 1.15.8 and the AWS provider 6.68.0,
// plans each of these so; a conditional whose results are as long as each other, it plans
// as unknown.
//
// markKept reads each such list as Terraform plans one known only after apply: not there,
// and marked so. The readers then read it as they read any value known only after apply.
// A list in a dynamic block is not among them: the configuration the plan holds leaves the
// block out, and nothing tells it from a list the configuration does not write
// (configuredBlocks, mappedAsItWas).
func (p *Plan) markKept() {
	if p.relevantAllKnown() {
		return // nothing the changes are built from is known only after apply
	}
	for _, r := range p.views[Planned] {
		if !updated(r) {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(r.Values)) {
			if !p.keptAsItWas(r, name, 0) {
				continue
			}
			delete(r.Values, name)
			if r.Unknown == nil {
				r.Unknown = map[string]any{}
			}
			r.Unknown[name] = true
		}
	}
}

// updated reports whether the plan changes a resource in place: neither creates nor
// replaces it, and does not leave it alone.
func updated(r *Resource) bool { return r.Managed() && slices.Equal(r.Actions, []string{"update"}) }

// keptKey is an attribute asked about (keptAsItWas): of which instance, how deep.
type keptKey struct {
	r     *Resource
	name  string
	depth int
}

// keptAsItWas reports whether an attribute of a resource the plan changes in place is a
// list the provider planned as the one the resource has, though the configuration writes
// it from a value known only after apply: written as one expression, from references - not
// a constant, nor blocks written one by one, as many as the plan says - of which one
// holds a value known only after apply (knownOne); planned as it was.
func (p *Plan) keptAsItWas(r *Resource, name string, depth int) bool {
	l, isList := r.Values[name].([]any) // one known only after apply, in whole or part, is not planned as it was
	if !isList || !updated(r) {
		return false
	}
	was, cfg := p.byAddr[Prior][r.Address], p.configOf(r)
	if was == nil || cfg == nil {
		return false
	}
	k := keptKey{r, name, depth}
	kept, done := p.kept[k]
	if !done {
		// All its references, not the ones of the type the list holds (specific): what is
		// unknown in any of them can make the whole list so. A constant, or blocks written
		// one by one, has none.
		kept = reflect.DeepEqual(l, was.Values[name])
		if kept {
			refs, _ := refsIn(cfg.Expressions[name])
			p.stepRefs(refs)
			kept = !p.knownRefs(r.Module, cfg, mostSpecific(refs), depth+1)
		}
		p.kept[k] = kept
	}
	return kept
}

// knownRefs reports whether references, written relative to a module instance in a block
// (a resource's or a module call's, for each.value), all hold values known when planning.
func (p *Plan) knownRefs(module string, owner any, refs []string, depth int) bool {
	for _, ref := range refs {
		if !p.knownOne(module, owner, ref, depth) {
			return false
		}
	}
	return true
}

// knownOne reports whether a reference holds a value known when planning, once for each
// place it is written and depth, as wholeOne asks whether it is followed to all it stands
// for. Each.value is the block's own (eachKnown).
func (p *Plan) knownOne(module string, owner any, ref string, depth int) bool {
	if depth > maxDepth || !p.step(len(module)+len(ref)) {
		return false
	}
	if steps := refStep.FindAllString(ref, -1); len(steps) > 0 && steps[0] == "each" {
		return (len(steps) > 1 && steps[1] == "key") || p.eachKnown(module, owner, depth)
	}
	k := wholeKey{Planned, module, ref, depth}
	known, done := p.knowns[k]
	if !done {
		known = p.knownRef(module, ref, depth)
		p.knowns[k] = known
	}
	return known
}

// knownRef is asked only of a plan whose changes are built from something known only after
// apply (markKept): what the plan does not hold - a local value, a module or output its
// configuration lacks - may be it.
func (p *Plan) knownRef(module, ref string, depth int) bool {
	steps := refStep.FindAllString(ref, -1)
	if len(steps) == 0 {
		return true
	}
	switch steps[0] {
	case "count", "path", "terraform", "self":
		return true
	}
	t, parsed := p.referents[ref]
	if !parsed {
		t, _ = parseRef(ref)
		p.referents[ref] = t
	}
	switch t.kind {
	case "":
		return false // a local value, or a module's instance picked by an expression
	case "var":
		if module == "" {
			return true // a root module's variable is known when planning
		}
		call := p.calls[keyless(module)]
		if call == nil {
			return false
		}
		refs, ok := p.specific(call, call.Expressions, "", t.name)
		if !ok {
			return true // a constant, the variable's default, or functions of nothing
		}
		return p.knownRefs(parentModule(module), call, refs, depth+1)
	case "module":
		childBase := "module." + t.name
		if module != "" {
			childBase = module + "." + childBase
		}
		m := p.config[keyless(childBase)]
		if m == nil {
			return false
		}
		out, ok := m.Outputs[t.attr]
		if !ok {
			return false
		}
		exprs := map[string]json.RawMessage{t.attr: out.Expression}
		refs, ok := p.specific(m, exprs, "", t.attr)
		if !ok {
			return true
		}
		for _, inst := range p.moduleInstances(Planned, childBase, t.key) {
			if !p.knownRefs(inst, nil, refs, depth+1) {
				return false
			}
		}
		return true
	}
	instances := p.byRef[Planned][refKey(t.kind, module, t.typ, t.name)]
	if t.key != "" {
		instances = p.byKey[Planned][instanceRefKey(refKey(t.kind, module, t.typ, t.name), t.key)]
	}
	if len(instances) == 0 {
		// None in the plan: a resource counted to none holds nothing, but a data source
		// not read while planning is read at apply.
		return t.kind != "data"
	}
	whole := !attrWritten(steps, t.kind) // the resource as a whole, not one attribute
	for _, inst := range instances {
		if !p.step(0) {
			return false
		}
		switch {
		case whole && (anyTrue(inst.Unknown) || p.someKept(inst, depth+1)):
			return false
		case !whole && (unknownAt(inst.Unknown, t.attr) || p.keptAsItWas(inst, t.attr, depth+1)):
			return false
		}
	}
	return true
}

// someKept reports whether a list of a resource is one the provider planned as it was
// (keptAsItWas), and a reference to the whole resource holds it: whether markKept has
// marked it yet or not.
func (p *Plan) someKept(r *Resource, depth int) bool {
	for _, name := range slices.Sorted(maps.Keys(r.Values)) {
		if !p.step(0) || p.keptAsItWas(r, name, depth) {
			return true // past the budget the plan is refused, and nothing is known
		}
	}
	return false
}

// attrWritten reports whether a reference to a resource, in its steps, names one of its
// attributes - aws_subnet.a.id - and not only the resource or its instance: aws_subnet.a,
// aws_subnet.a[0].
func attrWritten(steps []string, kind string) bool {
	n := 2 // type, name
	if kind == "data" {
		n = 3
	}
	if len(steps) > n && strings.HasPrefix(steps[n], "[") {
		n++
	}
	return len(steps) > n
}

// eachKnown reports whether each.value, in a block written with for_each, is known when
// planning: for_each is written as a constant or from references known then. Terraform
// needs only its keys. Asked, as knownRef is, of a plan built from something known only
// after apply.
func (p *Plan) eachKnown(module string, owner any, depth int) bool {
	var raw json.RawMessage
	switch o := owner.(type) {
	case *configResource:
		raw = o.ForEachExpression
	case *moduleCall:
		raw = o.ForEachExpression
	}
	if len(raw) == 0 {
		return false // a block the plan holds no for_each of
	}
	refs, _ := refsIn(raw)
	return p.knownRefs(module, nil, mostSpecific(refs), depth+1)
}

// relevantAllKnown reports whether every attribute the plan's changes are built from is
// known when planning: none is of a data source read at apply, nor marked known only
// after apply. Then no value of the configuration of what the plan changes is, a local
// value's neither. A plan that does not say which they are - written before Terraform 1.2,
// or by hand - may be built from anything.
func (p *Plan) relevantAllKnown() bool {
	if !p.relevantSaid {
		return false
	}
	for _, a := range p.relevant {
		r := p.byAddr[Planned][a.Resource]
		path := make([]any, len(a.Attribute))
		for i, step := range a.Attribute {
			path[i] = step
			if n, isNumber := step.(float64); isNumber {
				path[i] = int(n) // an index, which JSON writes as a number
			}
		}
		if r == nil || unknownAt(r.Unknown, path...) {
			return false
		}
	}
	return true
}

// writesRelevant reports whether a Terraform version writes the attributes the plan's
// changes are built from, leaving them out only when there are none: 1.2 and later.
func writesRelevant(version string) bool {
	var major, minor int
	if _, err := fmt.Sscanf(version, "%d.%d", &major, &minor); err != nil {
		return false
	}
	return major > 1 || (major == 1 && minor >= 2)
}

// constVal is an expression written as a constant (constant).
type constVal struct {
	val any
	ok  bool
}

// constant is the value of the expression at name when the configuration writes it as a
// constant - security_group_ids = ["sg-0a1"] passed to a module, or null - read once.
// An expression of functions alone is written as neither a constant nor references.
func (p *Plan) constant(owner any, exprs map[string]json.RawMessage, name string) (any, bool) {
	k := exprKey{owner, pathKey([]any{name})}
	c, done := p.constants[k]
	if !done {
		var e struct {
			References    []string        `json:"references"`
			ConstantValue json.RawMessage `json:"constant_value"`
		}
		if raw, set := exprs[name]; set && json.Unmarshal(raw, &e) == nil && len(e.References) == 0 && len(e.ConstantValue) > 0 {
			c.ok = json.Unmarshal(e.ConstantValue, &c.val) == nil
		}
		p.constants[k] = c
	}
	return c.val, c.ok
}

// passed is what a module call gives a variable it does not build from references, and
// whether the plan holds it: the constant the call writes, or, when it writes none, the
// variable's default.
func (p *Plan) passed(call *moduleCall, name string) (any, bool) {
	if call.Module.Variables[name].Sensitive {
		return nil, false // not read, as a root module's is not (Read)
	}
	if _, set := call.Expressions[name]; set {
		return p.constant(call, call.Expressions, name)
	}
	return call.Module.Variables[name].Default, true
}

// valueAt is what a reference to a value reads of it: what is at the steps it goes into
// it - var.network.groups, var.groups["web"] - and of that, every string and other scalar
// through its lists and the values of its maps, in order of their keys. A step taken by an
// expression is not written in the reference, which names the whole value: what is read
// is all it can pick from.
func (p *Plan) valueAt(x any, steps string) []any {
	for _, step := range refStep.FindAllString(steps, -1) {
		key := step
		if strings.HasPrefix(step, "[") {
			key = step[1 : len(step)-1]
			if k, err := strconv.Unquote(key); err == nil {
				key = k
			}
		}
		switch t := x.(type) {
		case map[string]any:
			x = t[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			x = t[i]
		default:
			return nil
		}
	}
	return p.scalars(x, nil)
}

// scalars appends the scalars of a value to out (valueAt), a step each.
func (p *Plan) scalars(x any, out []any) []any {
	switch t := x.(type) {
	case nil:
	case []any:
		for _, e := range t {
			out = p.scalars(e, out)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			out = p.scalars(t[k], out)
		}
	default:
		s, _ := x.(string)
		if p.step(len(s)) {
			out = append(out, x)
		}
	}
	return out
}

// resolveAll follows references, written relative to a module instance and already the
// most specific (mostSpecific), to the values they stand for.
func (p *Plan) resolveAll(v View, module string, refs []string, depth int) []any {
	var out []any
	seen := map[string]bool{}
	for _, ref := range refs {
		if p.overBudget() {
			break
		}
		for _, val := range p.resolveOne(v, module, ref, depth+1) {
			if key := p.valueKey(val); !seen[key] {
				seen[key] = true
				out = append(out, val)
			}
		}
	}
	return out
}

// specific are the references of an expression to follow, worked out once for each
// expression however many instances of its block, or references to it, read it: the most
// specific (mostSpecific) of those that can be what attr holds (fitting), or of all of
// them without attr.
func (p *Plan) specific(owner any, exprs map[string]json.RawMessage, attr string, path ...any) ([]string, bool) {
	return p.specificAt(exprKey{owner, pathKey(path)}, exprs, attr, path...)
}

// specificAt is specific for the expression k names.
func (p *Plan) specificAt(k exprKey, exprs map[string]json.RawMessage, attr string, path ...any) ([]string, bool) {
	s, done := p.specifics[k]
	if !done {
		if p.overBudget() { // the reading has stopped: no expression is worked out anew
			return nil, false
		}
		refs, ok := p.refsOf(k.owner, exprs, path...)
		if ok {
			p.stepRefs(refs)
			if attr != "" {
				refs = fitting(refs, attr)
			}
			refs = mostSpecific(refs)
			if res, isRes := k.owner.(*configResource); isRes && attr != "" {
				refs = held(refs, res.Type, attr)
			}
		}
		s = parsedRefs{refs, ok}
		p.specifics[k] = s
	}
	return s.refs, s.ok
}

// mostSpecific drops a reference another one in the list extends: Terraform lists both
// aws_subnet.a.id and aws_subnet.a for one use. The references are sorted once and those
// extending each are searched for: comparing each with every other cost the square of
// their number, which is the expression's author's to choose.
func mostSpecific(refs []string) []string {
	sorted := append([]string(nil), refs...)
	sort.Strings(sorted)
	extended := func(r string) bool {
		for _, prefix := range [...]string{r + ".", r + "["} {
			// The first reference at or after the prefix starts with it if any does.
			if i := sort.SearchStrings(sorted, prefix); i < len(sorted) && strings.HasPrefix(sorted[i], prefix) {
				return true
			}
		}
		return false
	}
	var out []string
	for _, r := range refs {
		if !extended(r) {
			out = append(out, r)
		}
	}
	return out
}

// refPart splits a reference into its traversal steps: aws_instance.web[0].id ->
// aws_instance, web, [0], id.
var refStep = regexp.MustCompile(`[^.\[\]]+|\[[^\]]*\]`)

// referent is what a reference names, however it is written: aws_subnet.a and
// aws_subnet.a.id name the same attribute, and are followed once.
type referent struct {
	kind string // var, module, or a resource's mode: managed, data
	typ  string // a resource's type
	name string // the variable's, the module call's or the resource's name
	key  string // the instance key, [0] or ["a"], when it names one instance
	attr string // the resource's attribute, the module's output, or the steps into a variable
}

func parseRef(ref string) (referent, bool) {
	steps := refStep.FindAllString(ref, -1)
	if len(steps) == 0 {
		return referent{}, false
	}
	switch steps[0] {
	case "var":
		if len(steps) < 2 {
			return referent{}, false
		}
		return referent{kind: "var", name: steps[1], attr: strings.Join(steps[2:], ".")}, true
	case "module":
		if len(steps) < 3 {
			return referent{}, false
		}
		t, rest := referent{kind: "module", name: steps[1]}, steps[2:]
		if strings.HasPrefix(rest[0], "[") {
			t.key, rest = rest[0], rest[1:]
		}
		if len(rest) == 0 {
			return referent{}, false
		}
		t.attr = rest[0]
		return t, true
	case "local", "each", "count", "path", "self", "terraform":
		return referent{}, false
	}
	t, rest := referent{kind: "managed", typ: steps[0]}, steps[1:]
	if t.typ == "data" {
		if len(steps) < 3 {
			return referent{}, false
		}
		t.kind, t.typ, rest = "data", steps[1], steps[2:]
	}
	if len(rest) == 0 {
		return referent{}, false
	}
	t.name, rest = rest[0], rest[1:]
	if len(rest) > 0 && strings.HasPrefix(rest[0], "[") {
		t.key, rest = rest[0], rest[1:]
	}
	t.attr = "id"
	if len(rest) > 0 {
		t.attr = rest[0]
	}
	return t, true
}

// followKey is a reference followed: in which view, from which module instance, to what,
// how deep. How deep matters only where maxDepth stops it, and keeps what is remembered
// exactly what following it again would give.
type followKey struct {
	v      View
	module string
	t      referent
	depth  int
}

// resolveOne follows one reference, once for each thing it names from each module
// instance at each depth: references that meet again - a module's output read by every
// resource, layers of resources each built from all of the layer before - are not
// followed again for each way of reaching them, which would cost the number of ways: a
// layer's width to the power of the layers.
func (p *Plan) resolveOne(v View, module, ref string, depth int) []any {
	if depth > maxDepth || !p.step(len(module)+len(ref)) {
		return nil
	}
	t, parsed := p.referents[ref]
	if !parsed {
		t, _ = parseRef(ref) // one that names nothing is the zero referent
		p.referents[ref] = t
	}
	if t.kind == "" {
		return nil
	}
	k := followKey{v, module, t, depth}
	vals, done := p.followed[k]
	if !done {
		vals = p.follow(v, module, t, depth)
		p.followed[k] = vals
	}
	return vals
}

func (p *Plan) follow(v View, module string, t referent, depth int) []any {
	switch t.kind {
	case "var":
		if module == "" {
			return p.valueAt(p.vars[t.name], t.attr) // the root module's: the plan holds its value
		}
		call := p.calls[keyless(module)]
		if call == nil {
			return nil
		}
		refs, ok := p.specific(call, call.Expressions, "", t.name)
		if !ok {
			val, _ := p.passed(call, t.name)
			return p.valueAt(val, t.attr)
		}
		var out []any
		for _, r := range refs {
			if p.overBudget() {
				return nil
			}
			out = append(out, p.resolveOne(v, parentModule(module), r, depth+1)...)
		}
		return out
	case "module":
		childBase := "module." + t.name
		if module != "" {
			childBase = module + "." + childBase
		}
		m := p.config[keyless(childBase)]
		if m == nil {
			return nil
		}
		out, ok := m.Outputs[t.attr]
		if !ok {
			return nil
		}
		exprs := map[string]json.RawMessage{t.attr: out.Expression}
		refs, ok := p.specific(m, exprs, "", t.attr)
		if !ok {
			if out.Sensitive {
				return nil // not read, as a sensitive variable is not (passed)
			}
			val, _ := p.constant(m, exprs, t.attr)
			return p.valueAt(val, "")
		}
		var vals []any
		for _, inst := range p.moduleInstances(v, childBase, t.key) {
			for _, r := range refs {
				if p.overBudget() {
					return nil
				}
				vals = append(vals, p.resolveOne(v, inst, r, depth+1)...)
			}
		}
		return vals
	}
	var out []any
	// Looked up, not searched: a plan's references are as many as its resources, and
	// walking every resource for each would cost the square of the plan. So is the instance
	// a reference names by its key, aws_instance.web[7]: n references, each looking for its
	// instance among the n of the resource, cost n².
	instances := p.byRef[v][refKey(t.kind, module, t.typ, t.name)]
	if t.key != "" {
		instances = p.byKey[v][instanceRefKey(refKey(t.kind, module, t.typ, t.name), t.key)]
	}
	for _, r := range instances {
		if !p.step(0) {
			break
		}
		if val, ok := p.attr(v, r, depth+1, t.attr); ok {
			out = append(out, val)
			// A list each instance builds from the same references is one list, handed to
			// each: n instances of n values, n² to collect, paid for as they are.
			if l, isList := val.([]any); isList && unknownAt(r.Unknown, t.attr) {
				p.handOn(l)
			}
			continue
		}
		if ph := p.placeholderAt(v, r, t.attr, depth+1); ph != "" {
			out = append(out, ph)
		}
	}
	return flatten(out)
}

// moduleInstances lists the instances of a module path present in the view: module.app,
// or module.app[0] and module.app[1] when it is counted. They are looked up among the
// view's instances of the module, sorted once: walking every resource of the view for each
// module output a reference reads cost the resources times the outputs read.
func (p *Plan) moduleInstances(v View, base, key string) []string {
	if key != "" {
		return []string{base + key}
	}
	byModule, ok := p.instances[v]
	if !ok {
		byModule = map[string][]string{}
		seen := map[string]bool{}
		for _, r := range p.views[v] {
			if !seen[r.Module] {
				seen[r.Module] = true
				k := keyless(r.Module)
				byModule[k] = append(byModule[k], r.Module)
			}
		}
		for _, l := range byModule {
			sort.Strings(l)
		}
		p.instances[v] = byModule
	}
	// Among the module's instances, base itself and those that add a key to it -
	// module.app["eu"] - each found by a search of the sorted list.
	all := byModule[keyless(base)]
	var out []string
	if i := sort.SearchStrings(all, base); i < len(all) && all[i] == base {
		out = append(out, base)
	}
	keyed := base + "["
	for i := sort.SearchStrings(all, keyed); i < len(all) && strings.HasPrefix(all[i], keyed); i++ {
		out = append(out, all[i])
	}
	if len(out) == 0 {
		out = []string{base}
	}
	return out
}

func parentModule(module string) string {
	i := strings.LastIndex(module, ".module.")
	if i < 0 {
		return ""
	}
	return module[:i]
}

func indexKey(idx any) string {
	switch t := idx.(type) {
	case nil:
		return ""
	case float64:
		return "[" + strconv.Itoa(int(t)) + "]"
	case string:
		return "[" + strconv.Quote(t) + "]"
	}
	return fmt.Sprintf("[%v]", idx)
}

func flatten(vals []any) []any {
	var out []any
	for _, v := range vals {
		if l, ok := v.([]any); ok {
			out = append(out, flatten(l)...)
			continue
		}
		out = append(out, v)
	}
	return out
}

// exprRefs finds the references of the expression at a path through nested blocks.
func exprRefs(exprs map[string]json.RawMessage, path ...any) ([]string, bool) {
	if len(path) == 0 {
		return nil, false
	}
	name, ok := path[0].(string) // #nosec G602 -- a path of no steps has returned
	if !ok {
		return nil, false
	}
	raw, ok := exprs[name]
	if !ok {
		return nil, false
	}
	if len(path) == 1 {
		return refsIn(raw)
	}
	return parseBlocks(raw).at(path[1:]...) // #nosec G602 -- as above
}

// refsIn are the references of one expression.
func refsIn(raw json.RawMessage) ([]string, bool) {
	var e expression
	if err := json.Unmarshal(raw, &e); err != nil || len(e.References) == 0 {
		return nil, false
	}
	return e.References, true
}

// blockList is an attribute written as nested blocks - route { ... } - parsed: a list
// of blocks, each with its own expressions.
type blockList struct {
	blocks []map[string]json.RawMessage
	// A block written as an attribute - route = [ ... ] - has one expression for all of
	// it: its references are what every nested attribute can be built from, and fitting
	// picks, for each, the ones of the right type.
	asAttr   bool
	refs     []string
	refsSaid bool
}

func parseBlocks(raw json.RawMessage) blockList {
	var l blockList
	if err := json.Unmarshal(raw, &l.blocks); err != nil {
		l = blockList{asAttr: true}
		l.refs, l.refsSaid = refsIn(raw)
	}
	return l
}

// at finds the references at a path into the list: a block's index, then the path
// through that block.
func (l blockList) at(path ...any) ([]string, bool) {
	if l.asAttr {
		return l.refs, l.refsSaid
	}
	i, ok := path[0].(int) // #nosec G602 -- both callers give one step at least
	if !ok || i < 0 || i >= len(l.blocks) {
		return nil, false
	}
	return exprRefs(l.blocks[i], path[1:]...) // #nosec G602 -- as above
}

// exprKey is an expression of the configuration: what it is written in - a resource's
// block, a module call, a module's outputs - and the path to it there (pathKey).
type exprKey struct {
	owner any
	path  string
}

type parsedRefs struct {
	refs []string
	ok   bool
}

// refsOf is exprRefs, with the list of blocks a path goes through parsed once: a
// resource's routes are read one attribute at a time, and parsing all of them again for
// each cost the square of the routes. An expression's own references are parsed once by
// what reads them, which keeps what it makes of them (specific, targetRefs).
func (p *Plan) refsOf(owner any, exprs map[string]json.RawMessage, path ...any) ([]string, bool) {
	if len(path) < 2 {
		return exprRefs(exprs, path...)
	}
	name, ok := path[0].(string)
	raw, set := exprs[name]
	if !ok || !set {
		return nil, false
	}
	k := exprKey{owner, pathKey(path[:1])}
	l, done := p.blocks[k]
	if !done {
		l = parseBlocks(raw)
		p.blocks[k] = l
	}
	return l.at(path[1:]...)
}

// pathKey writes a path through nested blocks as a key, names quoted and indexes as
// numbers; a step that is neither, which no reader writes, with its type.
func pathKey(path []any) string {
	var b strings.Builder
	for _, step := range path {
		switch s := step.(type) {
		case string:
			b.WriteString(strconv.Quote(s))
		case int:
			b.WriteString(strconv.Itoa(s))
		default:
			fmt.Fprintf(&b, "%T(%#v)", s, s)
		}
		b.WriteByte(',')
	}
	return b.String()
}

// dig reads a value at a path of map keys and list indexes.
func dig(v any, path ...any) (any, bool) {
	cur := v
	for _, step := range path {
		switch s := step.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			if cur, ok = m[s]; !ok {
				return nil, false
			}
		case int:
			l, ok := cur.([]any)
			if !ok || s < 0 || s >= len(l) {
				return nil, false
			}
			cur = l[s]
		default:
			return nil, false
		}
	}
	return cur, true
}

// unknownAt reports whether after_unknown marks the value at a path - the whole of it,
// something above it, or any part of it - as known only after apply.
func unknownAt(unknown map[string]any, path ...any) bool {
	var cur any = unknown
	for _, step := range path {
		if b, ok := cur.(bool); ok {
			return b
		}
		next, ok := dig(cur, step)
		if !ok {
			return false
		}
		cur = next
	}
	return anyTrue(cur)
}

func anyTrue(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case []any:
		for _, e := range t {
			if anyTrue(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range t {
			if anyTrue(e) {
				return true
			}
		}
	}
	return false
}

// valueKey is what tells values apart, as fmt.Sprint writes them, paid for (step): how
// often a value is handed on is the plan's to say.
func (p *Plan) valueKey(x any) string {
	k, ok := x.(string) // as fmt.Sprint writes it, without the copy
	if !ok {
		k = fmt.Sprint(x)
	}
	p.step(len(k))
	return k
}

func isList(values map[string]any, path ...any) bool {
	v, ok := dig(values, path...)
	if !ok {
		return false
	}
	_, isL := v.([]any)
	return isL
}

var accountInARN = regexp.MustCompile(`arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):`)
var regionInARN = regexp.MustCompile(`arn:aws[a-z-]*:[a-z0-9-]+:([a-z]{2}(?:-[a-z]+)+-\d):`)
var regionName = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d$`)

// inferAccount takes an account the plan has resources in, or, where nothing says it of them
// all, the one most of the ARNs written in the plan name: the caller, who may know better, can
// say.
func (p *Plan) inferAccount() string {
	if own, byARN, silent := p.ownAccounts(); len(own) > 0 && (byARN || !silent) {
		return own[0]
	}
	return mostCommon(p, accountInARN)
}

// ownAccounts are the accounts the plan's resources are in, going by the ARNs AWS gave them,
// the one with most of them first, and then those of the credentials they are planned with:
// that of the role a provider configuration assumes, or that an aws_caller_identity reads
// through it. The credentials of another are of an account the plan only looks things up in,
// or starts from. Any other ARN in a plan may be of anyone's: of a partner a policy lets in,
// or of AWS, which delivers logs from its own. byARN says that the first is told by an ARN,
// and silent that nothing tells the account of some of these credentials, which may be any.
func (p *Plan) ownAccounts() (own []string, byARN, silent bool) {
	counts, assumed, callers := map[string]int{}, map[string]int{}, map[string]int{}
	told := map[string]bool{} // the credentials resources are planned with, and whether something tells their account
	for _, v := range []View{Prior, Planned} {
		for _, r := range p.views[v] {
			if !r.Managed() || r.asItWas || !strings.HasPrefix(r.Type, "aws_") {
				continue
			}
			arn, _ := r.Values["arn"].(string)
			m := accountInARN.FindStringSubmatch(arn)
			if v != Prior {
				m = nil
			}
			if m != nil {
				counts[m[1]]++
			}
			if p.configOf(r) == nil {
				continue // the configuration it was planned with is gone
			}
			key := p.providerOf(r)
			role, with := p.assumedAccount(key), p.credentialsOf(key)
			if role != "" {
				assumed[role]++
			}
			told[with] = told[with] || m != nil || role != ""
		}
	}
	for _, r := range p.byType[Prior]["aws_caller_identity"] {
		with := p.credentialsOf(p.providerOf(r))
		_, used := told[with]
		if a, _ := r.Values["account_id"].(string); a != "" && (len(told) == 0 || used) {
			callers[a]++
			told[with] = true
		}
	}
	for _, said := range told {
		silent = silent || !said
	}
	own = byCount(counts)
	byARN = len(own) > 0
	for _, more := range [][]string{byCount(assumed), byCount(callers)} {
		for _, a := range more {
			if !contains(own, a) {
				own = append(own, a)
			}
		}
	}
	return own, byARN, silent
}

// assumedAccount is the account of the role a provider configuration assumes, "" where it
// assumes none, or one the plan does not show. Of several it is the last one's: each is
// assumed with the credentials of the one before.
func (p *Plan) assumedAccount(key string) string {
	for _, block := range []string{"assume_role", "assume_role_with_web_identity"} {
		raw, held := p.providers[key][block]
		if !held {
			continue
		}
		var roles []struct {
			ARN expression `json:"role_arn"`
		}
		if json.Unmarshal(raw, &roles) != nil || len(roles) == 0 {
			return ""
		}
		arn, _ := roles[len(roles)-1].ARN.ConstantValue.(string)
		if m := accountInARN.FindStringSubmatch(arn); m != nil {
			return m[1]
		}
		return ""
	}
	return ""
}

// credentialsOf is what a provider configuration says of the credentials it uses. Two that say
// the same, as those for two Regions do, are of one account.
func (p *Plan) credentialsOf(key string) string {
	out := ""
	for _, attr := range []string{"access_key", "assume_role", "assume_role_with_web_identity", "profile", "shared_config_files", "shared_credentials_files"} {
		if raw, held := p.providers[key][attr]; held {
			out += attr + string(raw)
		}
	}
	if module, _, own := strings.Cut(key, ":"); own && out != "" {
		return module + out // written with the module's variables
	}
	return out
}

// landsIn takes the account of the estate the plan is compared with for the plan's own, unless
// all that the plan says of its resources is that they are in others.
func (p *Plan) landsIn(estate string) {
	if own, _, silent := p.ownAccounts(); estate != "" && (silent || len(own) == 0 || contains(own, estate)) {
		p.Account = estate
	}
}

// elsewhereThan reports whether the plan has nothing in the Region an account was read in: it
// names nothing the read holds, and every resource of it is in another.
func (p *Plan) elsewhereThan(region string, held map[string]bool) bool {
	in := map[string]bool{}
	for _, v := range []View{Prior, Planned} {
		for _, r := range p.views[v] {
			if r.Managed() && strings.HasPrefix(r.Type, "aws_") {
				in[p.regionOf(r)] = true
			}
		}
	}
	if len(in) == 0 {
		in[p.Region] = true
	}
	names := false
	p.eachString(func(_, s string) { names = names || held[s] })
	return region != "" && !in[region] && !in[""] && !names
}

// wasRead reports whether what an ARN names is in the Region the account was read in, as what
// does not say its own is taken to be.
func (p *Plan) wasRead(arn string) bool {
	in := ingestion.RegionFromARN(arn)
	return in == "" || p.readIn == "" || in == p.readIn
}

func (p *Plan) inferRegion() string {
	for _, v := range []View{Planned, Prior} {
		for _, r := range p.views[v] {
			if s, _ := r.Values["region"].(string); s != "" {
				return s
			}
		}
	}
	if most := mostCommon(p, regionInARN); most != "" {
		return most
	}
	for _, r := range p.views[Prior] {
		if s, _ := r.Values["id"].(string); r.Mode == "data" && r.Type == "aws_region" {
			return s // the one the provider is set to
		}
	}
	return ""
}

// regionSet is the Region a provider configuration is set to, "" where the plan does not show
// one, and whether it is known to be: a constant, or the value of the one variable it is
// written with. Written with more, a Region one of them holds may be of a condition that
// chose another: the plan shows what an expression names, not what it writes out.
func (p *Plan) regionSet(key string) (region string, known bool) {
	e, set := p.providers[key]["region"]
	if !set {
		return "", false
	}
	var x expression
	if json.Unmarshal(e, &x) == nil {
		if s, _ := x.ConstantValue.(string); s != "" {
			return s, true
		}
	}
	refs, ok := refsIn(e)
	if !ok || strings.Contains(key, ":") { // of a module's own provider, the module's variables
		return "", false
	}
	refs = mostSpecific(refs)
	for _, x := range p.resolveAll(Planned, "", refs, 0) {
		s, _ := x.(string)
		if !regionName.MatchString(s) {
			continue
		}
		if region != "" {
			return "", false
		}
		region = s
	}
	return region, region != "" && len(refs) == 1
}

// eachString hands over every string the plan's resources hold, in both views.
func (p *Plan) eachString(see func(attr, s string)) {
	var walk func(string, any)
	walk = func(attr string, v any) {
		switch t := v.(type) {
		case string:
			see(attr, t)
		case []any:
			for _, e := range t {
				walk(attr, e)
			}
		case map[string]any:
			for k, e := range t {
				walk(k, e)
			}
		}
	}
	for _, v := range []View{Prior, Planned} {
		for _, r := range p.views[v] {
			walk("", r.Values)
		}
	}
}

func mostCommon(p *Plan, re *regexp.Regexp) string {
	counts := map[string]int{}
	p.eachString(func(_, s string) {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			counts[m[1]]++
		}
	})
	if most := byCount(counts); len(most) > 0 {
		return most[0]
	}
	return ""
}

// byCount are the keys of a count, the highest first and equals in order.
func byCount(counts map[string]int) []string {
	out := slices.Sorted(maps.Keys(counts))
	slices.SortStableFunc(out, func(a, b string) int { return counts[b] - counts[a] })
	return out
}

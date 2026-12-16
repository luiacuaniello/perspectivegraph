package terraform_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/terraform"
)

// A value the plan knows, made known only after apply, can take a route away - the reader
// cannot follow what it does not know - but never the verdict: the gate then answers
// UNKNOWN, which fails closed, and never PASS. The readers are each held to that by a case
// of their own (referenceCases, listCases); this holds all of them to it at once, for every
// value of every plan those cases settle, so a reader that drops an unknown value without
// a note is found whichever value it is - including the ones no case was written for.
//
// Each value is made unknown the way a real plan makes it: written in the configuration
// from references (the ones it already has, or one to a data source read at apply), marked
// in after_unknown, its resource planned for update if it was left alone - and with it each
// value the configuration builds from it, as Terraform carries an unknown along the
// references. A value only the provider fills - an identifier, an ARN - is never written
// by the configuration, so it is unknown only where the plan creates or replaces its
// resource, which the cases build already; it is not made unknown here. Nor is a list of
// blocks the configuration writes one by one, whose length the plan knows (their fields
// are), nor the values of data sources and of resources in modules, which the cases build
// no configuration for.
//
// And each reference to one instance of several is made one by count.index - the whole
// resource, as Terraform writes it - with the value it writes unknown: the instance it names
// is then any of them, and the reader must not take it for the one it was.
//
// Only a plan that fails without a note can show a false pass: one whose verdict is already
// incomplete answers UNKNOWN whatever is made unknown in it.
func TestAValueMadeUnknownNeverPasses(t *testing.T) {
	informative, tried := 0, 0
	for _, c := range append(referenceCases(), listCases()...) {
		t.Run(c.name, func(t *testing.T) {
			if c.seedUsers {
				iam.SetSeedIAMUsers(true)
				t.Cleanup(func() { iam.SetSeedIAMUsers(false) })
			}
			judge := func(plan string) impact.Result {
				if c.live != nil {
					return verdictLive(t, plan, c.live(t))
				}
				return verdict(t, plan)
			}
			base := c.known(t)
			if r := judge(base); len(r.Blocking) == 0 {
				t.Fatalf("the settled plan has no route: %v", routes(r))
			} else if r.Incomplete != "" {
				t.Skipf("the settled plan is incomplete already (%q): nothing made unknown in it can pass", r.Incomplete)
			}
			informative++
			var passed []string
			for _, m := range append(unknowns(t, base), byCountIndex(t, base)...) {
				tried++
				if r := judge(m.plan); r.Analysed && r.Incomplete == "" && len(r.Blocking) == 0 {
					passed = append(passed, m.what)
				}
			}
			if len(passed) > 0 {
				t.Errorf("made unknown, each of these turns the verdict into PASS:\n  %s", strings.Join(passed, "\n  "))
			}
		})
	}
	if informative < 30 {
		t.Errorf("only %d settled plans fail without a note; the test needs more to stand on", informative)
	}
	t.Logf("%d plans made less known, from %d settled plans that fail without a note", tried, informative)
}

// A block written in a dynamic block is not in the plan's configuration: the reader cannot
// follow what it is written from. Known only after apply, it must not be taken for a block
// the provider fills or leaves empty, whether the whole block is - a dynamic block whose
// for_each is known only after apply, of a block no provider fills: a listener's actions, an
// ECS service's network or load balancers - or a field of one, written from what is; on its
// own, or beside blocks written as they are, which the configuration shows. Made so in each
// plan the cases settle, the gate never passes it.
func TestADynamicBlockKnownOnlyAfterApplyNeverPasses(t *testing.T) {
	whole := map[string][]string{
		"aws_lb_listener": {"default_action"}, "aws_lb_listener_rule": {"action"},
		"aws_ecs_service": {"network_configuration", "load_balancer"},
	}
	wholes, fields, beside := 0, 0, 0
	for _, c := range append(referenceCases(), listCases()...) {
		t.Run(c.name, func(t *testing.T) {
			if c.seedUsers {
				iam.SetSeedIAMUsers(true)
				t.Cleanup(func() { iam.SetSeedIAMUsers(false) })
			}
			judge := func(plan string) impact.Result {
				if c.live != nil {
					return verdictLive(t, plan, c.live(t))
				}
				return verdict(t, plan)
			}
			base := c.known(t)
			if r := judge(base); len(r.Blocking) == 0 || r.Incomplete != "" {
				t.Skip("the settled plan has no route, or is incomplete already")
			}
			doc := parsePlan(t, base)
			try := func(what string, w *world) {
				if r := judge(w.plan()); r.Analysed && r.Incomplete == "" && len(r.Blocking) == 0 {
					t.Errorf("%s, in a dynamic block known only after apply: PASS", what)
				}
			}
			for _, res := range resourcesOf(doc) {
				if res["mode"] == "data" {
					continue
				}
				addr, _ := res["address"].(string)
				typ, _ := res["type"].(string)
				values, _ := res["values"].(map[string]any)
				for _, attr := range slices.Sorted(maps.Keys(values)) {
					if slices.Contains(whole[typ], attr) {
						w := newWorld(t, doc)
						w.unknown(addr, attr, nil)
						w.dynamic(addr, attr)
						wholes++
						try(addr+"."+attr, w)
					}
					list, _ := values[attr].([]any)
					for i, e := range list {
						block, _ := e.(map[string]any)
						for _, field := range slices.Sorted(maps.Keys(block)) {
							w := newWorld(t, doc)
							w.unknown(addr, attr, []any{i, field})
							w.dynamic(addr, attr)
							fields++
							try(fmt.Sprintf("%s.%s[%d].%s", addr, attr, i, field), w)
							if i > 0 {
								w := newWorld(t, doc)
								w.unknown(addr, attr, []any{i, field})
								w.dynamicAfter(addr, attr, i)
								beside++
								try(fmt.Sprintf("%s.%s[%d].%s, after %d written as they are", addr, attr, i, field, i), w)
							}
						}
					}
				}
			}
		})
	}
	if wholes == 0 || fields == 0 || beside == 0 {
		t.Errorf("the cases settle %d blocks no provider fills, %d fields of blocks and %d beside blocks written as they are: the test needs each",
			wholes, fields, beside)
	}
	t.Logf("%d blocks and %d fields of blocks made dynamic and unknown, %d of them beside blocks written as they are", wholes, fields, beside)
}

// In a block written as it is, a dynamic block is left out as well: a listener's action and
// its forward written as they are, the target groups it weighs in a dynamic block, one of
// them known only after apply. The gate must not take it for a forward to nothing.
func TestADynamicBlockInAStaticOneNeverPasses(t *testing.T) {
	doc := parsePlan(t, listenerForwardECS().known(t))
	if r := verdict(t, newWorld(t, doc).plan()); len(r.Blocking) == 0 || r.Incomplete != "" {
		t.Fatalf("the settled plan must block without a note: %v, %q", routes(r), r.Incomplete)
	}
	const addr = "aws_lb_listener.l[0]"
	for _, res := range resourcesOf(doc) {
		if res["address"] == addr {
			res["values"].(map[string]any)["default_action"] = []any{map[string]any{"type": "forward",
				"forward": []any{map[string]any{"target_group": []any{map[string]any{"weight": 1}}}}}}
		}
	}
	for _, rc := range listAt(doc, "resource_changes") {
		if rc := rc.(map[string]any); rc["address"] == addr {
			rc["change"].(map[string]any)["after_unknown"].(map[string]any)["default_action"] = []any{map[string]any{
				"forward": []any{map[string]any{"target_group": []any{map[string]any{"arn": true}}}}}}
		}
	}
	w := newWorld(t, doc)
	w.config(baseOf(addr))["expressions"].(map[string]any)["default_action"] = []any{map[string]any{
		"type": map[string]any{"constant_value": "forward"}, "forward": []any{map[string]any{}}}}
	if r := verdict(t, w.plan()); r.Analysed && r.Incomplete == "" && len(r.Blocking) == 0 {
		t.Error("a target group of a dynamic block in a forward written as it is, known only after apply: PASS")
	}

	p, err := terraform.Read(strings.NewReader(w.plan()), account, "eu-north-1")
	if err != nil {
		t.Fatal(err)
	}
	path := []any{"default_action", 0, "forward", 0, "target_group", 0, "arn"}
	for _, r := range p.Resources(terraform.Planned, "aws_lb_listener") {
		if r.Address != addr {
			continue
		}
		if _, settled := p.Single(terraform.Planned, r, path...); settled {
			t.Error("Single settles it")
		}
		if _, settled := p.Members(terraform.Planned, r, path...); settled {
			t.Error("Members settles it")
		}
		if p.Whole(terraform.Planned, r, path...) {
			t.Error("Whole takes it for all there")
		}
		return
	}
	t.Fatalf("no %s in the plan", addr)
}

// mutation is a plan made less known, and what was made unknown in it.
type mutation struct{ what, plan string }

// laterRefs is what a value the configuration writes from nothing else is written from: a
// data source read at apply, which no reader can follow.
var laterRefs = []any{"data.external.later.result", "data.external.later"}

// providerFilled are attributes no configuration writes (see the test).
var providerFilled = map[string]bool{
	"id": true, "arn": true, "unique_id": true, "tags_all": true, "owner_id": true, "invoke_arn": true,
	"qualified_arn": true, "qualified_invoke_arn": true, "execution_arn": true, "root_resource_id": true,
	"api_endpoint": true, "invoke_url": true, "dns_name": true, "zone_id": true, "public_ip": true,
	"public_dns": true, "private_dns": true, "function_url": true, "url_id": true, "primary_network_interface_id": true,
}

// unknowns makes each value of a plan's root-module resources unknown, one at a time: a
// whole attribute, an element of a list, a field of a block in a list.
func unknowns(t *testing.T, plan string) []mutation {
	t.Helper()
	doc := parsePlan(t, plan)
	var out []mutation
	for _, res := range resourcesOf(doc) {
		if res["mode"] == "data" {
			continue
		}
		addr, _ := res["address"].(string)
		values, _ := res["values"].(map[string]any)
		for _, attr := range slices.Sorted(maps.Keys(values)) {
			if providerFilled[attr] {
				continue
			}
			one := func(what string, sub ...any) {
				w := newWorld(t, doc)
				w.unknown(addr, attr, sub)
				out = append(out, mutation{what, w.plan()})
			}
			// Blocks the configuration writes one by one are as many as it writes: their
			// fields can be unknown, the list cannot.
			if _, blocks := exprsOf(doc, baseOf(addr))[attr].([]any); !blocks {
				one(addr + "." + attr)
			}
			list, _ := values[attr].([]any)
			for i, e := range list {
				switch e := e.(type) {
				case string:
					one(fmt.Sprintf("%s.%s[%d]", addr, attr, i), i)
				case map[string]any:
					for _, field := range slices.Sorted(maps.Keys(e)) {
						one(fmt.Sprintf("%s.%s[%d].%s", addr, attr, i, field), i, field)
					}
				}
			}
		}
	}
	return out
}

// byCountIndex makes each reference of the configuration to one instance of several - a
// reference to aws_iam_role.r[1] - one by count.index, the value it writes unknown.
func byCountIndex(t *testing.T, plan string) []mutation {
	t.Helper()
	doc := parsePlan(t, plan)
	var out []mutation
	for _, cr := range listAt(doc, "configuration", "root_module", "resources") {
		cr := cr.(map[string]any)
		block, _ := cr["address"].(string)
		exprs, _ := cr["expressions"].(map[string]any)
		for _, attr := range slices.Sorted(maps.Keys(exprs)) {
			e, _ := exprs[attr].(map[string]any)
			target := ""
			for _, r := range asList(e["references"]) {
				if s, _ := r.(string); strings.Contains(s, "[") && !strings.HasPrefix(s, "data.") {
					target = baseOf(s[:strings.Index(s, "]")+1])
					break
				}
			}
			if target == "" {
				continue
			}
			w := newWorld(t, doc)
			counted := false
			for _, res := range w.instancesOf(block) {
				counted = counted || strings.HasSuffix(res["address"].(string), "]")
			}
			index := "local.which"
			if counted {
				index = "count.index"
			}
			w.config(block)["expressions"].(map[string]any)[attr] = map[string]any{"references": []any{target, index}}
			for _, res := range w.instancesOf(block) {
				addr := res["address"].(string)
				if _, known := res["values"].(map[string]any)[attr]; known {
					w.unknown(addr, attr, nil)
				}
			}
			out = append(out, mutation{fmt.Sprintf("%s.%s by %s of %s", block, attr, index, target), w.plan()})
		}
	}
	return out
}

// world is a copy of a plan being made less known.
type world struct {
	t      *testing.T
	doc    map[string]any
	marked map[string]bool // instance and attribute made unknown
}

func newWorld(t *testing.T, doc map[string]any) *world {
	return &world{t: t, doc: deepCopy(doc).(map[string]any), marked: map[string]bool{}}
}

func (w *world) plan() string {
	b, err := json.Marshal(w.doc)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

// unknown makes the value at attr of the instance at addr - or the part of it at sub - known
// only after apply, written from references, and then each value the configuration builds
// from it.
func (w *world) unknown(addr, attr string, sub []any) {
	w.t.Helper()
	var res map[string]any
	for _, r := range resourcesOf(w.doc) {
		if r["address"] == addr {
			res = r
		}
	}
	if res == nil {
		w.t.Fatalf("no planned resource %s", addr)
	}
	values := res["values"].(map[string]any)

	// The planned value: gone where it is unknown; an element of a list is null in its place.
	var marker any = true
	switch len(sub) {
	case 0:
		delete(values, attr)
	case 1:
		list := values[attr].([]any)
		list[sub[0].(int)] = nil
		marks := make([]any, len(list))
		for i := range marks {
			marks[i] = false
		}
		marks[sub[0].(int)] = true
		marker = marks
	case 2:
		list := values[attr].([]any)
		delete(list[sub[0].(int)].(map[string]any), sub[1].(string))
		marks := make([]any, len(list))
		for i := range marks {
			marks[i] = map[string]any{}
		}
		marks[sub[0].(int)] = map[string]any{sub[1].(string): true}
		marker = marks
	}

	// The change: marked known only after apply, and no longer a no-op.
	var change map[string]any
	for _, rc := range listAt(w.doc, "resource_changes") {
		if rc := rc.(map[string]any); rc["address"] == addr {
			change, _ = rc["change"].(map[string]any)
		}
	}
	if change == nil {
		w.t.Fatalf("no resource change for %s", addr)
	}
	au, _ := change["after_unknown"].(map[string]any)
	if au == nil {
		au = map[string]any{}
		change["after_unknown"] = au
	}
	au[attr] = marker
	if after, ok := change["after"].(map[string]any); ok {
		after[attr] = values[attr]
		if len(sub) == 0 {
			delete(after, attr)
		}
	}
	if acts, _ := change["actions"].([]any); len(acts) == 1 && acts[0] == "no-op" {
		change["actions"] = []any{"update"}
	}

	// The configuration: the value is written from references, the ones it has or one the
	// reader cannot follow - a literal is never unknown. A field of a block is written in
	// the block; an attribute written whole, blocks and all, shares its references.
	if cr := w.config(baseOf(addr)); cr != nil {
		exprs := cr["expressions"].(map[string]any)
		writes := func(e any) any {
			if m, _ := e.(map[string]any); len(asList(m["references"])) > 0 {
				return e
			}
			return map[string]any{"references": laterRefs}
		}
		switch e := exprs[attr].(type) {
		case []any: // blocks: their fields are written one by one
			if len(sub) == 2 {
				i, field := sub[0].(int), sub[1].(string)
				for len(e) <= i {
					e = append(e, map[string]any{})
				}
				block, _ := e[i].(map[string]any)
				if block == nil {
					block = map[string]any{}
					e[i] = block
				}
				block[field] = writes(block[field])
				exprs[attr] = e
			}
		default:
			if len(sub) == 2 && e == nil {
				blocks := make([]any, len(values[attr].([]any)))
				for i := range blocks {
					blocks[i] = map[string]any{}
				}
				blocks[sub[0].(int)] = map[string]any{sub[1].(string): writes(nil)}
				exprs[attr] = blocks
			} else {
				exprs[attr] = writes(e)
			}
		}
	}

	key := addr + "\x00" + attr
	if w.marked[key] {
		return
	}
	w.marked[key] = true
	w.carry(addr, attr)
}

// dynamic leaves attr out of the configuration of the block at addr, as the plan leaves out
// a dynamic block.
func (w *world) dynamic(addr, attr string) {
	if exprs, ok := w.config(baseOf(addr))["expressions"].(map[string]any); ok {
		delete(exprs, attr)
	}
}

// dynamicAfter keeps the first n blocks of attr in the configuration of the block at addr
// and leaves the others out, as the plan leaves out a dynamic block beside blocks written
// as they are.
func (w *world) dynamicAfter(addr, attr string, n int) {
	exprs, _ := w.config(baseOf(addr))["expressions"].(map[string]any)
	if blocks, ok := exprs[attr].([]any); ok && len(blocks) > n {
		exprs[attr] = blocks[:n]
	}
}

// carry makes unknown each known value the configuration builds from addr.attr, as
// Terraform carries an unknown along the references.
func (w *world) carry(addr, attr string) {
	for _, cr := range listAt(w.doc, "configuration", "root_module", "resources") {
		cr := cr.(map[string]any)
		block, _ := cr["address"].(string)
		exprs, _ := cr["expressions"].(map[string]any)
		for _, attr2 := range slices.Sorted(maps.Keys(exprs)) {
			e, _ := exprs[attr2].(map[string]any)
			if e == nil || !dependsOn(asList(e["references"]), addr, attr) {
				continue
			}
			for _, dep := range w.instancesOf(block) {
				daddr := dep["address"].(string)
				if w.marked[daddr+"\x00"+attr2] {
					continue
				}
				if _, known := dep["values"].(map[string]any)[attr2]; known {
					w.unknown(daddr, attr2, nil)
				}
			}
		}
	}
}

// dependsOn reports whether an expression's references take a value from addr.attr: they
// name that attribute of that instance, or - naming no attribute of the resource, as a
// reference by count.index does - the resource or the instance whole.
func dependsOn(refs []any, addr, attr string) bool {
	base := baseOf(addr)
	specific := false
	for _, r := range refs {
		s, _ := r.(string)
		for _, named := range []string{addr + "." + attr, base + "." + attr} {
			if s == named || strings.HasPrefix(s, named+".") || strings.HasPrefix(s, named+"[") {
				return true
			}
		}
		if rest, ok := strings.CutPrefix(s, base); ok {
			if strings.HasPrefix(rest, "[") {
				if i := strings.Index(rest, "]"); i >= 0 {
					rest = rest[i+1:]
				}
			}
			specific = specific || strings.HasPrefix(rest, ".")
		}
	}
	if specific {
		return false
	}
	return slices.Contains(refs, any(base)) || slices.Contains(refs, any(addr))
}

// baseOf is an instance's resource: its address without the index.
func baseOf(addr string) string {
	if i := strings.Index(addr, "["); i >= 0 {
		return addr[:i]
	}
	return addr
}

// exprsOf is the expressions of a root-module resource's configuration, by type.name.
func exprsOf(doc map[string]any, block string) map[string]any {
	for _, cr := range listAt(doc, "configuration", "root_module", "resources") {
		if cr := cr.(map[string]any); cr["address"] == block {
			exprs, _ := cr["expressions"].(map[string]any)
			return exprs
		}
	}
	return nil
}

// config is the configuration of a root-module resource, by type.name.
func (w *world) config(block string) map[string]any {
	for _, cr := range listAt(w.doc, "configuration", "root_module", "resources") {
		if cr := cr.(map[string]any); cr["address"] == block {
			if cr["expressions"] == nil {
				cr["expressions"] = map[string]any{}
			}
			return cr
		}
	}
	return nil
}

// instancesOf are the planned instances of a root-module resource.
func (w *world) instancesOf(block string) []map[string]any {
	var out []map[string]any
	for _, r := range resourcesOf(w.doc) {
		if a, _ := r["address"].(string); baseOf(a) == block && r["mode"] != "data" {
			out = append(out, r)
		}
	}
	return out
}

func parsePlan(t *testing.T, plan string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(plan), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// resourcesOf is the root module's planned resources, in the order the plan lists them.
func resourcesOf(doc map[string]any) []map[string]any {
	var out []map[string]any
	for _, r := range listAt(doc, "planned_values", "root_module", "resources") {
		if r, ok := r.(map[string]any); ok {
			out = append(out, r)
		}
	}
	return out
}

func listAt(doc map[string]any, path ...string) []any {
	var cur any = doc
	for _, step := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[step]
	}
	return asList(cur)
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = deepCopy(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopy(e)
		}
		return out
	}
	return v
}

package terraform

import (
	"encoding/json"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// How a reader reads a plan. A value known only after apply is not a value the plan leaves
// out: read as one, it can take away the route it opens, and a plan whose route runs through
// it passes. So each read a reader makes - these, and Single, Members, Whole and Known - says
// whether the plan settles what it read, and a reader notes what it drops when it does not:
// the gate then answers UNKNOWN, which fails closed. A reader never reads a resource's values
// itself, and drops what a read says only where a comment says why that is safe;
// TestReadersReadOnlyWhatTheyCanSettle holds every reader to both.

// Flag is a flag a reader stands on - whether a rule lets its own group in, whether an ACL
// rule is an egress one - whether the plan holds it, and whether it settles it: unset when
// the plan does not say, and settled unless it is known only after apply and the
// configuration writes it (written). One the configuration does not write is the
// provider's to fill.
func (p *Plan) Flag(v View, r *Resource, path ...any) (set, present, settled bool) {
	x, _ := dig(r.Values, path...)
	set, present = x.(bool)
	if !unknownAt(r.Unknown, path...) {
		return set, present, true
	}
	return false, false, !p.written(r, path...)
}

// Number is a number a reader stands on - a port, an ACL rule's number - whether the plan
// holds one, and whether it settles it, as Flag does.
func (p *Plan) Number(v View, r *Resource, path ...any) (n int, present, settled bool) {
	x, _ := dig(r.Values, path...)
	n, present = toInt(x)
	if !unknownAt(r.Unknown, path...) {
		return n, present, true
	}
	return 0, false, !p.written(r, path...)
}

// Raw is a string as the plan holds it, the references the configuration builds it from
// not followed - for a reader that follows them itself, once for all the instances of a
// block (routeTarget): followed for each instance, they cost the square of the block - and
// whether the plan settles it, as Flag does.
func (p *Plan) Raw(v View, r *Resource, path ...any) (s string, settled bool) {
	x, _ := dig(r.Values, path...)
	s, _ = x.(string)
	if !unknownAt(r.Unknown, path...) {
		return s, true
	}
	return "", !p.written(r, path...)
}

// Assigned is a value AWS assigns on apply - an instance's public or private address - as
// the plan holds it, and whether it holds it yet: settled only when the plan has the value,
// "" when AWS has said there is none. Known only after apply, it is not settled, whoever
// writes it: unlike what Single reads, AWS does not leave it empty.
func (p *Plan) Assigned(v View, r *Resource, path ...any) (s string, settled bool) {
	x, _ := dig(r.Values, path...)
	s, held := x.(string)
	return s, held && !unknownAt(r.Unknown, path...)
}

// configured reports whether the configuration writes an attribute, whatever it holds. One it
// does not write, a plan can hold still: what the provider read of the asset.
func (p *Plan) configured(r *Resource, attr string) bool {
	cfg := p.configOf(r)
	if cfg == nil {
		return false
	}
	_, ok := cfg.Expressions[attr]
	return ok
}

// Count is how many elements the list at path holds - the blocks a reader reads one by one,
// a route table's routes, a listener's actions - and whether the plan settles how many. A
// list known only after apply holds none here, and is settled only where the configuration
// does not write it (written): a route table's routes, written as route resources, are the
// provider's to fill; a listener's actions never are, nor blocks the configuration shows,
// beside which a dynamic block stands. What a block holds is read field by field, and each
// read says for itself whether it is settled.
func (p *Plan) Count(v View, r *Resource, path ...any) (n int, settled bool) {
	x, _ := dig(r.Values, path...)
	l, _ := x.([]any)
	if len(l) > 0 || !unknownAt(r.Unknown, path...) {
		return len(l), true
	}
	return 0, !p.written(r, path...)
}

// All is the members of a list that lets in - an instance's security groups, a load
// balancer's subnets, the ranges a rule admits - and whether they are all there: read short
// of what it will hold, the list can hide a route. Known only after apply, a list of
// identifiers is all there when each reference it is written from is followed to all it
// stands for (Whole); a list of values, such as address ranges, which references are never
// followed to, only when the configuration does not write it - the provider's to fill.
func (p *Plan) All(v View, r *Resource, path ...any) (l []string, settled bool) {
	l = p.strs(v, r, path...)
	if !unknownAt(r.Unknown, path...) {
		return l, true
	}
	if name, _ := path[len(path)-1].(string); identifierAttr[name] {
		return l, p.Whole(v, r, path...)
	}
	return l, !p.written(r, path...)
}

// Map is a map of strings - a stage's variables - as far as the plan holds it: a value known
// only after apply is missing.
func (p *Plan) Map(r *Resource, attr string) map[string]string {
	out := map[string]string{}
	held, _ := r.Values[attr].(map[string]any)
	for k, x := range held {
		if s, ok := x.(string); ok && !unknownAt(r.Unknown, attr, k) {
			out[k] = s
		}
	}
	return out
}

// Tags are a resource's tags, and whether the plan settles the ones the gate decides by: a
// tag that can mark a crown jewel (ingestion.IsCrownJewelTagKey), known only after apply,
// can make the asset a route ends at one. A tag known only after apply is not among them,
// and is missing here; when the whole map is known only after apply, any of them may be
// such a tag. One the configuration does not write is the provider's to fill.
//
// They are its own and the ones its provider adds to every resource (default_tags), which
// the plan holds merged in tags_all: a tag set there alone marks a crown jewel as one set on
// the resource does. tags_all known only after apply whole, the provider merges them on
// apply, and they are the ones its configuration writes (defaultTags); not written as a
// constant, they are unsettled, unless the provider knew them while planning and the
// resource's own tags are all known: it then plans any merge, and there was nothing to
// merge. Written from a value known only after apply - an attribute of a resource the plan
// creates - they are known to the provider only on apply, which merges them then: read as
// none, a public bucket the provider tags restricted passed.
func (p *Plan) Tags(v View, r *Resource) (tags map[string]string, settled bool) {
	for _, attr := range []string{"tags_all", "tags"} { // its own last: they win
		if m, ok := r.Values[attr].(map[string]any); ok {
			if tags == nil {
				tags = make(map[string]string, len(m))
			}
			for k, x := range m {
				tags[k], _ = x.(string)
			}
		}
	}
	if mayMarkACrownJewel(r.Unknown, "tags") && p.written(r, "tags") {
		return tags, false
	}
	if _, whole := r.Unknown["tags_all"].(bool); !whole || !unknownAt(r.Unknown, "tags_all") {
		return tags, !mayMarkACrownJewel(r.Unknown, "tags_all")
	}
	defaults, planned, settled := p.defaultTags(r)
	for k, x := range defaults {
		if _, own := tags[k]; !own {
			if tags == nil {
				tags = make(map[string]string, len(defaults))
			}
			tags[k] = x
		}
	}
	return tags, settled || (planned && !unknownAt(r.Unknown, "tags"))
}

// mayMarkACrownJewel reports whether the tags at attr, known only after apply whole or in
// part, may hold a tag that can mark a crown jewel: the whole map, or such a tag.
func mayMarkACrownJewel(unknown map[string]any, attr string) bool {
	m, ok := unknown[attr].(map[string]any)
	if !ok {
		return unknownAt(unknown, attr) // the whole map
	}
	for k, x := range m {
		if anyTrue(x) && ingestion.IsCrownJewelTagKey(k) {
			return true
		}
	}
	return false
}

// defaultTags are the tags the provider configuration a resource is planned with adds to
// it (default_tags), and whether the plan says which: none where it writes none, the ones
// it writes as a constant, and settled false where it writes them otherwise - from
// references, which the plan does not follow for a provider. Where the plan does not hold
// the configuration the resource is planned with, any that writes them may be it.
//
// planned is whether the provider knew them while planning: written as a constant, or from
// the root module's variables alone, which Terraform knows before it plans. The plan says
// no more of what they are written from - a map with a reference in it is written as its
// references, the constants beside them left out - so one written from anything else, a
// resource the plan creates, a local value, a module's variable, may be known only on apply.
func (p *Plan) defaultTags(r *Resource) (tags map[string]string, planned, settled bool) {
	key := p.providerOf(r)
	exprs, held := p.providers[key]
	if !held {
		for _, other := range p.providers {
			if _, written := other["default_tags"]; written {
				return nil, false, false
			}
		}
		return nil, true, true
	}
	raw, written := exprs["default_tags"]
	if !written {
		return nil, true, true
	}
	var blocks []map[string]json.RawMessage
	if json.Unmarshal(raw, &blocks) != nil {
		return nil, false, false
	}
	for _, b := range blocks {
		e, set := b["tags"]
		if !set {
			continue
		}
		// Terraform writes a constant only for a value it knows with no references at all;
		// where it writes none, there is nothing to unmarshal, and that fails.
		var x struct {
			References    []string        `json:"references"`
			ConstantValue json.RawMessage `json:"constant_value"`
		}
		var m map[string]any
		if json.Unmarshal(e, &x) != nil || json.Unmarshal(x.ConstantValue, &m) != nil {
			return nil, rootVariables(key, x.References), false
		}
		for k, v := range m {
			if tags == nil {
				tags = make(map[string]string, len(m))
			}
			tags[k], _ = v.(string)
		}
	}
	return tags, true, true
}

// providerOf is the key of the provider configuration a resource is planned with.
func (p *Plan) providerOf(r *Resource) string {
	if cfg := p.configOf(r); cfg != nil && cfg.ProviderConfigKey != "" {
		return cfg.ProviderConfigKey
	}
	return "aws"
}

// rootVariables reports whether an expression of the provider configuration at key is
// written from the root module's variables alone, and from one at least: a function of
// none, timestamp(), is written with no references, and may be known only on apply. The
// configuration of a provider in a module is keyed by the module - module.data:aws - and
// reads the module's variables, which its call can write from anything.
func rootVariables(key string, refs []string) bool {
	if strings.Contains(key, ":") || len(refs) == 0 {
		return false
	}
	for _, ref := range refs {
		if !strings.HasPrefix(ref, "var.") {
			return false
		}
	}
	return true
}

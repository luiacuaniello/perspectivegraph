package terraform

import "github.com/luiacuaniello/perspectivegraph/internal/ingestion"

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

// Tags are a resource's tags, and whether the plan settles the ones the gate decides by: a
// tag that can mark a crown jewel (ingestion.IsCrownJewelTagKey), known only after apply,
// can make the asset a route ends at one. A tag known only after apply is not among them,
// and is missing here; when the whole map is known only after apply, any of them may be
// such a tag. One the configuration does not write is the provider's to fill.
func (p *Plan) Tags(v View, r *Resource) (tags map[string]string, settled bool) {
	if m, ok := r.Values["tags"].(map[string]any); ok {
		tags = make(map[string]string, len(m))
		for k, x := range m {
			tags[k], _ = x.(string)
		}
	}
	if !unknownAt(r.Unknown, "tags") || !p.written(r, "tags") {
		return tags, true
	}
	unknown, ok := r.Unknown["tags"].(map[string]any)
	if !ok {
		return tags, false // the whole map
	}
	for k, x := range unknown {
		if anyTrue(x) && ingestion.IsCrownJewelTagKey(k) {
			return tags, false
		}
	}
	return tags, true
}

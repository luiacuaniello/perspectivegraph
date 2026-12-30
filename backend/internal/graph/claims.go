package graph

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Several sources can say of one asset that the internet reaches it, that anyone may use it,
// or that it is what an attacker is after. Properties are merged key by key, so with one key
// for all of them a source would take back what another one said, and a source that wrote it
// only when true could never take back what it had said itself.
//
// So each keeps its own answer, true or false, in a property of its own: a claim. The flag
// holds as long as one of the answers is true. What is stored under the flag's own name says
// only that somebody once said so - a query inside the database picks its candidates by it -
// and every read that hands out nodes settles it (Settled).
//
// A claim lasts as long as its source stands by it, like an element of the graph (Origin): it
// goes when the source's next complete report of the scope leaves it out, though the asset is
// still there, or when nobody has repeated it within the time to live (Withdraw). That of a
// sensitivity tag does not: whoever may take a tag off would take an asset off the board.
//
// A pull request's report says what its change would make of an asset, not what runs, so its
// yes is kept apart from the claim of the same source, as a mark with the repository and the
// number of the pull request. Each has its own, so none ends what another one proposes, and a
// report that says nothing of the flag ends nothing. A mark goes when the same claimant says no
// in a report of that pull request, or nobody has repeated it within the time to live. And one
// that adds nothing is not kept, whichever was first: what runs says yes too, whoever sent that
// report, and of a crown jewel for a reason that is no weaker. The change was merged, or it
// leaves the asset as it is, and from then on the claims decide. A no of what runs does not end a
// mark, since the change is open.
//
// Reports with a commit and no number cannot be told apart, and those of one repository share a
// mark: the last one counts. A pipeline reports the main branch like that, so beside a yes there
// the marks of the pull requests add nothing either.
//
// A source has one answer for an asset, the last it gave, whatever the scope it gave it in.
//
// A flag stored before claims were kept has no known owner, except a crown jewel whose basis
// names one. It holds until its owner answers, or, when that is not known, until any source
// does.

// claimedFlags are the flags that more than one source can say of an asset. The verdict of
// the network source is not among them: there is one, and it decides (PropNetworkExposed).
var claimedFlags = []string{
	ontology.PropInternetExposed, ontology.PropPublicAccess, ontology.PropCredentialExposed, ontology.PropCrownJewel,
}

const (
	claimPrefix = "claim:"
	markPrefix  = "proposed:"
)

// ClaimKey is the property that holds what claimant says of flag: true or false, and for a
// crown jewel its basis in place of true.
func ClaimKey(flag, claimant string) string { return claimPrefix + flag + ":" + claimant }

// IsClaim reports whether a property holds an answer of its own: a claim, or the mark of a
// change.
func IsClaim(key string) bool {
	return strings.HasPrefix(key, claimPrefix) || strings.HasPrefix(key, markPrefix)
}

// IsInternal reports whether the graph keeps this property for itself. No source sends it.
func IsInternal(key string) bool {
	return IsClaim(key) || slices.ContainsFunc(claimedFlags, func(flag string) bool { return key == ProposedFlag(flag) })
}

// ClaimKeys are the keys of a write's answers, each of which has an origin of its own. The claim of
// a tag has none, and stays.
//
// noes are those that a change says no to. The no takes the mark out, and its time goes to the
// origin that the yes left, so that a copy of that yes which comes late is known for one. Where
// there is none, none is made: a pull request says no of every asset in its files, under its own
// number, and all of that would stay after it is closed. So a yes that is older than such a no and
// comes after it counts, until the next report of that pull request.
func ClaimKeys(props map[string]any) (keys, noes []string) {
	for k, answer := range props {
		switch {
		case !IsClaim(k) || k == ClaimKey(ontology.PropCrownJewel, ontology.CrownJewelBasisTagged):
		case answer == nil:
			noes = append(noes, k)
		default:
			keys = append(keys, k)
		}
	}
	return keys, noes
}

// change is a pull request: its repository and its number, each empty where a report gives none.
type change struct{ slug, number string }

// changeOf is the pull request that a node was reported with.
func changeOf(props map[string]any) change {
	slug, _ := props[ontology.PropRepoSlug].(string)
	c := change{slug: strings.ToLower(slug)} // as the forges compare them
	switch n := props[ontology.PropPRNumber].(type) {
	case nil:
	case float64: // as a database gives it back
		c.number = strconv.FormatFloat(n, 'f', -1, 64)
	case json.Number:
		c.number = strings.TrimSuffix(n.String(), ".0")
	default:
		c.number = fmt.Sprint(n)
	}
	if c.number == "0" {
		c.number = ""
	}
	return c
}

// or is c, with what it does not give from d.
func (c change) or(d change) change {
	return change{cmp.Or(c.slug, d.slug), cmp.Or(c.number, d.number)}
}

// markKey is the property that holds the yes of a change to flag by the word of claimant: true,
// or the basis of a crown jewel.
func markKey(flag, claimant string, c change) string {
	return markPrefix + flag + ":" + claimant + "#" + c.slug + "#" + c.number
}

// marked takes the key of a mark on flag apart.
func marked(key, flag string) (claimant string, c change, ok bool) {
	rest, ok := strings.CutPrefix(key, markPrefix+flag+":")
	n := strings.LastIndex(rest, "#")
	if !ok || n < 0 {
		return "", change{}, false
	}
	s := strings.LastIndex(rest[:n], "#")
	if s < 0 {
		return "", change{}, false
	}
	return rest[:s], change{slug: rest[s+1 : n], number: rest[n+1:]}, true
}

// ProposedFlag is the property that says that a change once set flag: what is stored under the
// flag's own name says of what runs. A query inside the database looks at both.
func ProposedFlag(flag string) string { return "proposed_" + flag }

// JewelClaimant is who says that an asset is a crown jewel on this basis, in a report of
// source: the classifier, the tags or the guess that the basis names, whichever feed brings
// them, and otherwise the source itself.
func JewelClaimant(basis, source string) string {
	kind, rest, _ := strings.Cut(basis, ":")
	switch kind {
	case "classified":
		if i := strings.LastIndex(rest, ":"); i >= 0 {
			source = rest[:i] // a name may have a colon in it, the class has none
		}
		return kind + ":" + source
	case ontology.CrownJewelBasisTagged, "inferred":
		return kind
	}
	return source
}

// claim files what source says of the flags under its own keys, in props. A proposal - the
// report of a change that may never be merged - can add to what runs, and takes nothing back but
// what it added itself; merged says that the change was. of is the change the event is about, for a
// node that does not say.
func claim(props map[string]any, source string, of change, proposal, merged bool) {
	basis, _ := props[ontology.PropCrownJewelBasis].(string)
	of = changeOf(props).or(of)
	for key := range maps.Clone(props) { // a classifier's no (normalization)
		by, ok := strings.CutPrefix(key, ClaimKey(ontology.PropCrownJewel, ""))
		if !ok || !proposal && !merged {
			continue
		}
		props[markKey(ontology.PropCrownJewel, by, of)] = nil
		if proposal {
			delete(props, key)
		}
	}
	for _, flag := range claimedFlags {
		says, ok := props[flag].(bool)
		if !ok {
			delete(props, flag) // a null says nothing, and would take the flag from who does
			continue
		}
		by, answer := source, any(says)
		if flag == ontology.PropCrownJewel {
			by = JewelClaimant(basis, source)
			if says && basis != "" {
				answer = basis
			}
		}
		mark := markKey(flag, by, of)
		if !proposal {
			props[ClaimKey(flag, by)] = answer
			if merged {
				props[mark] = nil
			}
		} else if says {
			props[mark], props[ProposedFlag(flag)] = answer, true
		} else {
			props[mark] = nil
		}
		if proposal || !says {
			delete(props, flag)
		}
	}
	if props[ontology.PropCrownJewel] != true {
		delete(props, ontology.PropCrownJewelBasis) // it says why, of something that is not said
	}
}

// NeedsStored reports whether a write has to be seen beside what is stored though it came in
// time (Fit): it brings an alert, or a yes.
func NeedsStored(props map[string]any) bool {
	return HasAlert(props) || slices.ContainsFunc(claimedFlags, func(flag string) bool {
		return props[flag] == true || props[ProposedFlag(flag)] == true
	})
}

// consequences is what else a write changes in a stored node; a nil value takes a property out.
// Once somebody says yes, the marks that add nothing to it go, those of this write among them. And
// a crown jewel stored before claims were kept has only its basis to say whose word it is, which
// goes where that one's claim would be when the write brings another one's.
func consequences(stored, written map[string]any) map[string]any {
	add := map[string]any{}
	both := make(map[string]any, len(stored)+len(written))
	maps.Copy(both, stored)
	maps.Copy(both, written)
	for _, flag := range claimedFlags {
		// How strong the yes is of what runs, and that of a change without a number.
		runs, unnumbered := -1, -1
		c := claimsOn(both, flag, false)
		if c.holds {
			runs = strength(c.best)
		}
		if both[flag] == true && !c.answered {
			runs = max(runs, strength(c.owner))
		}
		marks := map[string]change{}
		for key, answer := range both {
			by, of, ok := marked(key, flag)
			if !ok || answer == nil {
				continue
			}
			marks[key] = of
			if of.number == "" {
				unnumbered = max(unnumbered, strength(by))
			}
		}
		left := false
		for key, of := range marks {
			by, _, _ := marked(key, flag)
			if how := strength(by); how <= runs || of.number != "" && how <= unnumbered {
				add[key] = nil
			} else {
				left = true
			}
		}
		if !left && both[ProposedFlag(flag)] != nil {
			add[ProposedFlag(flag)] = nil
		}
	}
	basis, _ := stored[ontology.PropCrownJewelBasis].(string)
	owner := ClaimKey(ontology.PropCrownJewel, JewelClaimant(basis, ""))
	if written[ontology.PropCrownJewel] == true && stored[ontology.PropCrownJewel] == true && !strings.HasSuffix(owner, ":") {
		_, had := stored[owner]
		if _, has := written[owner]; !had && !has {
			add[owner] = basis
		}
	}
	return add
}

// Withdraw is what changes in a stored node when nobody stands by these claims on it any more:
// a nil value takes a property out. The flag goes with the last claim that upheld it, and a
// crown jewel's basis becomes that of the strongest one left. taken is how many of the claims
// the node had.
func Withdraw(props map[string]any, claims []string) (changes map[string]any, taken int) {
	left := maps.Clone(props)
	changes = map[string]any{}
	for _, key := range claims {
		if _, has := left[key]; has {
			delete(left, key)
			changes[key] = nil
			taken++
		}
	}
	for _, flag := range claimedFlags {
		if left[ProposedFlag(flag)] != nil && !hasMark(left, flag) && hasMark(props, flag) {
			changes[ProposedFlag(flag)] = nil
		}
		if props[flag] != true || !slices.ContainsFunc(claims, func(key string) bool { return strings.HasPrefix(key, ClaimKey(flag, "")) }) {
			continue
		}
		if c := claimsOn(props, flag, false); !c.answered {
			continue // stored before claims were kept, by somebody who has not answered yet
		}
		c := claimsOn(left, flag, false)
		if !c.holds {
			changes[flag] = nil
		}
		if flag == ontology.PropCrownJewel {
			changes[ontology.PropCrownJewelBasis] = nil
			if c.basis != "" {
				changes[ontology.PropCrownJewelBasis] = c.basis
			}
		}
	}
	return changes, taken
}

func hasMark(props map[string]any, flag string) bool {
	for key := range props {
		if _, _, ok := marked(key, flag); ok {
			return true
		}
	}
	return false
}

// Settled is a stored node with each flag as its claims leave it, a crown jewel with the
// basis of the strongest one, and an alert only while it is live. The node given is not
// modified.
func Settled(n ontology.Node) ontology.Node {
	if n.Properties[ontology.PropRuntimeAlert] == true && !time.Now().Before(alertEnd(n.Properties)) {
		n.Properties = maps.Clone(n.Properties)
		delete(n.Properties, ontology.PropRuntimeAlert)
	}
	for _, flag := range claimedFlags {
		if n.Properties[flag] != true && n.Properties[ProposedFlag(flag)] != true {
			continue // nobody ever said so
		}
		holds, basis := settle(n.Properties, flag)
		stored, _ := n.Properties[ontology.PropCrownJewelBasis].(string)
		if holds == (n.Properties[flag] == true) && (flag != ontology.PropCrownJewel || basis == stored) {
			continue
		}
		n.Properties = maps.Clone(n.Properties)
		if holds {
			n.Properties[flag] = true
		} else {
			delete(n.Properties, flag)
		}
		if flag == ontology.PropCrownJewel {
			delete(n.Properties, ontology.PropCrownJewelBasis)
			if basis != "" {
				n.Properties[ontology.PropCrownJewelBasis] = basis
			}
		}
	}
	return n
}

// settle is what a stored flag comes to: by its claims and marks, and by what is stored under
// its own name while whoever wrote that has not answered.
func settle(props map[string]any, flag string) (holds bool, basis string) {
	c := claimsOn(props, flag, true)
	if props[flag] == true && !c.answered && (!c.holds || stronger(c.owner, c.best)) {
		return true, c.stored
	}
	return c.holds, c.basis
}

// claims is what the claims on one flag come to.
type claims struct {
	holds       bool
	basis, best string // why, by the strongest claim that says so, and whose that is
	key         string // which one that is, of several of the same claimant
	// stored is the basis under its own name, and owner who gave it. answered reports whether
	// that one has a claim of its own, or, where it is not known who it was, any source has.
	stored, owner string
	answered      bool
}

// claimsOn reads the claims on a flag, and with marks what the changes that are open say too.
func claimsOn(props map[string]any, flag string, marks bool) claims {
	var c claims
	if flag == ontology.PropCrownJewel {
		c.stored, _ = props[ontology.PropCrownJewelBasis].(string)
	}
	c.owner = JewelClaimant(c.stored, "")
	for key, answer := range props {
		why, _ := answer.(string)
		says := answer == true || why != ""
		by, claimed := strings.CutPrefix(key, ClaimKey(flag, ""))
		switch {
		case !claimed:
			var mark bool
			if by, _, mark = marked(key, flag); !mark || !marks {
				continue
			}
		case c.owner == "":
			c.answered = c.answered || strength(by) == strength("")
		default: // of a classifier that the basis does not name, any will do
			c.answered = c.answered || by == c.owner || strings.HasSuffix(c.owner, ":") && strings.HasPrefix(by, c.owner)
		}
		// What runs goes before a change of the same claimant, and "claim:" before "proposed:".
		if says && (!c.holds || stronger(by, c.best) || by == c.best && key < c.key) {
			c.holds, c.basis, c.best, c.key = true, why, by, key
		}
	}
	return c
}

// strength orders the claimants of a crown jewel, as the analyzer weighs the basis each of
// them gives (jewelWeight): a classifier, a tag, a source by itself, a guess.
func strength(claimant string) int {
	kind, _, _ := strings.Cut(claimant, ":")
	switch kind {
	case "classified":
		return 3
	case ontology.CrownJewelBasisTagged:
		return 2
	case "inferred":
		return 0
	}
	return 1
}

func stronger(a, b string) bool {
	if sa, sb := strength(a), strength(b); sa != sb {
		return sa > sb
	}
	return a < b
}

// Settle settles the nodes of a read, in place.
func Settle(nodes []ontology.Node) {
	for i, n := range nodes {
		nodes[i] = Settled(n)
	}
}

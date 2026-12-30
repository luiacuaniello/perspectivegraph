package analyzer

import (
	"fmt"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NotAllClear says why it is not an all-clear that no attack path is open, as the end of a
// sentence. It is empty when it is one: there was a sensitive asset to reach and an entry point
// to start from, the last pass searched between them, and no sensitive asset is itself exposed,
// which is no path because there is no step to take. Whatever tells somebody that there is no
// attack path asks here first. The dashboard has the same cases (todayHeadline.ts).
//
// nodes is the graph as whoever asks may see it. limited is true when that is a part of it, and
// others are then the open paths through none of their applications: such a path is not listed for
// them, and can lead to a sensitive asset that they do see. risk is the last pass's: it lists each
// sensitive asset that the pass searched a path to.
func NotAllClear(nodes []ontology.Node, others []AttackPath, risk RiskSimulation, limited bool) string {
	searched, reached := make(map[string]bool, len(risk.CrownJewels)), make(map[string]bool, len(others))
	for _, j := range risk.CrownJewels {
		searched[j.ID] = true
	}
	for _, p := range others {
		reached[p.Target().ID] = true
	}
	entries, sensitive, exposed, unlisted, looked := 0, 0, 0, 0, false
	for _, n := range nodes {
		if n.IsSeed() {
			entries++
		}
		if n.Bool(ontology.PropCrownJewel) {
			sensitive++
			looked = looked || searched[n.ID]
			if n.InternetExposed() {
				exposed++
			}
			if reached[n.ID] {
				unlisted++
			}
		}
	}

	seen, listed := "", " (see the policy violations)"
	if limited { // the violation of another team's asset is not listed for this one
		seen, listed = " that this access may see", ""
	}
	switch {
	case exposed > 0:
		return fmt.Sprintf("%d sensitive asset(s)%s can be reached from the internet directly, without any path%s", exposed, seen, listed)
	case unlisted > 0:
		return fmt.Sprintf("%d sensitive asset(s)%s can be reached by a path that goes through none of its applications", unlisted, seen)
	case len(nodes) == 0:
		return "no asset" + seen + " has been read yet"
	case sensitive == 0:
		return "no asset" + seen + " is marked sensitive, so there was nothing to search a path to"
	case entries == 0:
		return "no asset" + seen + " is an entry point, as far as the engine knows, so there was nowhere to search a path from"
	case !looked:
		return "the analysis of the sensitive assets and entry points" + seen + " has not finished yet"
	}
	return ""
}

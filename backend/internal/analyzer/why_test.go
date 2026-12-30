package analyzer

import (
	"testing"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A hop is explained by what its source found, and not by what such a hop is in general: the
// reader has to know which permission to take away.
func TestAHopSaysWhatGivesIt(t *testing.T) {
	for _, tc := range []struct {
		edge       ontology.EdgeType
		via        map[string]string
		reason, un string
	}{
		{edge: ontology.EdgeCanEscalateTo, via: map[string]string{ontology.PropReason: "already administrator-equivalent (Allow *:*)"},
			reason: "it is already administrator-equivalent (Allow *:*)"},
		{edge: ontology.EdgeCanEscalateTo, via: map[string]string{ontology.PropPrimitives: "a; b", ontology.PropUnverified: "no boundary"},
			reason: "its policies allow a way to become an administrator: a, or b", un: "no boundary"},
		{edge: ontology.EdgeCanEscalateTo, via: map[string]string{ontology.PropPrimitives: "a; b; c; d; e"},
			reason: "its policies allow 5 ways to become an administrator: a, b, c and 2 more"},
		{edge: ontology.EdgeCanEscalateTo, via: map[string]string{ontology.PropK8sEscalation: "secrets/read"},
			reason: "its rules grant secrets/read, a way to take over other accounts of the cluster"},
		{edge: ontology.EdgeCanEscalateTo},
		{edge: ontology.EdgeEscapesTo, reason: "the container can reach its host: hostNetwork"},
		{edge: ontology.EdgeAssumes},
	} {
		p := AttackPath{Steps: []Step{{EdgeType: tc.edge, From: "from", To: "to", Via: tc.via}},
			Nodes: []ontology.Node{{ID: "from", Properties: map[string]any{"k8s_escape": "hostNetwork"}}, {ID: "to"}}}
		if reason, un := p.Why(0); reason != tc.reason || un != tc.un {
			t.Errorf("%s %v: %q, %q, want %q, %q", tc.edge, tc.via, reason, un, tc.reason, tc.un)
		}
	}
}

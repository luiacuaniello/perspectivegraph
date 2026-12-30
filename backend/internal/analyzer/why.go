package analyzer

import (
	"fmt"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// maxTechniques is how many techniques Why names. A policy that allows iam:* has them all, and
// the generated fix lists every one.
const maxTechniques = 3

// Why is what gives hop i, in one sentence, and what its source could not settle about it. Each
// is empty when the source says nothing.
func (p AttackPath) Why(i int) (reason, unverified string) {
	st := p.Steps[i]
	switch st.EdgeType {
	case ontology.EdgeCanEscalateTo:
		techniques := strings.Split(st.Via[ontology.PropPrimitives], "; ")
		switch {
		case st.Via[ontology.PropReason] != "":
			reason = "it is " + st.Via[ontology.PropReason]
		case st.Via[ontology.PropK8sEscalation] != "":
			reason = "its rules grant " + st.Via[ontology.PropK8sEscalation] + ", a way to take over other accounts of the cluster"
		case len(techniques) > maxTechniques:
			reason = fmt.Sprintf("its policies allow %d ways to become an administrator: %s and %d more",
				len(techniques), strings.Join(techniques[:maxTechniques], ", "), len(techniques)-maxTechniques)
		case techniques[0] != "":
			reason = "its policies allow a way to become an administrator: " + strings.Join(techniques, ", or ")
		}
	case ontology.EdgeEscapesTo:
		if how, _ := p.Nodes[i].Properties["k8s_escape"].(string); how != "" {
			reason = "the container can reach its host: " + how
		}
	}
	return reason, st.Via[ontology.PropUnverified]
}

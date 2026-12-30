package analyzer

import (
	"testing"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func TestTheEntryOfAPathIsHowAnAttackGetsIn(t *testing.T) {
	const reached, evaluated, open, key = ontology.PropInternetExposed, ontology.PropNetworkExposed, ontology.PropPublicAccess, ontology.PropCredentialExposed
	for name, c := range map[string]struct {
		props map[string]any
		want  Entry
	}{
		"a load balancer":                      {map[string]any{reached: true}, EntryInternet},
		"a bucket anyone may read":             {map[string]any{evaluated: true, open: true}, EntryPublic},
		"an IAM user":                          {map[string]any{key: true}, EntryCredential},
		"an IAM user, by a source that saw it": {map[string]any{key: true, evaluated: false, reached: true}, EntryCredential},
		"an identity the internet reaches too": {map[string]any{key: true, reached: true}, EntryInternet},
		"a role anyone may assume":             {map[string]any{key: true, reached: true, open: true}, EntryPublic},
		"a user while the setting is off":      {map[string]any{key: false, reached: true}, EntryInternet},
	} {
		if got := (AttackPath{Nodes: []ontology.Node{{Properties: c.props}, {}}}).Entry(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

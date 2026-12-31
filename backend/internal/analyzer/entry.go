package analyzer

import "github.com/luiacuaniello/perspectivegraph/pkg/ontology"

// Entry is how an attack gets in where a path starts (ontology.Node.IsSeed).
type Entry string

const (
	EntryInternet   Entry = "internet"   // the internet reaches the asset
	EntryPublic     Entry = "public"     // anyone may use it: a bucket anyone may read, a role anyone may assume
	EntryCredential Entry = "credential" // its credentials may have leaked: a premise (SEED_IAM_USERS), nothing seen
)

// Entry says how an attack gets in at the path's first asset. The premise comes last: an
// asset that is open as well needs no leak.
func (p AttackPath) Entry() Entry {
	switch n := p.Source(); {
	case n.Bool(ontology.PropPublicAccess):
		return EntryPublic
	case n.Bool(ontology.PropCredentialExposed) && !n.InternetExposed():
		return EntryCredential
	default:
		return EntryInternet
	}
}

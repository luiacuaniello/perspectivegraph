package analyzer

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// These ids leave the product. They are embedded in the id: of the generated Sigma rule
// and the tags: and output: of the Falco rule, and they key every suppression, ticket,
// verdict and audit record. So the properties below are about what a user deploys and
// stores, not about an internal string.

// stem is the readable half. It must stay valid UTF-8 whatever it is handed - the earlier
// version sliced the last N runes off a byte string and could split a multi-byte
// character, shipping a broken YAML id.
func TestStemNeverProducesInvalidUTF8(t *testing.T) {
	cases := []string{
		"payments-admin",
		"LoadBalancer:edge-alb",
		"支aaaaaaaaaaa", // mixed-width tail: the case that used to break
		"rôle-admin-café-x",
		"支払い管理者ロール",
		strings.Repeat("é", 20),
		"базы-данных-клиентов",
		"a",
		"",
	}
	for _, in := range cases {
		got := stem(in)
		if !utf8.ValidString(got) {
			t.Errorf("stem(%q) = %q, which is not valid UTF-8 - it would ship a broken YAML id", in, got)
		}
	}
}

// The readability property, which is the whole reason stem exists.
//
// Node ids are "<Label>:<name>". Keeping the last runes of the WHOLE id cut through both:
// "IAM_Role:payments-admin" became "yments-admin" and "LoadBalancer:edge-alb" became
// "cer:edge-alb" - strings that read as corruption in a file somebody pastes into a SIEM.
func TestStemKeepsTheAssetNameIntact(t *testing.T) {
	for in, want := range map[string]string{
		"IAM_Role:payments-admin":      "payments-admin",
		"LoadBalancer:edge-alb":        "edge-alb",
		"Container:payments":           "payments",
		"ServiceAccount:cluster-admin": "cluster-admin",
		"payments-admin":               "payments-admin",
	} {
		if got := stem(in); got != want {
			t.Errorf("stem(%q) = %q, want %q", in, got, want)
		}
	}
}

// A stem long enough to need cutting is cut on a separator, not through a word.
func TestStemCutsOnASeparator(t *testing.T) {
	got := stem("IAM_Role:payments-admin-emea-production-role")
	if strings.HasSuffix(got, "-") || len(got) == 0 {
		t.Fatalf("stem produced %q", got)
	}
	if !strings.HasPrefix("payments-admin-emea-production-role", got) {
		t.Errorf("stem(%q) = %q - it should be a prefix of the name, not a slice out of its middle", "payments-admin-emea-production-role", got)
	}
}

// THE property that matters, and the one that used to be missing.
//
// The critical-path builder composed an id from its two endpoints alone, so two different
// assets that shorten alike produced the same id for different routes - and suppressing
// one would suppress the other. The previous test only covered assets sharing a label
// prefix; the case that actually bit is the opposite one, two DIFFERENT labels wrapping
// the same name, which stem now deliberately collapses. The hash is what separates them.
func TestPathIDKeepsDistinctRoutesDistinct(t *testing.T) {
	groups := [][][]string{
		// Same asset name under different labels - stems collide by design, ids must not.
		{
			{"LoadBalancer:edge-alb", "IAM_Role:payments-admin"},
			{"LoadBalancer:edge-alb", "ServiceAccount:payments-admin"},
		},
		// Names that shorten alike.
		{
			{"LoadBalancer:edge-alb", "IAM_Role:payments-admin"},
			{"LoadBalancer:edge-alb", "IAM_Role:billing-admin"},
		},
		// Same endpoints, different route between them: the reason a hash of the WHOLE
		// path is needed rather than a hash of its ends.
		{
			{"LoadBalancer:edge-alb", "Container:payments", "IAM_Role:payments-admin"},
			{"LoadBalancer:edge-alb", "Container:web", "IAM_Role:payments-admin"},
		},
	}
	for _, g := range groups {
		seen := map[string][]string{}
		for _, seq := range g {
			id := pathID(assets(seq...))
			if prev, clash := seen[id]; clash {
				t.Errorf("pathID collapses %v and %v to %q - suppressing one would suppress the other", prev, seq, id)
			}
			seen[id] = seq
		}
	}
}

// assets are nodes known by their ids alone.
func assets(ids ...string) []ontology.Node {
	nodes := make([]ontology.Node, len(ids))
	for i, id := range ids {
		nodes[i] = ontology.Node{ID: id, Label: ontology.LabelContainer, Name: "any"}
	}
	return nodes
}

// Determinism: path ids are stored keys, so the same route must always produce the same
// id - across runs, and across the two builders that make them.
func TestPathIDIsDeterministic(t *testing.T) {
	seq := assets("LoadBalancer:edge-alb", "Container:payments", "IAM_Role:payments-admin")
	first := pathID(seq)
	for i := 0; i < 100; i++ {
		if got := pathID(seq); got != first {
			t.Fatalf("pathID is not deterministic: %q then %q", first, got)
		}
	}
	// And it reads as an identifier a human can recognise in a Sigma rule.
	if !strings.HasPrefix(first, "ap-edge-alb-payments-admin-") {
		t.Errorf("pathID = %q, want it to name both endpoints readably", first)
	}
}

// An empty route must not panic or produce a bare "ap--".
func TestPathIDHandlesTheEmptyRoute(t *testing.T) {
	if got := pathID(nil); got == "" || strings.Contains(got, "--") {
		t.Errorf("pathID(nil) = %q", got)
	}
}

// An id is a stored key: every suppression, ticket and verdict recorded so far is looked up
// by it. So a route none of whose assets is replaced by its controller keeps the id it has
// always had, byte for byte. The values are those the code before the workload keys gave.
func TestPathIDsRecordedBeforeWorkloadsAreKept(t *testing.T) {
	for _, tc := range []struct {
		want string
		ids  []string
	}{
		{"ap-edge-alb-payments-admin-e9c7c767", []string{"LoadBalancer:edge-alb", "Container:payments", "IAM_Role:payments-admin"}},
		{"ap-3f1c9a0b7d2e4f56-ffeeddccbbaa9988-73acbdda", []string{"LoadBalancer:3f1c9a0b7d2e4f56", "Container:9f8c0d1e2a3b4c5d", "Image:00112233aabbccdd", "Database:ffeeddccbbaa9988"}},
		{"ap-0123456789abcdef-0123456789abcdef-b8e39141", []string{"Storage_Bucket:0123456789abcdef"}},
		{"ap-lb-payments-admin-f9bf9332", []string{"lb", "svc", "payments-admin-emea-production-role"}},
		{"ap-rôle-café-支払い管理者ロール-d1d523f7", []string{"LoadBalancer:rôle-café", "IAM_Role:支払い管理者ロール"}},
	} {
		if got := pathID(assets(tc.ids...)); got != tc.want {
			t.Errorf("the id of %v = %q, want %q", tc.ids, got, tc.want)
		}
	}
}

// An asset that goes by its workload is named in the id by the workload's name, without what the
// name of a group may hold and the tag of a rule may not.
func TestPathIDNamesTheWorkload(t *testing.T) {
	for workload, want := range map[string]string{
		"cluster=eu/prod/Deployment/api":        "ap-api-admin-",
		"vpc-1/AutoScalingGroup/web tier (été)": "ap-web-tier---t---admin-",
	} {
		pod := ontology.Node{ID: "Container:9f8c0d1e2a3b4c5d", Label: ontology.LabelContainer,
			Properties: map[string]any{ontology.PropWorkload: workload}}
		if got := pathID([]ontology.Node{pod, assets("IAM_Role:admin")[0]}); !strings.HasPrefix(got, want) {
			t.Errorf("the id of a route from a replica of %q is %q, want it to begin with %q", workload, got, want)
		}
	}
}

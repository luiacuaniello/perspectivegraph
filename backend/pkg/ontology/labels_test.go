package ontology

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The vocabulary is closed, so a page that lists part of it tells a sender that a value the
// engine takes will be refused. Onboarding listed nine of the fifteen edge types.
func TestTheManualListsTheVocabulary(t *testing.T) {
	known := map[string]bool{}
	for l := range validLabels {
		known[string(l)] = true
	}
	for e := range validEdgeTypes {
		known[string(e)] = true
	}
	quoted := regexp.MustCompile("`([A-Za-z_]+)`")
	for page, list := range map[string][2]string{
		"how-it-works.md": {"| Category | Node labels", "\n\n"},
		"onboarding.md":   {"\nEdge types: ", "\n\n"},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "manual", page))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, found := strings.Cut(string(b), list[0])
		text, _, _ := strings.Cut(rest, list[1])
		if !found || text == "" {
			t.Fatalf("%s: no list of the vocabulary after %q", page, list[0])
		}
		listed := map[string]bool{}
		for _, m := range quoted.FindAllStringSubmatch(text, -1) {
			listed[m[1]] = true
			if m[1] != "V" && m[1] != "E" && !known[m[1]] {
				t.Errorf("%s lists %s, which the engine refuses", page, m[1])
			}
		}
		for v := range known {
			if !listed[v] {
				t.Errorf("%s does not list %s", page, v)
			}
		}
	}
}

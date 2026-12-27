package config

import (
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The drawings in docs/diagrams are written by hand. A page shows a broken picture when one is
// not well-formed, black shapes when a class has no rule, and unreadable words in dark mode
// when a colour has no dark version - and nothing else in CI opens them. They share one style
// block, so that they read as one set: a change to it goes into every file.
func TestTheDiagramsCanBeRead(t *testing.T) {
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "docs", "diagrams", "*.svg"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no diagrams in docs/diagrams (%v)", err)
	}
	var pages strings.Builder
	for _, dir := range []string{"README.md", "docs", "deploy"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
				return err
			}
			b, err := os.ReadFile(path)
			pages.Write(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	rule := regexp.MustCompile(`(?m)^\s*(text|\.\w+) \{([^}]*)\}`)
	colour := regexp.MustCompile(`(?:^|[\s;])(fill|stroke)\s*:\s*([^;\s]+)`)
	// What the rules of a style colour: ".box fill", ".box stroke".
	coloured := func(style string) (out []string) {
		for _, m := range rule.FindAllStringSubmatch(style, -1) {
			for _, c := range colour.FindAllStringSubmatch(m[2], -1) {
				if c[2] != "none" {
					out = append(out, m[1]+" "+c[1])
				}
			}
		}
		return out
	}
	var shared string
	for _, f := range files {
		name := filepath.Base(f)
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// The words someone who cannot see the drawing gets: on the page, and in the file.
		if !regexp.MustCompile(`!\[.{80,}\]\([^)]*diagrams/` + regexp.QuoteMeta(name)).MatchString(pages.String()) {
			t.Errorf("%s: no page shows it with a description", name)
		}
		words, classes := map[string]string{}, map[string]bool{}
		dec := xml.NewDecoder(strings.NewReader(string(b)))
		var in string
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			switch el := tok.(type) {
			case xml.StartElement:
				in = el.Name.Local
				if in == "script" || in == "image" || in == "foreignObject" || in == "a" {
					t.Errorf("%s: a <%s> does not work in a picture on a page", name, in)
				}
				styled := !slices.Contains([]string{"rect", "circle", "ellipse", "line", "polyline", "polygon", "path"}, in)
				for _, a := range el.Attr {
					switch {
					case a.Name.Local == "class":
						styled = true
						for _, c := range strings.Fields(a.Value) {
							classes["."+c] = true
						}
					case a.Name.Local == "fill" || a.Name.Local == "stroke" || a.Name.Local == "style" && colour.MatchString(a.Value):
						t.Errorf("%s: <%s %s=%q> keeps its colour in dark mode: use a class", name, in, a.Name.Local, a.Value)
					}
				}
				if !styled {
					t.Errorf("%s: a <%s> with no class is black", name, in)
				}
			case xml.EndElement:
				in = "" // what follows is between elements
			case xml.CharData:
				words[in] += string(el)
			}
		}
		for _, el := range []string{"title", "desc"} {
			if strings.TrimSpace(words[el]) == "" {
				t.Errorf("%s: no <%s>", name, el)
			}
		}
		style := words["style"]
		if shared == "" {
			shared = style
		} else if style != shared {
			t.Errorf("%s: its style is not the one of the other diagrams", name)
		}
		light, dark, _ := strings.Cut(style, "@media (prefers-color-scheme: dark)")
		for c := range classes {
			if !strings.Contains(light, "\n    "+c+" {") {
				t.Errorf("%s: no rule for %s", name, c)
			}
		}
		inDark := coloured(dark)
		for _, c := range coloured(light) {
			if !slices.Contains(inDark, c) {
				t.Errorf("%s: %s has no colour for dark mode", name, c)
			}
		}
	}
}

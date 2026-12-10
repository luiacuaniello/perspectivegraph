package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// readingFiles are how a plan is read (read.go); every other file of the package is a
// reader.
var readingFiles = map[string]bool{"plan.go": true, "placeholder.go": true, "read.go": true}

// A reader reads a plan only through reads that say whether the plan settles what they
// read, and keeps what each says, or drops it where a comment says why that is safe
// (read.go). A value read as the plan holds it - "" or nothing, when it is known only after
// apply - took away the route it opened, and a plan whose route ran through it passed:
// each such read was found by hand, one release after another. This finds them as they are
// written. It holds a reader to three things:
//
//   - it never reads a resource's values, or what the plan leaves unknown, itself (.Values,
//     .Unknown), nor through the reads that do not say whether the plan settles what they
//     read (str, strs, attr);
//   - a read that does - one whose last result is settled bool - is kept: it is the one
//     value an assignment or a declaration takes, or what a read of the same kind returns;
//   - where a reader drops a result of one that says whether the plan settles something
//     (_), a comment on that line, or on the lines right above it, says why, in words that
//     name it: "unsettled", "settled or not".
func TestReadersReadOnlyWhatTheyCanSettle(t *testing.T) {
	files := packageFiles(t)
	reads := settledReads(files)
	for _, name := range []string{"Single", "Members", "Flag", "Number", "Raw", "Assigned", "Count", "All", "Tags"} {
		if reads[name] == nil {
			t.Fatalf("%s no longer says whether the plan settles what it read: the test no longer finds what it holds readers to", name)
		}
	}
	readers := 0
	for _, f := range files {
		if readingFiles[f.name] {
			continue
		}
		readers++
		for _, problem := range unsettledReads(f, reads) {
			t.Error(problem)
		}
	}
	if readers < 10 {
		t.Errorf("only %d readers found: the test no longer reads them", readers)
	}

	// And it finds what it is for: a reader written each wrong way is caught, on the lines
	// marked so, and one written each right way is not.
	const bad = `package terraform

import (
	"maps"
	"strings"
)

func (p *Plan) bad(v View, r *Resource) (s string, settled bool) {
	a, _ := r.Values["a"].(string)                  // caught
	b := p.str(v, r, 0, "b")                        // caught
	c, _ := p.Single(v, r, "c")                     // caught
	if d, _ := p.Single(v, r, "d"); d != "" {       // caught
	}
	use(p.Single(v, r, "e"))                        // caught
	f, _, _ := p.Flag(v, r, "f")                    // caught: the comment names no reason
	_ = r.Unknown                                   // caught
	// unsettled: shown only
	g, _ := p.Single(v, r, "g")
	h, _ := p.Single(v, r, "h") // unsettled: shown only
	i, _ := p.Single(v, r, "i")                     // caught: the comment above is h's
	var j, _ = p.Single(v, r, "j")                  // caught
	k, _, resourceSettled, ok := p.methodKey(v, r)  // caught
	l, settled := p.Single(v, r, "l")
	m, n, _ := p.Number(v, r, "m") // settled or not: shown only
	if strings.Count("x", "y") > 0 {
	}
	for o := range maps.Values(m) {
	}
	return p.Single(v, r, "q")
}

func (p *Plan) worse(v View, r *Resource) string {
	return p.Single(v, r, "w") // caught
}
`
	f, err := parseGo("bad.go", []byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	var want []int
	for i, line := range strings.Split(bad, "\n") {
		if strings.Contains(line, "// caught") {
			want = append(want, i+1)
		}
	}
	var got []int
	at := regexp.MustCompile(`^bad\.go:(\d+):`)
	for _, problem := range unsettledReads(f, reads) {
		m := at.FindStringSubmatch(problem)
		if m == nil {
			t.Fatalf("a problem without its line: %s", problem)
		}
		n, _ := strconv.Atoi(m[1])
		got = append(got, n)
	}
	if !slices.Equal(got, want) {
		t.Errorf("caught on lines %v, want %v", got, want)
	}
}

// goFile is a file of the package, parsed with its comments.
type goFile struct {
	name string
	fset *token.FileSet
	file *ast.File
	src  []byte
}

func parseGo(name string, src []byte) (goFile, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
	return goFile{name, fset, f, src}, err
}

// packageFiles are the package's files, its tests left out.
func packageFiles(t *testing.T) []goFile {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var out []goFile
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parseGo(name, src)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

// settledReads are, by name, the package's functions whose last result is settled bool,
// with the names of their results.
func settledReads(files []goFile) map[string][]string {
	out := map[string][]string{}
	for _, f := range files {
		for _, d := range f.file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				if names := settledResults(fn.Type); names != nil {
					out[fn.Name.Name] = names
				}
			}
		}
	}
	return out
}

// settledResults are the names of a function's results when its last one is settled bool.
func settledResults(fn *ast.FuncType) []string {
	if fn.Results == nil {
		return nil
	}
	var names []string
	for _, field := range fn.Results.List {
		if len(field.Names) == 0 {
			names = append(names, "")
		}
		for _, n := range field.Names {
			names = append(names, n.Name)
		}
	}
	last := fn.Results.List[len(fn.Results.List)-1]
	if typ, ok := last.Type.(*ast.Ident); !ok || typ.Name != "bool" || names[len(names)-1] != "settled" {
		return nil
	}
	return names
}

// majorVersion is the last element of an import path that names a major version, not
// the package: encoding/json/v2 is json.
var majorVersion = regexp.MustCompile(`^v\d+$`)

// unsettledReads are what a reader reads without saying whether the plan settles it.
func unsettledReads(f goFile, reads map[string][]string) []string {
	packages := map[string]bool{}
	for _, im := range f.file.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := path.Base(p)
		if majorVersion.MatchString(name) {
			name = path.Base(path.Dir(p))
		}
		if im.Name != nil {
			name = im.Name.Name
		}
		packages[name] = true
	}
	var out []string
	problem := func(n ast.Node, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s:%d: ", f.name, f.fset.Position(n.Pos()).Line)+fmt.Sprintf(format, args...))
	}
	var stack []ast.Node
	ast.Inspect(f.file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		stack = append(stack, n)
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && packages[x.Name] {
				return true // maps.Values
			}
			if n.Sel.Name == "Values" || n.Sel.Name == "Unknown" {
				problem(n, "reads the plan's %s itself: read it through a read that says whether the plan settles it (read.go)", n.Sel.Name)
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && packages[x.Name] {
				return true
			}
			name := sel.Sel.Name
			if name == "str" || name == "strs" || name == "attr" {
				problem(n, "reads through %s, which does not say whether the plan settles what it read: use Single, All, Members or another read of read.go", name)
				return true
			}
			results := reads[name]
			if results == nil {
				return true
			}
			var lhs []ast.Expr
			var stmt ast.Node
			switch parent := parent.(type) {
			case *ast.AssignStmt:
				if len(parent.Rhs) == 1 {
					lhs, stmt = parent.Lhs, parent
				}
			case *ast.ValueSpec:
				if len(parent.Values) == 1 {
					for _, id := range parent.Names {
						lhs = append(lhs, id)
					}
					stmt = parent
				}
			case *ast.ReturnStmt:
				if len(parent.Results) == 1 && returnsSettled(stack) {
					return true
				}
			}
			if stmt == nil {
				problem(n, "%s says whether the plan settles what it read, and is not kept: take its results into variables, or return them from a read of the same kind", name)
				return true
			}
			for i, x := range lhs {
				if id, ok := x.(*ast.Ident); ok && id.Name == "_" && i < len(results) &&
					strings.Contains(strings.ToLower(results[i]), "settled") && !f.says(stmt) {
					problem(n, "drops whether the plan settles what %s read (%s) with no comment saying why that is safe", name, results[i])
				}
			}
		}
		return true
	})
	return out
}

// returnsSettled reports whether the innermost function on the stack is a read that says
// whether the plan settles what it read: what it returns is then kept by whoever calls it.
func returnsSettled(stack []ast.Node) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		switch fn := stack[i].(type) {
		case *ast.FuncDecl:
			return settledResults(fn.Type) != nil
		case *ast.FuncLit:
			return settledResults(fn.Type) != nil
		}
	}
	return false
}

// says reports whether a comment on the lines of a statement, or one on lines of its own
// ending right above it, says why what it drops is safe: it names settledness.
func (f goFile) says(stmt ast.Node) bool {
	first, last := f.fset.Position(stmt.Pos()).Line, f.fset.Position(stmt.End()).Line
	for _, c := range f.file.Comments {
		if !strings.Contains(strings.ToLower(c.Text()), "settled") {
			continue
		}
		start, end := f.fset.Position(c.Pos()).Line, f.fset.Position(c.End()).Line
		if start >= first && start <= last {
			return true
		}
		if end == first-1 && f.alone(c.Pos()) {
			return true
		}
	}
	return false
}

// alone reports whether nothing comes before pos on its line: a comment there is on a line
// of its own, and not the end of the statement above.
func (f goFile) alone(pos token.Pos) bool {
	for i := f.fset.Position(pos).Offset - 1; i >= 0 && f.src[i] != '\n'; i-- {
		if f.src[i] != ' ' && f.src[i] != '\t' {
			return false
		}
	}
	return true
}

// What decides whether a value known only after apply is the configuration's - which a
// reader notes when it drops it - or the provider's to fill, which AWS leaves empty: any
// expression the configuration writes for it (written). From references; from a function
// of none, uuid() or timestamp(), which the plan writes as an expression holding neither
// references nor a constant; from a constant the provider makes known only after apply;
// and anything at all, where the plan holds no configuration for the resource. Each read
// that says whether the plan settles what it read is held to it.
func TestWhatTheConfigurationWritesIsNeverTheProvidersToFill(t *testing.T) {
	for _, c := range []struct {
		attr string
		read func(p *Plan, r *Resource) bool
	}{
		{"security_group_id", func(p *Plan, r *Resource) bool {
			_, settled := p.Single(Planned, r, "security_group_id")
			return settled
		}},
		{"security_group_id", func(p *Plan, r *Resource) bool { _, settled := p.Raw(Planned, r, "security_group_id"); return settled }},
		{"self", func(p *Plan, r *Resource) bool { _, _, settled := p.Flag(Planned, r, "self"); return settled }},
		{"from_port", func(p *Plan, r *Resource) bool { _, _, settled := p.Number(Planned, r, "from_port"); return settled }},
		{"cidr_blocks", func(p *Plan, r *Resource) bool { _, settled := p.All(Planned, r, "cidr_blocks"); return settled }},
		{"cidr_blocks", func(p *Plan, r *Resource) bool { _, settled := p.Count(Planned, r, "cidr_blocks"); return settled }},
		{"tags", func(p *Plan, r *Resource) bool { _, settled := p.Tags(Planned, r); return settled }},
	} {
		for _, w := range []struct {
			how  string
			expr map[string]any // nil: not written; absent: no configuration held
			held bool
		}{
			{"from a reference", map[string]any{"references": []any{"var.from_elsewhere"}}, true},
			{"from a function of none", map[string]any{}, true},
			{"as a constant", map[string]any{"constant_value": "x"}, true},
			{"in a configuration the plan does not hold", nil, false},
			{"not at all", nil, true},
		} {
			var root planParts
			root.add("", "aws_security_group_rule", "r", nil, map[string]any{c.attr: nil}, map[string]any{c.attr: true})
			if w.held {
				exprs := map[string]any{}
				if w.expr != nil {
					exprs[c.attr] = w.expr
				}
				root.declare("aws_security_group_rule", "r", exprs)
			}
			p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
			if err != nil {
				t.Fatal(err)
			}
			want := w.how == "not at all"
			if got := c.read(p, p.byAddr[Planned]["aws_security_group_rule.r"]); got != want {
				t.Errorf("%s known only after apply, written %s: settled %v, want %v", c.attr, w.how, got, want)
			}
		}
	}
	// What AWS assigns on apply it never leaves empty: not settled, whoever writes it.
	var root planParts
	root.add("", "aws_instance", "web", nil, map[string]any{"public_ip": nil}, map[string]any{"public_ip": true})
	root.declare("aws_instance", "web", map[string]any{})
	p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, settled := p.Assigned(Planned, p.byAddr[Planned]["aws_instance.web"], "public_ip"); settled {
		t.Error("a public address known only after apply, which the configuration does not write, reads as settled")
	}
}

// Of tags known only after apply, only one that can mark a crown jewel unsettles them: a
// Name or an owner known only after apply decides no route, and noted, it would make the
// gate answer UNKNOWN to every plan that names its resources after a variable.
func TestOnlyATagThatCanMarkACrownJewelUnsettlesTheTags(t *testing.T) {
	for _, c := range []struct {
		what    string
		values  any
		unknown any
		settled bool
	}{
		{"a Name", map[string]any{"team": "web"}, map[string]any{"Name": true}, true},
		{"an owner and a cost centre", map[string]any{}, map[string]any{"owner": true, "cost-centre": true}, true},
		{"a classification", map[string]any{"Name": "db"}, map[string]any{"data-classification": true}, false},
		{"a crown-jewel tag, spelt otherwise", map[string]any{}, map[string]any{"Crown-Jewel": true}, false},
		{"the whole map", nil, true, false},
	} {
		var root planParts
		root.add("", "aws_instance", "db", nil, map[string]any{"tags": c.values}, map[string]any{"tags": c.unknown})
		root.declare("aws_instance", "db", map[string]any{"tags": map[string]any{"references": []any{"var.tags"}}})
		p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, settled := p.Tags(Planned, p.byAddr[Planned]["aws_instance.db"]); settled != c.settled {
			t.Errorf("%s known only after apply: settled %v, want %v", c.what, settled, c.settled)
		}
	}
}

// The tags a provider adds to every resource (default_tags) are a resource's as its own
// are: the plan holds them merged in tags_all. Known only after apply whole, they are what
// the provider configuration the resource is planned with writes: read where it writes them
// as a constant, unsettled where it writes them otherwise - unless the provider knew them
// while planning, written from the root module's variables, and the resource's own tags
// are all known: the provider then plans any merge, and had none to make. Written from
// anything else - what the plan creates, a function of none, a module's variable - it may
// know them only on apply, and merge them then.
func TestTheProvidersDefaultTagsAreTheResources(t *testing.T) {
	constant := []any{map[string]any{"tags": map[string]any{"constant_value": map[string]any{"data-classification": "restricted"}}}}
	fromVar := []any{map[string]any{"tags": map[string]any{"references": []any{"var.default_tags"}}}}
	created := []any{"terraform_data.gen.id", "terraform_data.gen"}
	fromCreated := []any{map[string]any{"tags": map[string]any{"references": created}}}
	fromVarAndCreated := []any{map[string]any{"tags": map[string]any{"references": append([]any{"var.default_tags"}, created...)}}}
	fromNone := []any{map[string]any{"tags": map[string]any{}}} // timestamp(): neither references nor a constant
	for _, c := range []struct {
		what            string
		values, unknown map[string]any
		key             string         // the provider configuration it is planned with
		defaults        map[string]any // default_tags, by provider configuration
		restricted      bool           // read as tagged data-classification = restricted
		settled         bool
	}{
		{"merged in tags_all", map[string]any{"tags": map[string]any{"Name": "db"}, "tags_all": map[string]any{"Name": "db", "data-classification": "restricted"}},
			nil, "aws.data", map[string]any{"aws.data": constant}, true, true},
		{"a crown-jewel tag in tags_all known only after apply", map[string]any{"tags": map[string]any{"Name": "db"}, "tags_all": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": map[string]any{"data-classification": true}}, "aws", map[string]any{"aws": fromVar}, false, false},
		{"known only after apply, written as a constant", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws", map[string]any{"aws": constant}, true, true},
		{"known only after apply, written as a constant for its own configuration", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws.data", map[string]any{"aws": nil, "aws.data": constant}, true, true},
		{"known only after apply, a tag of its own over the provider's", map[string]any{"tags": map[string]any{"data-classification": "public"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws", map[string]any{"aws": constant}, false, true},
		{"known only after apply, written from a variable", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws", map[string]any{"aws": fromVar}, false, false},
		{"known only after apply, its own all known", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws", map[string]any{"aws": fromVar}, false, true},
		{"known only after apply, its own all known, written from what the plan creates", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws", map[string]any{"aws": fromCreated}, false, false},
		{"known only after apply, its own all known, written from a variable and what the plan creates", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws", map[string]any{"aws": fromVarAndCreated}, false, false},
		{"known only after apply, its own all known, written from a function of none", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws", map[string]any{"aws": fromNone}, false, false},
		{"known only after apply, its own all known, written in a module from its variable", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "module.data:aws", map[string]any{"module.data:aws": fromVar}, false, false},
		{"known only after apply, none written", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws", map[string]any{"aws": nil}, false, true},
		{"known only after apply, written for another configuration", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws", map[string]any{"aws": nil, "aws.data": fromVar}, false, true},
		{"known only after apply, of a configuration the plan does not hold", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags": map[string]any{"owner": true}, "tags_all": true}, "aws.gone", map[string]any{"aws.data": fromVar}, false, false},
		{"known only after apply, its own all known, of a configuration the plan does not hold", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws.gone", map[string]any{"aws.data": fromCreated}, false, false},
		{"known only after apply, its own all known, written as no block", map[string]any{"tags": map[string]any{"Name": "db"}},
			map[string]any{"tags_all": true}, "aws", map[string]any{"aws": constant[0]}, false, false},
	} {
		var root planParts
		root.add("", "aws_s3_bucket", "db", nil, c.values, c.unknown)
		root.declare("aws_s3_bucket", "db", map[string]any{"tags": map[string]any{"references": []any{"var.tags"}}})
		var doc map[string]any
		if err := json.Unmarshal(testPlanJSON(t, root, "", planParts{}), &doc); err != nil {
			t.Fatal(err)
		}
		cfg := doc["configuration"].(map[string]any)
		cfg["root_module"].(map[string]any)["resources"].([]any)[0].(map[string]any)["provider_config_key"] = c.key
		providers := map[string]any{}
		for key, d := range c.defaults {
			exprs := map[string]any{"region": map[string]any{"constant_value": "eu-north-1"}}
			if d != nil {
				exprs["default_tags"] = d
			}
			providers[key] = map[string]any{"name": "aws", "expressions": exprs}
		}
		cfg["provider_config"] = providers
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Read(bytes.NewReader(raw), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		tags, settled := p.Tags(Planned, p.byAddr[Planned]["aws_s3_bucket.db"])
		if restricted := tags["data-classification"] == "restricted"; restricted != c.restricted || settled != c.settled {
			t.Errorf("%s: tags %v, settled %v - want restricted %v, settled %v", c.what, tags, settled, c.restricted, c.settled)
		}
	}
}

// A note is what keeps a value a reader drops from passing: each is held here to the case it
// is for, beside the one it is not for - where it would make the gate answer UNKNOWN to a
// plan it can judge.
func TestEachReaderNotesWhatItCannotSettle(t *testing.T) {
	const trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	fromVar := func(attrs ...string) map[string]any {
		out := map[string]any{}
		for _, a := range attrs {
			out[a] = map[string]any{"references": []any{"var.from_the_pipeline"}}
		}
		return out
	}
	iamNotes := func(p *Plan) []string { _, n := p.iam(Planned); return n }
	s3Notes := func(p *Plan) []string { _, n := p.s3(Planned); return n }
	lambdaNotes := func(p *Plan) []string { _, n := p.lambda(Planned); return n }
	netNotes := func(p *Plan) []string { _, n := p.network(Planned); return n }
	staticBlock := map[string]any{"inline_policy": []any{map[string]any{"name": map[string]any{"constant_value": "a"},
		"policy": map[string]any{"constant_value": "{}"}}}}
	owner := []any{map[string]any{"id": "0123"}}
	everyone := []any{map[string]any{"grant": []any{map[string]any{"grantee": []any{map[string]any{"type": "Group",
		"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}}, "permission": "READ"}}, "owner": owner}}
	for _, c := range []struct {
		what            string
		typ             string
		values, unknown map[string]any
		exprs           map[string]any
		read            func(*Plan) []string
		note            string
		noted           bool
	}{
		{"a role's classification tag", "aws_iam_role", map[string]any{"name": "app", "assume_role_policy": trust, "tags": map[string]any{}},
			map[string]any{"tags": map[string]any{"classification": true}}, fromVar("tags"), iamNotes, "its tags are known only after apply", true},
		{"a role's Name tag", "aws_iam_role", map[string]any{"name": "app", "assume_role_policy": trust, "tags": map[string]any{}},
			map[string]any{"tags": map[string]any{"Name": true}}, fromVar("tags"), iamNotes, "its tags are known only after apply", false},
		{"a bucket's crown-jewel tag", "aws_s3_bucket", map[string]any{"bucket": "exports", "tags": map[string]any{}},
			map[string]any{"tags": map[string]any{"crown-jewel": true}}, fromVar("tags"), s3Notes, "its tags are known only after apply", true},
		{"a bucket's owner tag", "aws_s3_bucket", map[string]any{"bucket": "exports", "tags": map[string]any{}},
			map[string]any{"tags": map[string]any{"owner": true}}, fromVar("tags"), s3Notes, "its tags are known only after apply", false},
		{"a function's sensitivity tag", "aws_lambda_function", map[string]any{"function_name": "orders", "role": "arn:aws:iam::111122223333:role/app", "tags": map[string]any{}},
			map[string]any{"tags": map[string]any{"sensitivity": true}}, fromVar("tags"), lambdaNotes, "its tags are known only after apply", true},
		{"a function URL's authorization type", "aws_lambda_function_url", map[string]any{"function_name": "orders", "authorization_type": nil},
			map[string]any{"authorization_type": true, "function_url": true}, fromVar("authorization_type"), lambdaNotes, "whether it lets anyone in is known only after apply", true},
		{"a function URL's authorization type, known", "aws_lambda_function_url", map[string]any{"function_name": "orders", "authorization_type": "NONE"},
			map[string]any{"function_url": true}, map[string]any{}, lambdaNotes, "whether it lets anyone in is known only after apply", false},
		{"a permission's action", "aws_lambda_permission", map[string]any{"function_name": "orders", "principal": "*", "statement_id": "s", "action": nil},
			map[string]any{"action": true}, fromVar("action"), lambdaNotes, "what it lets them do is known only after apply", true},
		{"a permission's action, known", "aws_lambda_permission", map[string]any{"function_name": "orders", "principal": "*", "statement_id": "s", "action": "lambda:InvokeFunctionUrl"},
			map[string]any{}, map[string]any{}, lambdaNotes, "what it lets them do is known only after apply", false},
		{"a role's inline policies, beside a dynamic block", "aws_iam_role", map[string]any{"name": "app", "assume_role_policy": trust},
			map[string]any{"inline_policy": true}, staticBlock, iamNotes, "its inline policies are known only after apply", true},
		{"a role's inline policies, the provider's to fill", "aws_iam_role", map[string]any{"name": "app", "assume_role_policy": trust},
			map[string]any{"inline_policy": true}, map[string]any{}, iamNotes, "its inline policies are known only after apply", false},
		{"an instance's groups, none named", "aws_instance", map[string]any{"subnet_id": "subnet-0a1", "tags": map[string]any{}},
			map[string]any{"id": true, "vpc_security_group_ids": true, "security_groups": true}, map[string]any{}, netNotes, "its security groups are known only after apply", true},
		{"an instance's groups, named", "aws_instance", map[string]any{"subnet_id": "subnet-0a1", "vpc_security_group_ids": []any{"sg-0a1"}, "tags": map[string]any{}},
			map[string]any{"id": true, "security_groups": true}, map[string]any{}, netNotes, "its security groups are known only after apply", false},
		{"a load balancer's subnets, derived from the mapping it is created with", "aws_lb", map[string]any{"name": "edge", "load_balancer_type": "application",
			"security_groups": []any{"sg-0lb"}, "subnet_mapping": []any{map[string]any{"subnet_id": "subnet-0p1"}}},
			map[string]any{"arn": true, "id": true, "subnets": true}, map[string]any{}, netNotes, "the subnets it is in are known only after apply", false},
		{"an ACL's grants, in a dynamic block", "aws_s3_bucket_acl", map[string]any{"bucket": "exports", "acl": nil,
			"access_control_policy": []any{map[string]any{"owner": owner}}}, map[string]any{"access_control_policy": []any{map[string]any{"grant": true}}},
			map[string]any{"access_control_policy": []any{map[string]any{"owner": []any{map[string]any{"id": map[string]any{"constant_value": "0123"}}}}}},
			s3Notes, "the grants it sets are known only after apply", true},
		{"an ACL's grants, a name AWS gives in them", "aws_s3_bucket_acl", map[string]any{"bucket": "exports", "acl": nil, "access_control_policy": everyone},
			map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{"grantee": []any{map[string]any{"display_name": true}}}}}}},
			map[string]any{}, s3Notes, "the grants it sets are known only after apply", false},
		{"an ACL's grants, none", "aws_s3_bucket_acl", map[string]any{"bucket": "exports", "acl": nil,
			"access_control_policy": []any{map[string]any{"grant": []any{}, "owner": owner}}}, map[string]any{}, map[string]any{}, s3Notes,
			"the grants it sets are known only after apply", false},
		{"a canned ACL's grants, AWS's to fill", "aws_s3_bucket_acl", map[string]any{"bucket": "exports", "acl": "private"},
			map[string]any{"access_control_policy": true}, map[string]any{"acl": map[string]any{"constant_value": "private"}}, s3Notes,
			"the grants it sets are known only after apply", false},
	} {
		var root planParts
		root.add("", c.typ, "r", nil, c.values, c.unknown)
		root.declare(c.typ, "r", c.exprs)
		p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		notes := c.read(p)
		if noted := slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, c.note) }); noted != c.noted {
			t.Errorf("%s known only after apply: noted %v, want %v (notes %q)", c.what, noted, c.noted, notes)
		}
	}
}

// Block Public Access only takes away, so one the plan cannot place is left out: read as the
// plan's account's, an account-wide one whose account_id is known only after apply could
// close a route another account's leaves open.
func TestAnAccountBlockThePlanCannotPlaceIsLeftOut(t *testing.T) {
	for _, c := range []struct {
		what    string
		unknown map[string]any
		exprs   map[string]any
		applied bool
	}{
		{"its account known only after apply", map[string]any{"account_id": true}, map[string]any{"account_id": map[string]any{"references": []any{"var.account"}}}, false},
		{"its account the provider's own", map[string]any{"account_id": true}, map[string]any{}, true},
	} {
		var root planParts
		root.add("", "aws_s3_account_public_access_block", "all", nil, map[string]any{"block_public_policy": true, "restrict_public_buckets": true}, c.unknown)
		root.declare("aws_s3_account_public_access_block", "all", c.exprs)
		p, err := Read(bytes.NewReader(testPlanJSON(t, root, "", planParts{})), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := p.s3(Planned)
		applied := slices.ContainsFunc(b.Policies, func(part custodianPart) bool { return part.Resource == "aws.account" })
		if applied != c.applied {
			t.Errorf("an account-wide Block Public Access, %s: applied %v, want %v", c.what, applied, c.applied)
		}
	}
}

// Laid over the account, a network ACL rule of the state the plan starts from is kept only
// where the plan leaves its number, its direction and its ACL as they were: what it does not
// settle there it may change, and the account's entry is read as gone - a deny the plan may
// move is not left standing in the way of a route it opens.
func TestARuleThePlanMayMoveIsReadAsGone(t *testing.T) {
	prior := map[string]any{"network_acl_id": "acl-0a1", "rule_number": 100, "egress": false, "rule_action": "deny"}
	for _, c := range []struct {
		what    string
		unknown string // the planned value known only after apply; "" for none
		dropped bool
	}{
		{"as it was", "", false},
		{"its direction known only after apply", "egress", true},
		{"its number known only after apply", "rule_number", true},
		{"its ACL known only after apply", "network_acl_id", true},
	} {
		values, unknown, exprs := maps.Clone(prior), map[string]any{}, map[string]any{}
		if c.unknown != "" {
			values[c.unknown], unknown[c.unknown] = nil, true
			exprs[c.unknown] = map[string]any{"references": []any{"var.from_the_pipeline"}}
		}
		var root planParts
		root.add("", "aws_network_acl_rule", "deny_ssh", nil, values, unknown)
		root.declare("aws_network_acl_rule", "deny_ssh", exprs)
		var plan map[string]any
		if err := json.Unmarshal(testPlanJSON(t, root, "", planParts{}), &plan); err != nil {
			t.Fatal(err)
		}
		plan["prior_state"] = map[string]any{"values": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": "aws_network_acl_rule.deny_ssh", "mode": "managed", "type": "aws_network_acl_rule", "name": "deny_ssh", "values": prior}}}}}
		raw, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Read(bytes.NewReader(raw), "111122223333", "")
		if err != nil {
			t.Fatal(err)
		}
		dropped := slices.Contains(p.droppedACLEntries()["acl-0a1"], entryKey{false, 100})
		if dropped != c.dropped {
			t.Errorf("a rule %s: read as gone %v, want %v", c.what, dropped, c.dropped)
		}
	}
}

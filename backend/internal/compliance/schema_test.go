package compliance

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// model is the part of OSCAL 1.1.2 the export writes, read from NIST's JSON schema for
// assessment results: the keys each object may have, "!" on the ones it must have, and what
// kind of value each takes - another object, a list of at least one ("[]"), one of some words
// ("a|b"), or one of kinds. The schema refuses a key it does not name, so one that the export
// starts to write has to be looked up there and added here.
var model = map[string]map[string]string{
	"document":           {"assessment-results!": "assessment-results"},
	"assessment-results": {"uuid!": "uuid", "metadata!": "metadata", "import-ap!": "import-ap", "results!": "[]result"},
	"metadata":           {"title!": "text", "last-modified!": "time", "version!": "string", "oscal-version!": "string"},
	"import-ap":          {"href!": "string"},
	"result": {"uuid!": "uuid", "title!": "text", "description!": "text", "start!": "time", "end": "time", "props": "[]prop",
		"reviewed-controls!": "reviewed-controls", "observations": "[]observation", "risks": "[]risk", "findings": "[]finding"},
	"reviewed-controls": {"control-selections!": "[]control-selection"},
	"control-selection": {"description": "text", "include-controls": "[]control"},
	"control":           {"control-id!": "token"},
	"prop":              {"name!": "token", "value!": "string", "ns": "string", "remarks": "text"},
	"observation": {"uuid!": "uuid", "title": "text", "description!": "text", "props": "[]prop",
		"methods!": "[]EXAMINE|INTERVIEW|TEST|UNKNOWN", "collected!": "time", "remarks": "text"},
	"risk": {"uuid!": "uuid", "title!": "text", "description!": "text", "statement!": "text", "props": "[]prop",
		"status!": "open|investigating|remediating|deviation-requested|deviation-approved|closed"},
	"finding": {"uuid!": "uuid", "title!": "text", "description!": "text", "target!": "target",
		"related-observations": "[]related-observation", "related-risks": "[]related-risk"},
	"target":              {"type!": "statement-id|objective-id", "target-id!": "token", "status!": "status"},
	"status":              {"state!": "satisfied|not-satisfied"},
	"related-observation": {"observation-uuid!": "uuid"},
	"related-risk":        {"risk-uuid!": "uuid"},
}

// kinds are the forms of a value that the same schema gives. A "string" is one line, not
// empty, with no space at either end; "text" is prose, free of that.
var kinds = map[string]*regexp.Regexp{
	"uuid":   regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[45][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$`),
	"token":  regexp.MustCompile(`^(\p{L}|_)(\p{L}|\p{N}|[.\-_])*$`),
	"string": regexp.MustCompile(`^\S(.*\S)?$`),
	"text":   regexp.MustCompile(``),
}

// check lists what is wrong with v, the value at a place in the document.
func check(kind string, v any, at string) (wrong []string) {
	say := func(format string, args ...any) { wrong = append(wrong, at+": "+fmt.Sprintf(format, args...)) }

	if of, isList := strings.CutPrefix(kind, "[]"); isList {
		list, _ := v.([]any)
		if len(list) == 0 {
			say("needs at least one %s", of)
		}
		for i, item := range list {
			wrong = append(wrong, check(of, item, fmt.Sprintf("%s[%d]", at, i))...)
		}
		return wrong
	}
	if keys, isObject := model[kind]; isObject {
		obj, ok := v.(map[string]any)
		if !ok {
			say("is no %s", kind)
			return wrong
		}
		for key := range keys {
			if name, must := strings.CutSuffix(key, "!"); must && obj[name] == nil {
				say("has no %s", name)
			}
		}
		for name, val := range obj {
			of, known := keys[name+"!"]
			if !known {
				of, known = keys[name]
			}
			if !known {
				say("has %s, which the model does not know", name)
				continue
			}
			wrong = append(wrong, check(of, val, at+"."+name)...)
		}
		return wrong
	}
	s, isString := v.(string)
	switch form := kinds[kind]; {
	case !isString:
		say("%v is no string", v)
	case kind == "time":
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			say("%v", err)
		}
	case form != nil:
		if !form.MatchString(s) {
			say("%q is no %s", v, kind)
		}
	case !slices.Contains(strings.Split(kind, "|"), s):
		say("%q is none of %s", v, kind)
	}
	return wrong
}

// problems is what the model has against a document.
func problems(t *testing.T, doc Document) []string {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return check("document", v, "document")
}

// The export is offered as an OSCAL 1.1.2 document, and a tool that checks its input refuses
// the whole file for one missing key. Every result lacked the reviewed-controls that the model
// asks for, whatever the posture: the test looked for four key names.
func TestTheExportIsAValidOSCALDocument(t *testing.T) {
	now := time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)
	for name, doc := range map[string]Document{
		"no path":       Build(of(nil), now),
		"runtime alert": Build(of(samplePaths()), now),
		"every control": Build(of(everyControl()), now),
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range problems(t, doc) {
				t.Error(p)
			}
		})
	}
}

// The check itself has to be able to say no.
func TestTheOSCALCheckFindsWhatIsWrong(t *testing.T) {
	for want, damage := range map[string]func(*Result){
		"reviewed-controls.control-selections: needs at least one": func(r *Result) { r.ReviewedControls.ControlSelections = nil },
		`control-id: "SC 7" is no token`:                           func(r *Result) { r.ReviewedControls.ControlSelections[0].IncludeControls[0].ID = "SC 7" },
		`risks[0].uuid: "risk-1" is no uuid`:                       func(r *Result) { r.Risks[0].UUID = "risk-1" },
		`start: parsing time`:                                      func(r *Result) { r.Start = "2026-06-14" },
		`state: "open" is none of`:                                 func(r *Result) { r.Findings[0].Target.Status.State = "open" },
		`props[0].value: "" is no string`:                          func(r *Result) { r.Risks[0].Props[0].Value = "" },
	} {
		t.Run(want, func(t *testing.T) {
			doc := Build(of(samplePaths()), time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC))
			damage(&doc.AssessmentResults.Results[0])
			if got := problems(t, doc); !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, want) }) {
				t.Errorf("found %v", got)
			}
		})
	}
}

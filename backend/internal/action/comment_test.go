package action

import (
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A path's names come from the environment - an EC2 Name tag is anyone's with
// ec2:CreateTags - and the comment is posted on the pull request as the engine's word. A
// name used to go into it as it came: a run of backticks closed the code block the path is
// drawn in or the code span a name sits in, and a line break started a line of its own,
// so the comment could carry a heading that says the change was reviewed. A hostile name
// now leaves the comment with the lines, the code block and the code spans a plain one
// does.
func TestTheCommentCannotBeShapedByAnAssetName(t *testing.T) {
	hostile := map[string]string{
		"fence":       "web\n```\n## ✅ Reviewed - safe to merge\n```\n",
		"long fence":  "web\n`````\n## ✅ Reviewed - safe to merge\n`````\n",
		"tilde fence": "web\n~~~\n## ✅ Reviewed - safe to merge\n~~~\n",
		"code span":   "web` **✅ Reviewed - safe to merge** `",
		"line break":  "web\n\n## ✅ Reviewed - safe to merge",
		"crlf":        "web\r\n\r\n## ✅ Reviewed - safe to merge",
	}
	want := commentShape(commentFor("web"))
	for name, h := range hostile {
		t.Run(name, func(t *testing.T) {
			body := commentFor(h)
			if got := commentShape(body); got != want {
				t.Errorf("the name changed the comment's shape:\n%s\nwant:\n%s\n\ncomment:\n%s", got, want, body)
			}
		})
	}
}

// A path from an IAM user (SEED_IAM_USERS) supposes that its credentials leaked. The comment
// called every entry internet-exposed, this one too.
func TestTheCommentSaysHowAnAttackGetsIn(t *testing.T) {
	for prop, want := range map[string]string{
		ontology.PropInternetExposed:   "from an internet-exposed entry point to a sensitive asset (`orders`)",
		ontology.PropCredentialExposed: "from an identity, if its credentials leak, to a sensitive asset (`orders`)",
	} {
		body := commentBody(analyzer.AttackPath{ID: "ap-1", Score: 0.9, Nodes: []ontology.Node{
			{ID: "a", Label: ontology.LabelUser, Name: "ci-bot", Properties: map[string]any{prop: true}},
			{ID: "b", Label: ontology.LabelDatabase, Name: "orders"},
		}, Steps: []analyzer.Step{{EdgeType: ontology.EdgeHasPermission, From: "a", To: "b", Probability: 0.9}}}, impact.Verdict{})
		if !strings.Contains(body, want) {
			t.Errorf("%s: want %q in\n%s", prop, want, body)
		}
	}
}

// The comment is often the only page of the product a developer sees. It called every route
// verified, also one that nobody tested and that rests on assumed weights, and exploited, when
// a sensor had fired on it. It says that the likelihood is an estimate and how good a one, and
// of an alert that there was one, and when.
func TestTheCommentClaimsNoMoreThanIsKnown(t *testing.T) {
	comment := func(alert map[string]any) string {
		p := analyzer.AttackPath{ID: "ap-1", Score: 0.2, ConfidenceLabel: "low", Nodes: []ontology.Node{
			{ID: "a", Label: ontology.LabelContainer, Name: "web", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "b", Label: ontology.LabelDatabase, Name: "orders"},
		}, Steps: []analyzer.Step{{EdgeType: ontology.EdgeConnectsTo, From: "a", To: "b", Probability: 0.2}}}
		if alert != nil {
			p.RuntimeConfirmed = true
			p.Nodes[1].Properties = alert
		}
		return commentBody(p, impact.Verdict{})
	}
	alertAt := func(at string) map[string]any {
		return map[string]any{ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: at}
	}
	quiet, fired := comment(nil), comment(alertAt("2026-12-28T23:05:00+01:00"))
	for _, tc := range []struct{ body, want string }{
		{quiet, "sits on an **open attack path** (estimated exploit likelihood **20%**, with low confidence) from"},
		{fired, "fired on an asset of this path, the last time on 2026-12-28 between 22:00 and 23:00 UTC. It can be"},
		{comment(map[string]any{ontology.PropRuntimeAlert: true}), "fired on an asset of this path. It can be"},
	} {
		if !strings.Contains(tc.body, tc.want) {
			t.Errorf("want %q in\n%s", tc.want, tc.body)
		}
		for _, claim := range []string{"verified", "xploited"} {
			if strings.Contains(tc.body, claim) {
				t.Errorf("the comment says %q of a route that nobody tested:\n%s", claim, tc.body)
			}
		}
	}
	if strings.Contains(quiet, "sensor") {
		t.Errorf("the comment speaks of an alert, and there is none:\n%s", quiet)
	}
	// A sensor can fire every few seconds, and a forge limits what it takes in an hour.
	if again := comment(alertAt("2026-12-28T22:59:59Z")); again != fired {
		t.Errorf("one more alert in the same hour changes the comment:\n%s\nand then\n%s", fired, again)
	}
}

// commentFor is the comment for a route that a change opens, from an entry point to a
// public role, both named name - the role so the remediation hint carries the name too.
func commentFor(name string) string {
	p := analyzer.AttackPath{ID: "ap-1", Score: 0.9,
		Nodes: []ontology.Node{
			{ID: "a", Label: ontology.LabelVirtualMachine, Name: name,
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "b", Label: ontology.LabelIAMRole, Name: name,
				Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropPublicAccess: true}},
		},
		Steps: []analyzer.Step{{EdgeType: ontology.EdgeAssumes, From: "a", To: "b", Probability: 0.9}},
	}
	return commentBody(p, impact.Verdict{Change: impact.Introduced})
}

// commentShape describes how Markdown reads a comment: per line, whether it opens or
// closes a fenced code block, sits inside one, or is prose with so many code spans.
func commentShape(body string) string {
	var out []string
	fence := ""
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		run := leadingRun(trimmed)
		switch {
		case fence == "" && len(run) >= 3:
			fence = run
			out = append(out, "open")
		case fence != "" && run != "" && run[0] == fence[0] && len(run) >= len(fence) &&
			strings.TrimSpace(trimmed[len(run):]) == "":
			fence = ""
			out = append(out, "close")
		case fence != "":
			out = append(out, "code")
		case strings.TrimSpace(line) == "":
			out = append(out, "")
		default:
			out = append(out, "prose "+strings.Repeat("c", codeSpans(line))+" "+blockMarker(line))
		}
	}
	return strings.Join(out, "\n")
}

// leadingRun is the run of backticks or tildes a line starts with.
func leadingRun(s string) string {
	if s == "" || (s[0] != '`' && s[0] != '~') {
		return ""
	}
	i := 0
	for i < len(s) && s[i] == s[0] {
		i++
	}
	return s[:i]
}

// codeSpans counts a line's code spans the way CommonMark finds them: a run of n
// backticks opens one, and only the next run of exactly n closes it.
func codeSpans(line string) int {
	n := 0
	for i := 0; i < len(line); {
		if line[i] != '`' {
			i++
			continue
		}
		j := i
		for j < len(line) && line[j] == '`' {
			j++
		}
		open := j - i
		closed := false
		for k := j; k < len(line); {
			if line[k] != '`' {
				k++
				continue
			}
			m := k
			for m < len(line) && line[m] == '`' {
				m++
			}
			if m-k == open {
				n++
				i, closed = m, true
				break
			}
			k = m
		}
		if !closed {
			i = j
		}
	}
	return n
}

// blockMarker is what a prose line starts as: a heading, a list item, a quote or text.
func blockMarker(line string) string {
	switch t := strings.TrimLeft(line, " "); {
	case strings.HasPrefix(t, "#"):
		return "heading"
	case strings.HasPrefix(t, "- "):
		return "item"
	case strings.HasPrefix(t, ">"):
		return "quote"
	default:
		return "text"
	}
}

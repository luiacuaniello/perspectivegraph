package iam

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func TestBuildsPrivescGraph(t *testing.T) {
	f, err := os.Open("../../../testdata/iam-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	events, err := New().Parse(f, ingestion.Options{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ev := events[0]

	byID := map[string]ontology.Node{}
	for _, n := range ev.Nodes {
		byID[n.ID] = n
	}
	escalatesTo := func(from, to string) bool {
		for _, e := range ev.Edges {
			if e.Type == ontology.EdgeCanEscalateTo && e.From == from && e.To == to {
				return true
			}
		}
		return false
	}
	has := func(et ontology.EdgeType, from, to string) bool {
		for _, e := range ev.Edges {
			if e.Type == et && e.From == from && e.To == to {
				return true
			}
		}
		return false
	}

	adminID := ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:account-admin")
	publicDeployer := ontology.NewID(ontology.LabelIAMRole, "arn:aws:iam::123456789012:role/public-deployer")
	adminRole := ontology.NewID(ontology.LabelIAMRole, "arn:aws:iam::123456789012:role/admin-role")
	appReadonly := ontology.NewID(ontology.LabelIAMRole, "arn:aws:iam::123456789012:role/app-readonly")
	ciBot := ontology.NewID(ontology.LabelUser, "arn:aws:iam::123456789012:user/ci-bot")

	// The crown jewel exists and is marked as such.
	if j, ok := byID[adminID]; !ok || !j.Bool(ontology.PropCrownJewel) {
		t.Fatalf("account-admin should be a crown jewel: %+v", j)
	}

	// A role anyone can assume is internet-reachable - the seed of a full path.
	if r, ok := byID[publicDeployer]; !ok || !r.Bool(ontology.PropInternetExposed) {
		t.Errorf("public-deployer (trust *) should be internet_exposed: %+v", r)
	}

	// The self-contained critical path: public-deployer (PassRole+Lambda) → admin.
	if !escalatesTo(publicDeployer, adminID) {
		t.Error("missing public-deployer --CAN_ESCALATE_TO--> account-admin")
	}
	// A user with iam:AttachUserPolicy can escalate.
	if !escalatesTo(ciBot, adminID) {
		t.Error("missing ci-bot --CAN_ESCALATE_TO--> account-admin")
	}
	// An already-admin role still points at the crown jewel.
	if !escalatesTo(adminRole, adminID) {
		t.Error("missing admin-role --CAN_ESCALATE_TO--> account-admin")
	}
	// Role chaining: ci-bot is trusted to assume admin-role.
	if !has(ontology.EdgeAssumes, ciBot, adminRole) {
		t.Error("missing ci-bot --ASSUMES--> admin-role (trust policy)")
	}

	// Precision: a read-only role must NOT be flagged as able to escalate.
	if escalatesTo(appReadonly, adminID) {
		t.Error("app-readonly is benign and must not escalate (false positive)")
	}
}

func TestMatchActionWildcards(t *testing.T) {
	cases := []struct {
		pattern, action string
		want            bool
	}{
		{"*", "iam:AttachRolePolicy", true},
		{"iam:*", "iam:AttachRolePolicy", true},
		{"iam:Attach*", "iam:AttachRolePolicy", true},
		{"iam:Attach*", "iam:PutRolePolicy", false},
		{"iam:AttachRolePolicy", "iam:attachrolepolicy", true}, // case-insensitive
		{"s3:*", "iam:PassRole", false},
		{"*RolePolicy", "iam:AttachRolePolicy", true},
		{"iam:Put?olicy", "iam:PutPolicy", false}, // '?' treated literally, no match
	}
	for _, c := range cases {
		if got := matchAction(c.pattern, c.action); got != c.want {
			t.Errorf("matchAction(%q, %q) = %v, want %v", c.pattern, c.action, got, c.want)
		}
	}
}

func TestDetectPrivescPassRoleNeedsCompute(t *testing.T) {
	// iam:PassRole alone is not escalation; pairing it with a compute action is.
	passOnly := actionSet{}.add("iam:PassRole")
	if got := detectPrivesc(passOnly, asUser); len(got) != 0 {
		t.Errorf("iam:PassRole alone should not escalate, got %v", got)
	}
	passLambda := actionSet{}.add("iam:PassRole").add("lambda:CreateFunction")
	if got := detectPrivesc(passLambda, asUser); len(got) == 0 {
		t.Error("iam:PassRole + lambda:CreateFunction should be detected")
	}
}

// A role whose trust admits "*" is reachable by anyone; without a condition on that
// trust it is held by anyone - open, and a crown jewel that is open is compromised as it
// stands. A condition such as aws:PrincipalOrgID narrows "*" to the organisation, and
// although conditions are not evaluated, one must not be read as "anyone".
func TestPublicTrustIsOpenOnlyWithoutACondition(t *testing.T) {
	const doc = `{"RoleDetailList": [
	  {"RoleName": "open", "Arn": "arn:aws:iam::111122223333:role/open",
	   "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
	     {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}},
	  {"RoleName": "org-only", "Arn": "arn:aws:iam::111122223333:role/org-only",
	   "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
	     {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole",
	      "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}}]}},
	  {"RoleName": "private", "Arn": "arn:aws:iam::111122223333:role/private",
	   "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
	     {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}}
	]}`
	events, err := New().Parse(strings.NewReader(doc), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]bool{ // name → exposed, open
		"open": {true, true}, "org-only": {true, false}, "private": {false, false},
	}
	seen := 0
	for _, n := range events[0].Nodes {
		w, ok := want[n.Name]
		if n.Label != ontology.LabelIAMRole || !ok {
			continue
		}
		seen++
		if n.Bool(ontology.PropInternetExposed) != w[0] || n.Bool(ontology.PropPublicAccess) != w[1] {
			t.Errorf("role %s: exposed=%v open=%v, want %v %v", n.Name,
				n.Bool(ontology.PropInternetExposed), n.Bool(ontology.PropPublicAccess), w[0], w[1])
		}
	}
	if seen != len(want) {
		t.Fatalf("saw %d of the %d roles", seen, len(want))
	}
}

// Whoever asks what an identity may do takes the graph's word only where its policies came,
// every one: a listing can name a policy, or a group, and not hold what it allows.
func TestAnIdentityIsReadWhenEveryPolicyOfItCame(t *testing.T) {
	const list = `{
	  "UserDetailList": [
	    {"UserName": "alone", "Arn": "arn:aws:iam::123456789012:user/alone"},
	    {"UserName": "grouped", "Arn": "arn:aws:iam::123456789012:user/grouped", "GroupList": ["devs"]},
	    {"UserName": "half-grouped", "Arn": "arn:aws:iam::123456789012:user/half-grouped", "GroupList": ["ops", "devs"]},
	    {"UserName": "grouped-attached", "Arn": "arn:aws:iam::123456789012:user/grouped-attached", "GroupList": ["devs"], "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/unread"}]},
	    {"UserName": "unlisted", "Arn": "arn:aws:iam::123456789012:user/unlisted", "GroupList": ["gone"]},
	    {"UserName": "attached", "Arn": "arn:aws:iam::123456789012:user/attached", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/unread"}]}
	  ],
	  "GroupDetailList": [
	    {"GroupName": "devs", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/read"}]},
	    {"GroupName": "ops", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/unread"}]}
	  ],
	  "RoleDetailList": [
	    {"RoleName": "bare", "Arn": "arn:aws:iam::123456789012:role/bare"},
	    {"RoleName": "attached", "Arn": "arn:aws:iam::123456789012:role/attached", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/read"}]},
	    {"RoleName": "half", "Arn": "arn:aws:iam::123456789012:role/half", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::123456789012:policy/unread"}, {"PolicyArn": "arn:aws:iam::123456789012:policy/read"}]},
	    {"RoleName": "capped", "Arn": "arn:aws:iam::123456789012:role/capped", "PermissionsBoundary": {"PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/unread"}}
	  ],
	  "Policies": [{"Arn": "arn:aws:iam::123456789012:policy/read", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}}]}]
	}`
	events, err := New().Parse(strings.NewReader(list), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, n := range events[0].Nodes {
		arn, _ := n.Properties[ontology.PropARN].(string)
		read[arn[strings.LastIndex(arn, ":")+1:]] = n.Bool(ontology.PropPoliciesRead)
	}
	for who, want := range map[string]bool{
		"user/alone": true, "user/grouped": true, "user/half-grouped": false, "user/grouped-attached": false, "user/unlisted": false, "user/attached": false,
		// A cap nobody read takes nothing for granted: what the role may do is at most what is drawn.
		"role/bare": true, "role/attached": true, "role/half": false, "role/capped": true,
	} {
		if got, listed := read[who]; got != want || !listed {
			t.Errorf("%s: read %v (in the graph: %v), want %v", who, got, listed, want)
		}
	}
	// What came of an identity read in part is drawn all the same.
	half := ontology.NewID(ontology.LabelIAMRole, "arn:aws:iam::123456789012:role/half")
	if !slices.ContainsFunc(events[0].Edges, func(e ontology.Edge) bool { return e.Type == ontology.EdgeCanEscalateTo && e.From == half }) {
		t.Error("the policy of role half that came lets it escalate, and nothing says so")
	}
}

// Whether a principal is an administrator is on the principal itself, for a generated fix goes by
// it. That it is none takes all of its policies to say.
func TestAPrincipalSaysWhetherItIsAnAdministrator(t *testing.T) {
	const all, some = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`, `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`
	const unread = `"AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::123456789012:policy/unread"}]`
	events, err := New().Parse(strings.NewReader(`{
	  "UserDetailList": [
	    {"UserName": "boss", "Arn": "arn:aws:iam::123456789012:user/boss", "GroupList": ["admins"]},
	    {"UserName": "dev", "Arn": "arn:aws:iam::123456789012:user/dev"}
	  ],
	  "GroupDetailList": [{"GroupName": "admins", "GroupPolicyList": [{"PolicyName": "p", "PolicyDocument": `+all+`}]}],
	  "RoleDetailList": [
	    {"RoleName": "boss", "Arn": "arn:aws:iam::123456789012:role/boss", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": `+all+`}], `+unread+`},
	    {"RoleName": "app", "Arn": "arn:aws:iam::123456789012:role/app", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": `+some+`}]},
	    {"RoleName": "half", "Arn": "arn:aws:iam::123456789012:role/half", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": `+some+`}], `+unread+`},
	    {"RoleName": "capped", "Arn": "arn:aws:iam::123456789012:role/capped", "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": `+all+`}],
	     "PermissionsBoundary": {"PermissionsBoundaryArn": "arn:aws:iam::123456789012:policy/some"}}
	  ],
	  "Policies": [{"Arn": "arn:aws:iam::123456789012:policy/some", "PolicyVersionList": [{"IsDefaultVersion": true, "Document": `+some+`}]}]
	}`), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, n := range events[0].Nodes {
		arn, _ := n.Properties[ontology.PropARN].(string)
		got[arn[strings.LastIndex(arn, ":")+1:]] = n.Properties["iam_admin"]
	}
	for who, want := range map[string]any{"user/boss": true, "user/dev": false, "role/boss": true, "role/app": false, "role/half": nil, "role/capped": false} {
		if got[who] != want {
			t.Errorf("%s: iam_admin = %v, want %v", who, got[who], want)
		}
	}
}

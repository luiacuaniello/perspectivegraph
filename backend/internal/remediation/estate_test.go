package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/eks"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// secret has the shape of one, for the redaction. Put together, for the secret scan of this repository.
var secret = strings.Repeat("0a1b2c", 2)

// The fixes of the routes that whole reports make: what a fix needs has to come through the
// collector and the normalizer, which redacts what looks like a secret.

type report struct {
	from ingestion.Collector
	doc  string
	opts ingestion.Options
}

func estate(t *testing.T, reports ...report) graph.Snapshot {
	t.Helper()
	ctx, store := context.Background(), memory.New()
	m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	norm := normalization.New(m)
	for _, r := range reports {
		events, err := r.from.Parse(strings.NewReader(r.doc), r.opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if err := norm.Handle(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// fixesOf are the fixes of every route of a graph, each once.
func fixesOf(t *testing.T, snap graph.Snapshot) []Suggestion {
	t.Helper()
	routes := analyzer.Listed(context.Background(), snap, nil)
	if len(routes) == 0 {
		t.Fatal("no route")
	}
	var fixes []Suggestion
	for _, f := range Plan(routes) {
		fixes = append(fixes, f.Suggestion)
	}
	return fixes
}

func sample(t *testing.T, file string) string {
	t.Helper()
	doc, err := os.ReadFile("../../testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return string(doc)
}

// policy is a network policy as Kubernetes reads it: matchLabels a map, of strings.
type policy struct {
	Metadata struct {
		Name      string
		Namespace any
	}
	Spec struct {
		PodSelector struct {
			MatchLabels map[string]any `yaml:"matchLabels"`
		} `yaml:"podSelector"`
		Ingress []any
	}
}

// A policy that selects no pod is accepted by the API server and changes nothing: the selector
// has to be the pod's own labels, and stay so when the workload's next pod comes.
func TestTheNetworkPolicySelectsThePodsItIsFor(t *testing.T) {
	type pod struct {
		Kind     string
		Metadata struct {
			Name, Namespace string
			Labels          map[string]string
		}
	}
	dump := sample(t, "k8s-sample.json")
	var list struct{ Items []pod }
	if err := json.Unmarshal([]byte(dump), &list); err != nil {
		t.Fatal(err)
	}
	pods := map[string]pod{}
	for _, it := range list.Items {
		if it.Kind == "Pod" {
			pods[it.Metadata.Namespace+"/"+it.Metadata.Name] = it
		}
	}
	checked := 0
	for _, s := range fixesOf(t, estate(t, report{from: k8s.New(), doc: dump})) {
		if s.Kind != "k8s-networkpolicy" {
			continue
		}
		var np policy
		if err := yaml.Unmarshal([]byte(s.Content), &np); err != nil {
			t.Fatalf("%s: %v\n%s", s.Title, err, s.Content)
		}
		p, ok := pods[strings.TrimPrefix(s.Title, "Deny ingress to ")]
		if !ok || np.Metadata.Namespace != p.Metadata.Namespace || len(np.Spec.PodSelector.MatchLabels) == 0 {
			t.Fatalf("%s: selects %v in namespace %v", s.Title, np.Spec.PodSelector.MatchLabels, np.Metadata.Namespace)
		}
		for key, value := range np.Spec.PodSelector.MatchLabels {
			if p.Metadata.Labels[key] != value {
				t.Errorf("%s: selects %s=%v, and the pod has %q", s.Title, key, value, p.Metadata.Labels[key])
			}
		}
		if !s.Complete() {
			t.Errorf("%s: to fill in: %v", s.Title, s.ToFill)
		}
		checked++
	}
	if checked != len(pods) {
		t.Errorf("%d network policies, want one for each of the %d pods", checked, len(pods))
	}
}

// What the manifest cannot know is left as a value Kubernetes refuses, and the fix is a draft.
func TestANetworkPolicyWithoutLabelsIsADraftNobodyCanApply(t *testing.T) {
	cluster := func(name, namespace, labels string) string {
		meta := `"namespace":"` + namespace + `"`
		return `[{"kind":"Pod","metadata":{"name":"` + name + `",` + meta + `,"labels":{` + labels + `}},"spec":{"hostPID":true}},` +
			`{"kind":"Service","metadata":{"name":"front",` + meta + `},"spec":{"type":"LoadBalancer","selector":{` + strings.Split(labels, ",")[0] + `}}}]`
	}
	for _, tc := range []struct {
		name, dump string
		namespace  any
		labels     map[string]any // nil for a draft
	}{
		{"labels and names that YAML reads as numbers and booleans", cluster("1234", "1234", `"app":"on","build":"007"`),
			"1234", map[string]any{"app": "on", "build": "007"}},
		{"a prefix, and an empty value", cluster("web", "shop", `"app.kubernetes.io/name":"web","public":""`),
			"shop", map[string]any{"app.kubernetes.io/name": "web", "public": ""}},
		{"a value the redaction wrote over", cluster("web", "shop", `"app":"web","token":"`+secret+`"`), "shop", nil},
		{"labels that every roll-out changes", cluster("web", "shop", `"pod-template-hash":"7d9fb8c6d5"`), "shop", nil},
		{"a part of the cluster itself, that all of it can depend on", cluster("dns", "kube-system", `"k8s-app":"kube-dns"`), "kube-system", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fix *Suggestion
			for _, s := range fixesOf(t, estate(t, report{from: k8s.New(), doc: tc.dump})) {
				if s.Kind == "k8s-networkpolicy" {
					fix = &s
				}
			}
			if fix == nil {
				t.Fatal("no network policy")
			}
			var np policy
			err := yaml.Unmarshal([]byte(fix.Content), &np)
			if np.Metadata.Namespace != tc.namespace {
				t.Errorf("namespace = %#v, want %#v", np.Metadata.Namespace, tc.namespace)
			}
			if tc.labels == nil {
				if err == nil || fix.Complete() || !strings.HasPrefix(fix.Content, "# DRAFT") {
					t.Errorf("to fill in: %v, read as %v (%v); want a draft that is no valid policy\n%s", fix.ToFill, np.Spec, err, fix.Content)
				}
				return
			}
			got, _ := json.Marshal(np.Spec.PodSelector.MatchLabels)
			want, _ := json.Marshal(tc.labels)
			if err != nil || string(got) != string(want) || !fix.Complete() {
				t.Errorf("selects %s (%v), to fill in: %v; want %s and nothing\n%s", got, err, fix.ToFill, want, fix.Content)
			}
		})
	}
	// Of a label given twice the policy takes the last value, and the command that lists the pods both.
	if twice := Generate(twoNodes(ontology.EdgeExposes, front, pod(map[string]any{"k8s_labels": "app=web,app=db"}))); len(twice) != 1 || !slices.Contains(twice[0].ToFill, "the labels of the pods") {
		t.Errorf("a label given twice: %+v", twice)
	}
}

// A policy is not all that counts. Most network plugins leave a pod alone that uses the network of
// its node, so there a policy is accepted and closes nothing. And policies add up: what another one
// lets in stays open.
func TestANetworkPolicySaysWhatItDoesNotClose(t *testing.T) {
	dump := func(spec string) report {
		return report{from: k8s.New(), doc: `[{"kind":"Service","metadata":{"name":"front","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
			{"kind":"Pod","metadata":{"name":"web-0","namespace":"shop","labels":{"app":"web"}},"spec":` + spec + `}]`}
	}
	onNode, own := dump(`{"hostNetwork":true}`), dump(`{"hostPID":true}`)
	for _, tc := range []struct {
		name     string
		reports  []report
		complete bool
		says     []string
	}{
		{"on the network of its node", []report{own, onNode}, false, []string{"hostNetwork: true", "# There is no policy in this file yet."}},
		{"on a network of its own", []report{onNode, own}, true, []string{"\nkind: NetworkPolicy\n", "no other policy lets in",
			"\n#   kubectl get networkpolicy -n shop\n", "# Check from outside that the route is closed. Only then suppress it"}},
	} {
		fixes := fixesOf(t, estate(t, tc.reports...))
		if len(fixes) != 1 || fixes[0].Title != "Deny ingress to shop/web-0" || fixes[0].Complete() != tc.complete ||
			strings.Contains(fixes[0].Content, "\nkind: NetworkPolicy\n") != tc.complete {
			t.Fatalf("%s: want complete %v, got %+v", tc.name, tc.complete, fixes)
		}
		for _, want := range tc.says {
			if !strings.Contains(fixes[0].Content, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, fixes[0].Content)
			}
		}
	}
}

// denyIn reads the statement of a generated Terraform policy.
func denyIn(t *testing.T, s Suggestion) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)Effect\s*=\s*("Deny")\s*Resource\s*=\s*("\*")\s*Action\s*=\s*\[(.*?),\s*\]`).FindStringSubmatch(s.Content)
	if m == nil {
		t.Fatalf("%s: no Deny on every resource in\n%s", s.Title, s.Content)
	}
	return `{"Effect":` + m[1] + `,"Resource":` + m[2] + `,"Action":[` + m[3] + `]}`
}

// For each technique the IAM reader knows, held by a role, by a user, or by a user through a
// group: with the generated policy in the account, the reader finds no escalation any more.
func TestTheDenyClosesTheEscalationItIsFor(t *testing.T) {
	iam.SetSeedIAMUsers(true)
	defer iam.SetSeedIAMUsers(false)
	policies := func(statements ...string) string {
		var list []string
		for i, st := range statements {
			list = append(list, fmt.Sprintf(`{"PolicyName":"p%d","PolicyDocument":{"Statement":[%s]}}`, i, st))
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	accounts := map[string]func(allow, deny string) string{
		"role": func(allow, deny string) string {
			return `{"RoleDetailList":[{"RoleName":"ci","Arn":"arn:aws:iam::123456789012:role/ci",
				"AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]},
				"RolePolicyList":` + policies(allow, deny) + `}]}`
		},
		"user": func(allow, deny string) string {
			return `{"UserDetailList":[{"UserName":"ci","Arn":"arn:aws:iam::123456789012:user/ci","UserPolicyList":` + policies(allow, deny) + `}]}`
		},
		"user through a group": func(allow, deny string) string {
			return `{"UserDetailList":[{"UserName":"ci","Arn":"arn:aws:iam::123456789012:user/ci","GroupList":["ops"],"UserPolicyList":` + policies(deny) + `}],
				"GroupDetailList":[{"GroupName":"ops","GroupPolicyList":` + policies(allow) + `}]}`
		},
	}
	escalates := func(snap graph.Snapshot) bool {
		return slices.ContainsFunc(snap.Edges, func(e ontology.Edge) bool { return e.Type == ontology.EdgeCanEscalateTo })
	}
	const nothing = `{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}`

	for kind, account := range accounts {
		check := func(name, allow string) {
			t.Run(kind+"/"+name, func(t *testing.T) {
				snap := estate(t, report{from: iam.New(), doc: account(allow, nothing)})
				if !escalates(snap) {
					t.Fatal("the reader finds no escalation, so there is nothing to test")
				}
				fixes := fixesOf(t, snap)
				if len(fixes) != 1 || fixes[0].Title != "Block privilege escalation for ci in account 123456789012" || !fixes[0].Complete() {
					t.Fatalf("fixes: %+v", fixes)
				}
				resource := "aws_iam_" + strings.Fields(kind)[0] + "_policy"
				if !strings.Contains(fixes[0].Content, `resource "`+resource+`" `) || !strings.Contains(fixes[0].Content, strings.Fields(kind)[0]+` = "ci"`) {
					t.Errorf("no %s of ci:\n%s", resource, fixes[0].Content)
				}
				deny := denyIn(t, fixes[0])
				if escalates(estate(t, report{from: iam.New(), doc: account(allow, deny)})) {
					t.Errorf("still an escalation with %s", deny)
				}
				// With this one it could take the Deny off, whatever else it holds.
				if undo := map[bool]string{true: "iam:DeleteRolePolicy", false: "iam:DeleteUserPolicy"}[kind == "role"]; !strings.Contains(deny, undo) {
					t.Errorf("%s does not deny %s", deny, undo)
				}
			})
		}
		for _, technique := range iam.PrivescPrimitives() {
			if technique.UserOnly && kind == "role" {
				continue // no escalation for a role
			}
			actions, _ := json.Marshal(technique.Actions)
			check(technique.Name, `{"Effect":"Allow","Action":`+string(actions)+`,"Resource":"*"}`)
			if technique.Name == "iam:PutRolePolicy (inline an admin policy on a role)" {
				check(technique.Name+" on one role", `{"Effect":"Allow","Action":`+string(actions)+`,"Resource":"arn:aws:iam::123456789012:role/app"}`)
			}
		}
		check("all of IAM", `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`)
		check("all but one service", `{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}`)
	}
}

// A principal that may do everything keeps doing it with a few actions denied. What closes
// the route is to take the policy away - an attached one, an inline one, that of a group - and what
// it needs in its place nobody but its owner knows.
func TestAnAdministratorIsScopedDownNotDenied(t *testing.T) {
	iam.SetSeedIAMUsers(true)
	defer iam.SetSeedIAMUsers(false)
	const all = `[{"PolicyName":"all","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}}]`
	for _, tc := range []struct {
		kind, name, doc string
		says            []string
	}{
		{"user", "ada", `{"UserDetailList":[{"UserName":"ada","Arn":"arn:aws-cn:iam::123456789012:user/ada","GroupList":["ops"]}],
			"GroupDetailList":[{"GroupName":"ops","GroupPolicyList":` + all + `}]}`, []string{
			"\naws iam detach-user-policy --user-name=\"ada\" ", "arn:aws-cn:iam::aws:policy/AdministratorAccess", "REPLACE_WITH_THE_PERMISSIONS_IT_NEEDS.json &&",
			"\n#   aws iam list-groups-for-user --user-name=\"ada\"\n", "\n#   aws iam remove-user-from-group --user-name=\"ada\" --group-name REPLACE_WITH_"}},
		{"role", "ops", `{"RoleDetailList":[{"RoleName":"ops","Arn":"arn:aws:iam::123456789012:role/ops","RolePolicyList":` + all + `,
			"AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}}]}`, []string{
			"\naws iam detach-role-policy --role-name=\"ops\" ", "arn:aws:iam::aws:policy/AdministratorAccess",
			"\n#   aws iam list-role-policies --role-name=\"ops\"\n", "\n#   aws iam delete-role-policy --role-name=\"ops\" --policy-name REPLACE_WITH_"}},
	} {
		fixes := fixesOf(t, estate(t, report{from: iam.New(), doc: tc.doc}))
		if len(fixes) != 1 || fixes[0].Title != "Scope down IAM "+tc.kind+" "+tc.name+" in account 123456789012" ||
			!slices.Equal(fixes[0].ToFill, []string{"the permissions the " + tc.kind + " needs", "the policy that gives it everything"}) {
			t.Fatalf("fixes: %+v", fixes)
		}
		for _, want := range tc.says {
			if !strings.Contains(fixes[0].Content, want) {
				t.Errorf("no %s in\n%s", want, fixes[0].Content)
			}
		}
	}
}

// Where nothing says how a principal becomes an administrator it can be one already, and no Deny
// holds that one.
func TestAnEscalationNobodyExplainsIsADraft(t *testing.T) {
	known := iam.PrivescPrimitives()[0].Name
	for name, via := range map[string]map[string]string{
		"no reason":                           nil,
		"a technique that is not in the list": {ontology.PropPrimitives: known + "; iam:Something (new)"},
	} {
		fixes := Generate(escalation(iamIdentity(ontology.LabelIAMRole, "ops", nil), via))
		if len(fixes) != 1 || !slices.Contains(fixes[0].ToFill, "whether it is an administrator already") ||
			!strings.Contains(fixes[0].Content, "\n#   aws iam list-attached-role-policies --role-name=\"ops\"\n") {
			t.Errorf("%s: want a draft that says where to look, got %+v", name, fixes)
		}
	}
	for title, p := range map[string]analyzer.AttackPath{
		"Block privilege escalation for ops in account 123456789012": escalation(iamIdentity(ontology.LabelIAMRole, "ops", nil), map[string]string{ontology.PropPrimitives: known}),
		// One report names a technique, and another one the policy that makes it an administrator.
		"Scope down IAM role ops in account 123456789012": escalation(iamIdentity(ontology.LabelIAMRole, "ops", map[string]any{"admin": true}), map[string]string{ontology.PropPrimitives: known}),
	} {
		if fixes := Generate(p); len(fixes) != 1 || fixes[0].Title != title || slices.Contains(fixes[0].ToFill, "whether it is an administrator already") {
			t.Errorf("want %q, got %+v", title, fixes)
		}
	}
}

// AWS refuses every change of a role that it keeps to itself. One of IAM Identity Center is made
// from a permission set and is changed there. One that a service made for its own use has no fix.
func TestARoleThatAWSKeepsIsNotChanged(t *testing.T) {
	role := func(path, name, action string) string {
		return `{"RoleName":"` + name + `","Arn":"arn:aws:iam::123456789012:role/` + path + name + `",
			"AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]},
			"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"*"}]}}]}`
	}
	want := map[string]string{ // the title, and what to change
		"Change the permission set of IAM role AWSReservedSSO_Admin_0a1b in account 123456789012":    "#   Take the policy that allows everything out of it",
		"Change the permission set of IAM role AWSReservedSSO_Deployer_0a1b in account 123456789012": "#     iam:PutRolePolicy\n",
	}
	for _, f := range fixesOf(t, estate(t, report{from: iam.New(), doc: `{"RoleDetailList":[` +
		role("aws-reserved/sso.amazonaws.com/eu-west-1/", "AWSReservedSSO_Admin_0a1b", "*") + `,` +
		role("aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Deployer_0a1b", "iam:PutRolePolicy") + `,` +
		role("aws-service-role/support.amazonaws.com/", "AWSServiceRoleForSupport", "*") + `]}`})) {
		change, ok := want[f.Title]
		if !ok || f.Complete() || !strings.Contains(f.Content, change) || regexp.MustCompile(`(?m)^[^#\n]`).MatchString(f.Content) {
			t.Errorf("want a draft with nothing to run, got %+v", f)
		}
		delete(want, f.Title)
	}
	if len(want) != 0 {
		t.Errorf("no fix: %v", want)
	}
	support := iamIdentity(ontology.LabelIAMRole, "AWSServiceRoleForSupport", map[string]any{"iam_admin": true,
		ontology.PropARN: "arn:aws:iam::123456789012:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport"})
	for _, by := range []analyzer.AttackPath{
		twoNodes(ontology.EdgeHasPermission, support, exports("123456789012")),
		twoNodes(ontology.EdgeAssumes, machine("web", "i-0a1"), ssoIdentity),
		clusterRole(ssoIdentity, map[string]string{ontology.PropAccessPolicy: adminPolicy}),
	} {
		for _, f := range Generate(by) {
			if strings.HasPrefix(f.Title, "Scope down") {
				t.Errorf("a change of the role itself: %+v", f)
			}
		}
	}
}

// inCluster is the objects of a dump after a generated script, each command of which takes one
// subject out of a binding. An error is what the API server refuses, and then it changes nothing.
func inCluster(t *testing.T, script string, objects []map[string]any) ([]map[string]any, error) {
	t.Helper()
	command := regexp.MustCompile(`(?m)^kubectl patch (\w+)(?: --namespace "([^"]+)")? --type=json \\\n  -p '(.+)' \\\n  -- "([^"]+)"$`)
	commands := command.FindAllStringSubmatch(script, -1)
	if len(commands) == 0 || len(commands) != strings.Count(script, "\nkubectl ") {
		t.Fatalf("a command that this test does not know:\n%s", script)
	}
	for _, c := range commands {
		at := slices.IndexFunc(objects, func(o map[string]any) bool {
			meta := o["metadata"].(map[string]any)
			namespace, _ := meta["namespace"].(string)
			return strings.EqualFold(o["kind"].(string), c[1]) && meta["name"] == c[4] && namespace == c[2]
		})
		if at < 0 {
			t.Fatalf("not in the cluster: %s", c[0])
		}
		var patch []struct{ Op, Path, Value string }
		if err := json.Unmarshal([]byte(c[3]), &patch); err != nil {
			t.Fatal(err)
		}
		subjects := objects[at]["subjects"].([]any)
		for _, op := range patch {
			path := strings.Split(op.Path, "/") // "", "subjects", the place, the key; or "", "roleRef", the key
			if path[1] == "roleRef" {
				if role := objects[at]["roleRef"].(map[string]any); op.Op != "test" || role[path[2]] != op.Value {
					return nil, fmt.Errorf("%s: refused, the role is %v", c[0], role)
				}
				continue
			}
			i, _ := strconv.Atoi(path[2])
			switch {
			case i >= len(subjects), op.Op == "test" && subjects[i].(map[string]any)[path[3]] != op.Value:
				return nil, fmt.Errorf("%s: refused, the subjects are %v", c[0], subjects)
			case op.Op == "remove":
				subjects = slices.Delete(subjects, i, i+1)
			}
		}
		objects[at]["subjects"] = subjects
	}
	return objects, nil
}

// A role of a cluster is taken away in the cluster: with the generated script run on the dump,
// the route by the role is gone, whatever binds the account to it.
func TestTheScriptTakesAwayTheRoleOfACluster(t *testing.T) {
	const sa, group = `{"kind":"ServiceAccount","name":"web","namespace":"shop"}`, `{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:serviceaccounts:shop"}`
	const other = `{"kind":"ServiceAccount","name":"web","namespace":"bank"}`
	cluster := func(role, name string, subjects ...string) string {
		return `{"kind":"ClusterRoleBinding","metadata":{"name":"` + name + `"},"roleRef":{"kind":"ClusterRole","name":"` + role + `"},"subjects":[` + strings.Join(subjects, ",") + `]}`
	}
	namespaced := func(name string, subjects ...string) string {
		return `{"kind":"RoleBinding","metadata":{"name":"` + name + `","namespace":"shop"},"roleRef":{"kind":"Role","name":"deployer"},"subjects":[` + strings.Join(subjects, ",") + `]}`
	}
	for _, tc := range []struct {
		name, title string
		bindings    []string
	}{
		{"the account alone", "ClusterRole cluster-admin to shop/web", []string{cluster("cluster-admin", "web-admin", sa)}},
		{"the account beside one of its name", "ClusterRole cluster-admin to shop/web", []string{cluster("cluster-admin", "web-admin", other, sa, other)}},
		{"a role that escalates, in its namespace", "Role shop/deployer to shop/web", []string{namespaced("deployers", sa, other)}},
		{"two bindings, one of them by the group of the account too", "ClusterRole cluster-admin to shop/web",
			[]string{cluster("cluster-admin", "a", sa), cluster("cluster-admin", "b", other, group, sa)}},
		{"a group", "ClusterRole cluster-admin to group system:serviceaccounts:shop", []string{cluster("cluster-admin", "everybody", group)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objects []map[string]any
			dump := `[{"kind":"Service","metadata":{"name":"front","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
				{"kind":"Pod","metadata":{"name":"web-1","namespace":"shop","labels":{"app":"web"}},"spec":{"serviceAccountName":"web"}},
				{"kind":"ServiceAccount","metadata":{"name":"web","namespace":"shop"}},
				{"kind":"Role","metadata":{"name":"deployer","namespace":"shop"},"rules":[{"verbs":["create"],"resources":["pods"],"apiGroups":[""]}]},` +
				strings.Join(tc.bindings, ",") + `]`
			if err := json.Unmarshal([]byte(dump), &objects); err != nil {
				t.Fatal(err)
			}
			read := func() []analyzer.AttackPath {
				raw, err := json.Marshal(objects)
				if err != nil {
					t.Fatal(err)
				}
				return analyzer.Listed(context.Background(), estate(t, report{from: k8s.New(), doc: string(raw)}), nil)
			}
			routes := read()
			if len(routes) != 1 {
				t.Fatalf("%d routes, want one by the role", len(routes))
			}
			fixes := Generate(routes[0])
			if len(fixes) != 2 { // the network policy, and this
				t.Fatalf("fixes: %+v", fixes)
			}
			if fix := fixes[1]; fix.Title != "Remove the binding of "+tc.title || fix.Kind != "shell" || !fix.Complete() {
				t.Errorf("%s %q, to fill in: %v", fix.Kind, fix.Title, fix.ToFill)
			}
			after, err := inCluster(t, fixes[1].Content, objects)
			if err != nil {
				t.Fatal(err)
			}
			objects = after
			if left := read(); len(left) != 0 {
				t.Errorf("still a route, %s, after\n%s", left[0].Route(), fixes[1].Content)
			}
		})
	}

	// Somebody changed the binding since. At that place there is another account now, or the binding
	// gives another role: nothing is taken out.
	script := func(at, of int) string {
		return undo(k8s.Binding{Kind: "ClusterRoleBinding", Name: "web-admin", At: at, Of: of, Subject: k8s.Subject{Kind: "ServiceAccount", Name: "web", Namespace: "shop"}},
			ontology.Node{Name: "cluster-admin", Properties: map[string]any{"k8s_kind": "ClusterRole"}})
	}
	now := func(script, binding string) (left []any, err error) {
		var objects []map[string]any
		if err := json.Unmarshal([]byte(`[`+binding+`]`), &objects); err != nil {
			t.Fatal(err)
		}
		if objects, err = inCluster(t, script, objects); err == nil {
			left = objects[0]["subjects"].([]any)
		}
		return left, err
	}
	for name, binding := range map[string]string{
		"another name":      cluster("cluster-admin", "web-admin", other, `{"kind":"ServiceAccount","name":"api","namespace":"shop"}`),
		"another namespace": cluster("cluster-admin", "web-admin", other, other),
		"another kind":      cluster("cluster-admin", "web-admin", other, `{"kind":"User","name":"web","namespace":"shop"}`),
		"another role":      cluster("view", "web-admin", other, sa),
		"a role of that name in a namespace": `{"kind":"ClusterRoleBinding","metadata":{"name":"web-admin"},
			"roleRef":{"kind":"Role","name":"cluster-admin"},"subjects":[` + other + `,` + sa + `]}`,
	} {
		if left, err := now(script(1, 2), binding); err == nil {
			t.Errorf("%s: the account is taken out, and %v is left", name, left)
		}
	}
	// It had this account alone, and somebody added one since: that one keeps the role.
	if left, err := now(script(0, 1), cluster("cluster-admin", "web-admin", sa, `{"kind":"ServiceAccount","name":"argocd","namespace":"cd"}`)); err != nil || len(left) != 1 {
		t.Errorf("an account was added: %v is left, %v", left, err)
	}
}

// Two accounts of one binding are two fixes, and each names its account by the place in the list.
// With the first one made the places are others: the cluster refuses the second, the file says what
// to do then, and the one from a new dump works.
func TestARefusedScriptIsTakenFromANewDump(t *testing.T) {
	pod := func(name string) string {
		return `{"kind":"Service","metadata":{"name":"` + name + `","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"` + name + `"}}},
			{"kind":"Pod","metadata":{"name":"` + name + `","namespace":"shop","labels":{"app":"` + name + `"}},"spec":{"serviceAccountName":"` + name + `"}},
			{"kind":"ServiceAccount","metadata":{"name":"` + name + `","namespace":"shop"}},`
	}
	var objects []map[string]any
	if err := json.Unmarshal([]byte(`[`+pod("a")+pod("b")+`{"kind":"ClusterRoleBinding","metadata":{"name":"both"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
		"subjects":[{"kind":"ServiceAccount","name":"a","namespace":"shop"},{"kind":"ServiceAccount","name":"b","namespace":"shop"}]}]`), &objects); err != nil {
		t.Fatal(err)
	}
	scripts := func() (out []Suggestion) {
		raw, err := json.Marshal(objects)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range analyzer.Listed(context.Background(), estate(t, report{from: k8s.New(), doc: string(raw)}), nil) {
			out = append(out, slices.DeleteFunc(Generate(p), func(s Suggestion) bool { return s.Kind != "shell" })...)
		}
		slices.SortFunc(out, func(a, b Suggestion) int { return strings.Compare(a.Title, b.Title) })
		return out
	}
	both := scripts()
	if len(both) != 2 {
		t.Fatalf("want a fix for each account, got %+v", both)
	}
	if _, err := inCluster(t, both[0].Content, objects); err != nil {
		t.Fatal(err)
	}
	if _, err := inCluster(t, both[1].Content, objects); err == nil {
		t.Error("the second script is not refused: is there still something to say in it?")
	}
	if says := "Send the dump of the cluster again then, and take the new file."; !strings.Contains(both[1].Content, says) {
		t.Errorf("no %q in\n%s", says, both[1].Content)
	}
	again := scripts()
	if len(again) != 1 || again[0].Title != both[1].Title {
		t.Fatalf("want the fix for the second account, got %+v", again)
	}
	if _, err := inCluster(t, again[0].Content, objects); err != nil {
		t.Error(err)
	}
	if left := scripts(); len(left) != 0 {
		t.Errorf("still to do: %+v", left)
	}
}

// A script runs without a second look, so it changes only a binding as a cluster can have one, and
// takes out only the account that its title names, or a group that this one is in.
func TestAScriptChangesOnlyTheBindingItIsFor(t *testing.T) {
	account := k8s.Subject{Kind: "ServiceAccount", Name: "web", Namespace: "shop"}
	group := func(name string) k8s.Subject { return k8s.Subject{Kind: "Group", Name: name} }
	one := func(name string, who k8s.Subject) k8s.Binding {
		return k8s.Binding{Kind: "ClusterRoleBinding", Name: name, Subject: who, Of: 1}
	}
	in := func(namespace string) k8s.Binding {
		return k8s.Binding{Kind: "RoleBinding", Namespace: namespace, Name: "web", Subject: account, Of: 1}
	}
	deployer := ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "shop/deployer", Properties: map[string]any{"k8s_kind": "Role"}}
	kind := one("web", account)
	kind.Kind = "Binding"
	for _, tc := range []struct {
		name     string
		binding  k8s.Binding
		role     *ontology.Node // cluster-admin, where nil
		complete bool
	}{
		{"the account", one("web", account), nil, true},
		{"in a namespace", in("shop"), nil, true},
		{"a role of the namespace", in("shop"), &deployer, true},
		{"a name that is an option", one("--all", account), nil, true},
		{"every account of its namespace", one("web", group("system:serviceaccounts:shop")), nil, true},
		{"every account of the cluster", one("web", group("system:serviceaccounts")), nil, true},
		{"everybody who signs in", one("web", group("system:authenticated")), nil, true},

		{"a kind that is none", kind, nil, false},
		{"no name", one("", account), nil, false},
		{"a name that is a path", one("a/b", account), nil, false},
		{"a name that is a path, encoded", one("a%2fb", account), nil, false},
		{"a name that goes up", one("..", account), nil, false},
		{"a name nobody can read", one("web\u202e", account), nil, false},
		{"one the cluster makes", one("system:web", account), nil, false},
		{"no namespace", in(""), nil, false},
		{"a namespace that is none", in("shop --all"), nil, false},
		{"a role of another namespace", in("bank"), &deployer, false},
		{"a role of a namespace, for the whole cluster", one("web", account), &deployer, false},
		{"another account", one("web", k8s.Subject{Kind: "ServiceAccount", Name: "api", Namespace: "shop"}), nil, false},
		{"the account of that name elsewhere", one("web", k8s.Subject{Kind: "ServiceAccount", Name: "web", Namespace: "bank"}), nil, false},
		{"a user of that name", one("web", k8s.Subject{Kind: "User", Name: "shop/web"}), nil, false},
		{"a group it is not in", one("web", group("platform-admins")), nil, false},
		{"the accounts of another namespace", one("web", group("system:serviceaccounts:bank")), nil, false},
		{"nobody", one("web", k8s.Subject{}), nil, false},
	} {
		p := clusterRole(shopWeb, map[string]string{ontology.PropK8sBindings: bound(one("good", account), tc.binding)})
		if tc.role != nil {
			p.Nodes[1] = *tc.role
			if tc.binding.Kind == "RoleBinding" {
				p.Steps[0].Via = map[string]string{ontology.PropK8sBindings: bound(tc.binding)}
			}
		}
		if fixes := Generate(p); len(fixes) != 1 || fixes[0].Complete() != tc.complete || strings.Contains(fixes[0].Content, "\nkubectl patch ") != tc.complete {
			t.Errorf("%s: want complete %v, got %+v", tc.name, tc.complete, fixes)
		}
	}
}

// What the graph does not say is left to fill in: a binding from before the collector kept it,
// or one whose name the redaction wrote over.
func TestABindingNobodyKnowsIsADraft(t *testing.T) {
	binding := `{"kind":"ClusterRoleBinding","metadata":{"name":"token:` + secret + `"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
		"subjects":[{"kind":"Group","name":"system:unauthenticated"}]}`
	snap := estate(t, report{from: k8s.New(), doc: `[` + binding + `]`})
	for name, props := range map[string]map[string]any{"redacted": snap.Edges[0].Properties, "not kept": nil} {
		snap.Edges[0].Properties = props
		fixes := fixesOf(t, snap)
		if len(fixes) != 1 || fixes[0].Complete() || !strings.Contains(fixes[0].Content, "\nkubectl delete clusterrolebinding -- REPLACE_WITH_") {
			t.Errorf("%s: want a draft, got %+v", name, fixes)
		}
	}
}

// An AWS principal comes into a cluster by the ConfigMap aws-auth or by an access policy of EKS,
// and leaves it there. Nothing on the way is a change to an IAM policy. It can come in both ways: a
// fix takes away the ones the graph has, and says where to look for the other.
func TestAnAWSPrincipalIsTakenOutOfTheCluster(t *testing.T) {
	public := report{from: iam.New(), doc: `{"RoleDetailList":[{"RoleName":"ci","Arn":"arn:aws:iam::123456789012:role/ci",
		"AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}}]}`}
	access := func(policy string) report {
		return report{from: eks.New(), doc: `{"clusters":[{"name":"prod","accessEntries":[{"principalArn":"arn:aws:iam::123456789012:role/ci",
			"accessPolicies":[{"policyArn":"arn:aws:eks::aws:cluster-access-policy/` + policy + `","accessScope":{"type":"cluster"}}]}]}]}`}
	}
	disassociate := func(policy string) string {
		return "\naws eks disassociate-access-policy --cluster-name \"prod\" \\\n  --principal-arn \"arn:aws:iam::123456789012:role/ci\" \\\n" +
			"  --policy-arn \"arn:aws:eks::aws:cluster-access-policy/" + policy + "\"\n"
	}
	const inAWSAuth, inEKS = "\n#   kubectl get configmap aws-auth --namespace kube-system -o yaml\n", "\n#   aws eks list-access-entries --cluster-name \"prod\"\n"
	const mapped, nodes = "\nkubectl apply -f REPLACE_WITH_", "# If system:nodes or system:bootstrappers is among the groups of the entry"
	awsAuth := report{from: k8s.New(), opts: ingestion.Options{Cluster: "prod"}, doc: `[{"kind":"ConfigMap","metadata":{"name":"aws-auth","namespace":"kube-system"},
		"data":{"mapRoles":"- rolearn: arn:aws:iam::123456789012:role/ci\n  groups: [system:masters]\n"}}]`}
	check := func(fixes []Suggestion, title string, complete bool, says ...string) {
		t.Helper()
		if len(fixes) != 1 || fixes[0].Title != title || fixes[0].Complete() != complete {
			t.Fatalf("want %q, complete %v, got %+v", title, complete, fixes)
		}
		for _, want := range says {
			if !strings.Contains(fixes[0].Content, want) {
				t.Errorf("%s: no %q in\n%s", title, want, fixes[0].Content)
			}
		}
	}
	for _, tc := range []struct {
		title    string
		says     []string
		complete bool
		reports  []report
	}{
		{"Take AmazonEKSClusterAdminPolicy from IAM role ci in cluster prod", []string{disassociate("AmazonEKSClusterAdminPolicy"), inAWSAuth}, true, []report{access("AmazonEKSClusterAdminPolicy")}},
		{"Take AmazonEKSEditPolicy from IAM role ci in cluster prod", []string{disassociate("AmazonEKSEditPolicy"), inAWSAuth}, true, []report{access("AmazonEKSEditPolicy")}},
		{"Take IAM role ci out of aws-auth in cluster prod", []string{mapped, nodes, inEKS}, false, []report{awsAuth}},
		// The graph in memory keeps the reason that came last.
		{"Take AmazonEKSClusterAdminPolicy from IAM role ci in cluster prod", []string{disassociate("AmazonEKSClusterAdminPolicy"), inAWSAuth}, true, []report{awsAuth, access("AmazonEKSClusterAdminPolicy")}},
		{"Take IAM role ci out of aws-auth in cluster prod", []string{mapped, inEKS}, false, []report{access("AmazonEKSClusterAdminPolicy"), awsAuth}},
	} {
		check(fixesOf(t, estate(t, append([]report{public}, tc.reports...)...)), tc.title, tc.complete, tc.says...)
	}
	// The ones in PostgreSQL keep both.
	both := estate(t, public, access("AmazonEKSClusterAdminPolicy"))
	for i, e := range both.Edges {
		if _, ok := e.Properties[ontology.PropAccessPolicy]; ok {
			both.Edges[i].Properties[ontology.PropAWSAuth] = "arn:aws:iam::123456789012:role/ci"
		}
	}
	check(fixesOf(t, both), "Take AmazonEKSClusterAdminPolicy and the entry in aws-auth from IAM role ci in cluster prod", false,
		disassociate("AmazonEKSClusterAdminPolicy"), mapped)
}

// One name in two places is two assets, and each has a change of its own that says which one it
// is for: a change for both would close one and count as the fix of the other as well.
func TestOneNameInTwoPlacesIsTwoFixes(t *testing.T) {
	web := func(namespace string) string {
		return `{"kind":"Service","metadata":{"name":"front","namespace":"` + namespace + `"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
			{"kind":"Pod","metadata":{"name":"web-0","namespace":"` + namespace + `","labels":{"app":"web"},"ownerReferences":[{"kind":"StatefulSet","name":"web","controller":true}]},"spec":{"hostPID":true}}`
	}
	role := `{"RoleDetailList":[{"RoleName":"ci","Arn":"arn:aws:iam::%s:role/ci","AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]},
		"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"iam:PutRolePolicy","Resource":"*"}]}}]}]}`
	machine := func(id string) string {
		return `{"InstanceId":"` + id + `","PublicIpAddress":"203.0.113.7","Tags":[{"Key":"Name","Value":"web"}],"SecurityGroups":[{"GroupId":"sg-1"}]}`
	}
	for _, tc := range []struct {
		name    string
		reports []report
		titles  []string
	}{
		{"two namespaces", []report{{from: k8s.New(), doc: "[" + web("prod") + "," + web("staging") + "]"}},
			[]string{"Deny ingress to StatefulSet prod/web", "Deny ingress to StatefulSet staging/web"}},
		{"two clusters", []report{{from: k8s.New(), doc: "[" + web("prod") + "]", opts: ingestion.Options{Cluster: "eu"}}, {from: k8s.New(), doc: "[" + web("prod") + "]", opts: ingestion.Options{Cluster: "us"}}},
			[]string{"Deny ingress to StatefulSet prod/web in cluster eu", "Deny ingress to StatefulSet prod/web in cluster us"}},
		{"two accounts", []report{{from: iam.New(), doc: fmt.Sprintf(role, "111111111111")}, {from: iam.New(), doc: fmt.Sprintf(role, "222222222222")}},
			[]string{"Block privilege escalation for ci in account 111111111111", "Block privilege escalation for ci in account 222222222222"}},
		{"two instances with one Name tag", []report{{from: cloudnet.New(), opts: ingestion.Options{Account: "111111111111"}, doc: `{
			"security_groups":[{"GroupId":"sg-1","IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
				{"GroupId":"sg-2","IpPermissions":[{"IpProtocol":"tcp","FromPort":5432,"ToPort":5432,"UserIdGroupPairs":[{"GroupId":"sg-1"}]}]}],
			"instances":[` + machine("i-0a") + "," + machine("i-0b") + `,
				{"InstanceId":"i-0c","Tags":[{"Key":"Name","Value":"db"},{"Key":"crown-jewel","Value":"true"}],"SecurityGroups":[{"GroupId":"sg-2"}]}]}`}},
			[]string{"Segment web (i-0a) ↛ db (i-0c) in account 111111111111", "Segment web (i-0b) ↛ db (i-0c) in account 111111111111"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var titles []string
			files := map[string]bool{}
			for _, s := range fixesOf(t, estate(t, tc.reports...)) {
				titles, files[s.Filename] = append(titles, s.Title), true
			}
			slices.Sort(titles)
			if !slices.Equal(titles, tc.titles) || len(files) != len(titles) {
				t.Errorf("fixes %q in %d files, want %q", titles, len(files), tc.titles)
			}
		})
	}
}

// Where nothing says where two assets of one name are, their files still tell the fixes apart.
func TestTwoFixesNeverHaveOneTitle(t *testing.T) {
	path := func(id string) analyzer.AttackPath {
		p := twoNodes(ontology.EdgeExposes, ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "front"},
			ontology.Node{ID: id, Label: ontology.LabelContainer, Name: "web"})
		p.ID, p.Score = id, 0.5
		return p
	}
	plan := Plan([]analyzer.AttackPath{path("Container:1"), path("Container:2")})
	if len(plan) != 2 || plan[0].Suggestion.Title == plan[1].Suggestion.Title {
		t.Errorf("want two fixes that can be told apart, got %+v", plan)
	}
	if one := Plan([]analyzer.AttackPath{path("Container:1")}); len(one) != 1 || one[0].Suggestion.Title != "Deny ingress to web" {
		t.Errorf("one fix alone: %+v", one)
	}
}

// Two Services lead to one pod. One policy closes both ways, so the fix carries both: what it
// leaves open is counted without either.
func TestAFixCarriesEveryEdgeItCuts(t *testing.T) {
	front := func(name string) string {
		return `{"kind":"Service","metadata":{"name":"` + name + `","namespace":"shop"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}}`
	}
	snap := estate(t, report{from: k8s.New(), doc: `[` + front("a") + `,` + front("b") + `,
		{"kind":"Pod","metadata":{"name":"web-0","namespace":"shop","labels":{"app":"web"}},"spec":{"hostPID":true}}]`})
	fixes := fixesOf(t, snap)
	if len(fixes) != 1 || len(fixes[0].Cuts) != 2 {
		t.Fatalf("want one fix with two edges, got %+v", fixes)
	}
	if left := analyzer.Listed(context.Background(), fixes[0].AppliedTo(snap), nil); len(left) != 0 {
		t.Errorf("%d routes are left", len(left))
	}

	// On one route: the way into a role that is an administrator, and the way on from it.
	admin := ontology.Node{ID: "r", Label: ontology.LabelIAMRole, Name: "ops", Properties: map[string]any{ontology.PropCrownJewel: true}}
	route := analyzer.AttackPath{
		Nodes: []ontology.Node{{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "web"}, admin, {ID: "a", Label: ontology.LabelIAMRole, Name: "account-admin"}},
		Steps: []analyzer.Step{{EdgeType: ontology.EdgeAssumes, From: "vm", To: "r"},
			{EdgeType: ontology.EdgeCanEscalateTo, From: "r", To: "a", Via: map[string]string{ontology.PropReason: iam.AlreadyAdmin}}}}
	if fixes := Generate(route); len(fixes) != 1 || len(fixes[0].Cuts) != 2 {
		t.Errorf("want one fix with two edges, got %+v", fixes)
	}
}

// Whom the policy of a bucket lets in is denied that bucket alone, as the role or the user it is.
// That is not to be done for one of another account or for a role that AWS keeps to itself, nor does
// it hold an administrator, whichever report says that it is one and whichever comes last: Custodian
// names the attached policies of a role, and not the inline one that allows everything. The bucket is
// named in the part of AWS it is in.
func TestTheAccessToABucketIsTakenWhereItIsGiven(t *testing.T) {
	const buckets = `{"account_id":"111111111111","policies":[
		{"resource":"aws.iam-role","resources":[{"RoleName":"ops","Arn":"arn:aws:iam::111111111111:role/ops","c7n:AttachedPolicies":[{"PolicyName":"AdministratorAccess"}]},
			{"RoleName":"boss","Arn":"arn:aws:iam::111111111111:role/boss","c7n:AttachedPolicies":[{"PolicyName":"ReadOnlyAccess"}]}]},
		{"resource":"aws.s3","resources":[{"Name":"invoices","Tags":[{"Key":"crown-jewel","Value":"true"}],"Policy":{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*",
			"Principal":{"AWS":["arn:aws:iam::111111111111:role/app","arn:aws:iam::111111111111:user/ada","arn:aws:iam::222222222222:role/partner","arn:aws:iam::111111111111:role/boss",
				"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Analyst_0a1b"]}}]}}]}]}`
	const account = `{"RoleDetailList":[{"RoleName":"boss","Arn":"arn:aws:iam::111111111111:role/boss",
		"RolePolicyList":[{"PolicyName":"all","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}}]}]}`
	type fix struct {
		complete bool
		has      []string
	}
	for i, partition := range []string{"aws", "aws-cn", "aws-us-gov", "aws-eusc", "aws-iso-b"} {
		in := func(s string) string { return strings.ReplaceAll(s, "arn:aws:", "arn:"+partition+":") }
		own := in(`Resource = ["arn:aws:s3:::invoices", "arn:aws:s3:::invoices/*"]`)
		want := map[string]fix{
			"Revoke app access to invoices in account 111111111111":                              {true, []string{`resource "aws_iam_role_policy"`, `role = "app"`, own}},
			"Revoke ada access to invoices in account 111111111111":                              {true, []string{`resource "aws_iam_user_policy"`, `user = "ada"`, own}},
			"Take IAM role partner in account 222222222222 out of the policy of bucket invoices": {false, []string{`aws s3api put-bucket-policy --bucket "invoices"`}},
			"Take IAM role AWSReservedSSO_Analyst_0a1b in account 111111111111 out of the policy of bucket invoices": {false, []string{
				`aws s3api put-bucket-policy --bucket "invoices"`, "its permission set in IAM Identity Center"}},
			"Scope down IAM role ops in account 111111111111":  {false, []string{`aws iam detach-role-policy --role-name="ops"`, in("arn:aws:iam::aws:policy/AdministratorAccess")}},
			"Scope down IAM role boss in account 111111111111": {false, []string{`aws iam detach-role-policy --role-name="boss"`, in("arn:aws:iam::aws:policy/AdministratorAccess")}},
		}
		reports := []report{{from: custodian.New(), doc: in(buckets)}, {from: iam.New(), doc: in(account)}}
		if i%2 == 0 {
			slices.Reverse(reports)
		}
		snap := estate(t, reports...)
		nodes := map[string]ontology.Node{}
		for _, n := range snap.Nodes {
			nodes[n.ID] = n
		}
		for _, e := range snap.Edges {
			if e.Type != ontology.EdgeHasPermission {
				continue
			}
			for _, s := range Generate(twoNodes(e.Type, nodes[e.From], nodes[e.To])) {
				w, ok := want[s.Title]
				if !ok || s.Complete() != w.complete {
					t.Errorf("%s: complete %v, to fill in %q: %s", partition, s.Complete(), s.ToFill, s.Title)
				}
				for _, part := range w.has {
					if !strings.Contains(s.Content, part) {
						t.Errorf("%s: %s: no %s in\n%s", partition, s.Title, part, s.Content)
					}
				}
				delete(want, s.Title)
			}
		}
		if len(want) != 0 {
			t.Errorf("%s: no fix: %v", partition, want)
		}
	}
	// An ARN that names no part of AWS names no bucket either.
	nowhere := iamIdentity(ontology.LabelIAMRole, "app", map[string]any{ontology.PropARN: "arn:aws elsewhere:iam::111111111111:role/app", ontology.PropAccount: "111111111111"})
	if s := Generate(twoNodes(ontology.EdgeHasPermission, nowhere, exports("111111111111"))); len(s) != 1 || !slices.Contains(s[0].ToFill, "the ARN of the data store") {
		t.Errorf("want a draft, got %+v", s)
	}
}

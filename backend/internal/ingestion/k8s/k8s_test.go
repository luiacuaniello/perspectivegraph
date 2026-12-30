package k8s

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A non-admin Role that grants an escalation primitive (here: read all secrets)
// must draw a CAN_ESCALATE_TO edge to the synthetic cluster-admin crown jewel -
// the deep-RBAC modeling the shallow name/wildcard check misses.
func TestRBACEscalationPrimitive(t *testing.T) {
	in := `[
	  {"kind":"ServiceAccount","metadata":{"name":"reader","namespace":"prod"}},
	  {"kind":"ClusterRole","metadata":{"name":"secret-reader"},
	   "rules":[{"verbs":["get","list"],"resources":["secrets"],"apiGroups":[""]}]},
	  {"kind":"ClusterRoleBinding","metadata":{"name":"b"},
	   "roleRef":{"kind":"ClusterRole","name":"secret-reader"},
	   "subjects":[{"kind":"ServiceAccount","name":"reader","namespace":"prod"}]}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev := events[0]

	caID := ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:cluster-admin")
	roleID := ontology.NewID(ontology.LabelIAMRole, "secret-reader")
	var ca *ontology.Node
	for i := range ev.Nodes {
		if ev.Nodes[i].ID == caID {
			ca = &ev.Nodes[i]
		}
	}
	if ca == nil || !ca.Bool(ontology.PropCrownJewel) {
		t.Fatal("expected a synthetic cluster-admin crown jewel")
	}
	var escalates bool
	for _, e := range ev.Edges {
		if e.Type == ontology.EdgeCanEscalateTo && e.From == roleID && e.To == caID {
			escalates = true
		}
	}
	if !escalates {
		t.Errorf("secret-reading role should CAN_ESCALATE_TO cluster-admin; edges=%v", ev.Edges)
	}
}

func TestEscalateReasonClassification(t *testing.T) {
	rule := func(verbs, resources []string) item {
		it := item{}
		it.Rules = append(it.Rules, struct {
			Verbs     []string `json:"verbs"`
			Resources []string `json:"resources"`
			APIGroups []string `json:"apiGroups"`
		}{Verbs: verbs, Resources: resources})
		return it
	}
	cases := []struct {
		name       string
		verbs, res []string
		want       string
	}{
		{"create pods", []string{"create"}, []string{"pods"}, "workloads/create"},
		{"patch pods", []string{"patch"}, []string{"pods"}, "workloads/patch"},
		{"update a deployment's template", []string{"update"}, []string{"deployments"}, "workloads/patch"},
		{"exec into pods", []string{"create"}, []string{"pods/exec"}, "pods/exec"},
		// bind with nothing to create a binding with grants nothing; see TestBindNeedsABindingItCanCreate.
		{"bind alone", []string{"bind"}, []string{"clusterroles"}, ""},
		{"impersonate", []string{"impersonate"}, []string{"users"}, "impersonate"},
		{"benign get pods", []string{"get"}, []string{"pods"}, ""},
		{"benign get pods/exec", []string{"get"}, []string{"pods/log"}, ""},
	}
	for _, c := range cases {
		if got := escalateReason(rule(c.verbs, c.res), true); got != c.want {
			t.Errorf("%s: escalateReason = %q, want %q", c.name, got, c.want)
		}
	}
}

// A role escalates through `bind` only when its holder can also create a binding that names
// the role it may bind, at a scope where both hold. These are KubeHound's ROLE_BIND cases,
// named <how the holder is bound>-<what it holds>-<the binding it creates>-<the role it binds>:
// a ClusterRoleBinding (crb) is cluster-scoped and names only ClusterRoles (cr), a RoleBinding
// (rb) holds in one namespace and can name a Role (r) or a ClusterRole.
func TestBindNeedsABindingItCanCreate(t *testing.T) {
	rules := func(createOn, bindOn string) item {
		it := item{}
		for _, r := range [][2]string{{"create", createOn}, {"bind", bindOn}} {
			it.Rules = append(it.Rules, struct {
				Verbs     []string `json:"verbs"`
				Resources []string `json:"resources"`
				APIGroups []string `json:"apiGroups"`
			}{Verbs: []string{r[0]}, Resources: []string{r[1]}, APIGroups: []string{"rbac.authorization.k8s.io"}})
		}
		return it
	}
	cases := []struct {
		name             string
		clusterWide      bool
		createOn, bindOn string
		escalates        bool
	}{
		{"crb-cr-crb-cr", true, "clusterrolebindings", "clusterroles", true},
		{"crb-cr-rb-cr", true, "rolebindings", "clusterroles", true},
		{"crb-cr-rb-r", true, "rolebindings", "roles", true},
		{"rb-cr-rb-cr", false, "rolebindings", "clusterroles", true},
		{"rb-r-rb-r", false, "rolebindings", "roles", true},
		// A ClusterRoleBinding cannot name a Role.
		{"crb-cr-crb-r-fail", true, "clusterrolebindings", "roles", false},
		// Granted in a namespace, a rule on a cluster-scoped resource grants nothing.
		{"rb-cr-crb-cr-fail", false, "clusterrolebindings", "clusterroles", false},
	}
	for _, c := range cases {
		got := escalateReason(rules(c.createOn, c.bindOn), c.clusterWide) == "rolebindings/bind"
		if got != c.escalates {
			t.Errorf("%s: escalates = %v, want %v", c.name, got, c.escalates)
		}
	}
}

// The scope comes from the binding, not the role: the same ClusterRole escalates when a
// ClusterRoleBinding grants it and does not when a RoleBinding does.
func TestBindingScopeDecidesTheEscalation(t *testing.T) {
	parse := func(bindingKind string) bool {
		t.Helper()
		ns := ""
		if bindingKind == "RoleBinding" {
			ns = `,"namespace":"team"`
		}
		in := `[
		  {"kind":"ServiceAccount","metadata":{"name":"ci","namespace":"team"}},
		  {"kind":"ClusterRole","metadata":{"name":"binder"},
		   "rules":[{"verbs":["create"],"resources":["clusterrolebindings"],"apiGroups":["rbac.authorization.k8s.io"]},
		            {"verbs":["bind"],"resources":["clusterroles"],"apiGroups":["rbac.authorization.k8s.io"]}]},
		  {"kind":"` + bindingKind + `","metadata":{"name":"b"` + ns + `},
		   "roleRef":{"kind":"ClusterRole","name":"binder"},
		   "subjects":[{"kind":"ServiceAccount","name":"ci","namespace":"team"}]}
		]`
		events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		roleID := ontology.NewID(ontology.LabelIAMRole, "binder")
		for _, e := range events[0].Edges {
			if e.Type == ontology.EdgeCanEscalateTo && e.From == roleID {
				return true
			}
		}
		return false
	}
	if !parse("ClusterRoleBinding") {
		t.Error("granted cluster-wide, create on clusterrolebindings and bind on clusterroles is an escalation")
	}
	if parse("RoleBinding") {
		t.Error("granted in one namespace, a rule on clusterrolebindings grants nothing: no escalation")
	}
}

func TestContainerEscape(t *testing.T) {
	in := `[
	  {"kind":"Pod","metadata":{"name":"node-agent","namespace":"kube-system"},
	   "spec":{"containers":[{"name":"agent","image":"agent:1","securityContext":{"privileged":true}}]}},
	  {"kind":"Pod","metadata":{"name":"hostpath-pod","namespace":"prod"},
	   "spec":{"volumes":[{"hostPath":{"path":"/"}}],"containers":[{"name":"c","image":"c:1"}]}},
	  {"kind":"Pod","metadata":{"name":"safe","namespace":"prod"},
	   "spec":{"containers":[{"name":"c","image":"c:1"}]}}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev := events[0]

	caID := ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:cluster-admin")
	priv := ontology.NewID(ontology.LabelContainer, "kube-system/node-agent")
	hostPath := ontology.NewID(ontology.LabelContainer, "prod/hostpath-pod")
	safe := ontology.NewID(ontology.LabelContainer, "prod/safe")

	byID := map[string]ontology.Node{}
	for _, n := range ev.Nodes {
		byID[n.ID] = n
	}
	escapes := func(from string) bool {
		for _, e := range ev.Edges {
			if e.Type == ontology.EdgeEscapesTo && e.From == from && e.To == caID {
				return true
			}
		}
		return false
	}

	if !escapes(priv) {
		t.Error("a privileged pod should ESCAPES_TO cluster-admin")
	}
	if byID[priv].Properties["k8s_escape"] != "privileged container" {
		t.Errorf("privileged escape reason = %v, want 'privileged container'", byID[priv].Properties["k8s_escape"])
	}
	if !escapes(hostPath) {
		t.Error("a hostPath-mounting pod should ESCAPES_TO cluster-admin")
	}
	if escapes(safe) {
		t.Error("a pod respecting its container boundary must NOT have an escape edge")
	}
}

// Most network policies do not hold a pod that uses the network of its node, so the pod says
// whether it does - either way, for the one before it may have.
func TestAPodSaysWhetherItUsesTheNetworkOfItsNode(t *testing.T) {
	for pod, want := range map[string]any{`"spec":{"hostNetwork":true}`: true, `"spec":{"hostPID":true}`: false, `"status":{}`: nil} {
		events, err := New().Parse(strings.NewReader(`[{"kind":"Pod","metadata":{"name":"p","namespace":"prod"},`+pod+`}]`), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range events[0].Nodes {
			if got := n.Properties["k8s_host_network"]; n.Label == ontology.LabelContainer && got != want {
				t.Errorf("%s: k8s_host_network = %v, want %v", pod, got, want)
			}
		}
	}
}

// A container that adds a host-boundary-breaking Linux capability (CAP_SYS_ADMIN
// and friends, or ALL) is effectively privileged and can escape to the host even
// without privileged:true - the capabilities-blind view used to miss it. The
// CAP_ prefix / casing must normalize, and benign capabilities must not fire.
func TestCapabilityEscape(t *testing.T) {
	in := `[
	  {"kind":"Pod","metadata":{"name":"cap-sysadmin","namespace":"prod"},
	   "spec":{"containers":[{"name":"c","image":"c:1","securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}}]}},
	  {"kind":"Pod","metadata":{"name":"cap-prefixed","namespace":"prod"},
	   "spec":{"containers":[{"name":"c","image":"c:1","securityContext":{"capabilities":{"add":["cap_dac_read_search"]}}}]}},
	  {"kind":"Pod","metadata":{"name":"cap-all","namespace":"prod"},
	   "spec":{"containers":[{"name":"c","image":"c:1","securityContext":{"capabilities":{"add":["ALL"]}}}]}},
	  {"kind":"Pod","metadata":{"name":"cap-benign","namespace":"prod"},
	   "spec":{"containers":[{"name":"c","image":"c:1","securityContext":{"capabilities":{"add":["NET_BIND_SERVICE","CHOWN"]}}}]}}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev := events[0]
	caID := ontology.NewID(ontology.LabelIAMRole, "perspectivegraph:cluster-admin")
	byID := map[string]ontology.Node{}
	for _, n := range ev.Nodes {
		byID[n.ID] = n
	}
	escapes := func(pod string) bool {
		from := ontology.NewID(ontology.LabelContainer, "prod/"+pod)
		for _, e := range ev.Edges {
			if e.Type == ontology.EdgeEscapesTo && e.From == from && e.To == caID {
				return true
			}
		}
		return false
	}
	for _, pod := range []string{"cap-sysadmin", "cap-prefixed", "cap-all"} {
		if !escapes(pod) {
			t.Errorf("%s should ESCAPES_TO cluster-admin (dangerous added capability)", pod)
		}
	}
	if escapes("cap-benign") {
		t.Error("a container adding only benign capabilities must NOT have an escape edge")
	}
	if r := byID[ontology.NewID(ontology.LabelContainer, "prod/cap-sysadmin")].Properties["k8s_escape"]; r != "added capability SYS_ADMIN" {
		t.Errorf("escape reason = %v, want 'added capability SYS_ADMIN'", r)
	}
}

func TestDiscoversExposureTopology(t *testing.T) {
	f, err := os.Open("../../../testdata/k8s-sample.json")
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
	has := func(t ontology.EdgeType, from, to string) bool {
		for _, e := range ev.Edges {
			if e.Type == t && e.From == from && e.To == to {
				return true
			}
		}
		return false
	}

	ingressID := ontology.NewID(ontology.LabelLoadBalancer, "ing/prod/payments-ingress")
	svcID := ontology.NewID(ontology.LabelLoadBalancer, "svc/prod/payments-svc")
	podID := ontology.NewID(ontology.LabelContainer, "prod/payments-7d9f")
	saID := ontology.NewID(ontology.LabelServiceAccount, "prod/payments-sa")
	roleID := ontology.NewID(ontology.LabelIAMRole, "cluster-admin")

	// Internet entry point.
	if ing, ok := byID[ingressID]; !ok || !ing.Bool(ontology.PropInternetExposed) {
		t.Errorf("ingress should be an internet-exposed LoadBalancer: %+v", ing)
	}
	// The full discovered chain.
	if !has(ontology.EdgeRoutesTo, ingressID, svcID) {
		t.Error("missing Ingress --ROUTES_TO--> Service")
	}
	if !has(ontology.EdgeExposes, svcID, podID) {
		t.Error("missing Service --EXPOSES--> Pod (selector match)")
	}
	if !has(ontology.EdgeAssumes, podID, saID) {
		t.Error("missing Pod --ASSUMES--> ServiceAccount")
	}
	if !has(ontology.EdgeAssumes, saID, roleID) {
		t.Error("missing ServiceAccount --ASSUMES--> Role (binding)")
	}
	// cluster-admin is a crown jewel.
	if role, ok := byID[roleID]; !ok || !role.Bool(ontology.PropCrownJewel) {
		t.Errorf("cluster-admin role should be a crown jewel: %+v", role)
	}
	// The pod carries an image ref so the normalizer stitches it to the scanned image.
	if pod := byID[podID]; pod.Properties[ontology.PropImageRef] != "registry.example.com/payments-api:1.4.2" {
		t.Errorf("pod missing image_ref for image stitching: %+v", pod.Properties)
	}
}

// A pod runs every one of its containers, and each brings the CVEs of its own image: which
// one the list starts with is often an injector's choice. With the digest that runs, where
// the cluster says it, a scan by digest meets a pod that names a tag.
func TestAPodNamesTheImageOfEveryContainerThatRuns(t *testing.T) {
	const digest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, tc := range []struct{ name, spec, status, want string }{
		{"two containers", `"containers":[{"name":"proxy","image":"envoy:1.30"},{"name":"web","image":"ghcr.io/acme/web:2.0"}]`, "",
			"envoy:1.30,ghcr.io/acme/web:2.0"},
		{"one image twice", `"containers":[{"name":"a","image":"web:2.0"},{"name":"b","image":"web:2.0"}]`, "", "web:2.0"},
		{"a sidecar, and an init container that ends", `"containers":[{"name":"web","image":"web:2.0"}],
			"initContainers":[{"name":"migrate","image":"migrate:1"},{"name":"logs","image":"fluent-bit:3","restartPolicy":"Always"}]`, "",
			"web:2.0,fluent-bit:3"},
		{"a debug container, and one that has ended", `"containers":[{"name":"web","image":"web:2.0"}],
			"ephemeralContainers":[{"name":"old","image":"busybox:1"},{"name":"now","image":"netshoot:1"}]`,
			`"ephemeralContainerStatuses":[{"name":"old","state":{"terminated":{"exitCode":0}}},{"name":"now","state":{"running":{}}}]`,
			"web:2.0,netshoot:1"},
		{"the digest, as containerd gives it", `"containers":[{"name":"web","image":"web:2.0"}]`,
			`"containerStatuses":[{"name":"web","imageID":"docker.io/library/web@` + digest + `"}]`, "web:2.0@" + digest},
		{"as Docker did", `"containers":[{"name":"web","image":"registry:5000/web"}]`,
			`"containerStatuses":[{"name":"web","imageID":"docker-pullable://registry:5000/web@` + digest + `"}]`, "registry:5000/web:latest@" + digest},
		{"each container its own", `"containers":[{"name":"a","image":"a:1"},{"name":"b","image":"b:1"}],"initContainers":[{"name":"c","image":"c:1","restartPolicy":"Always"}]`,
			`"containerStatuses":[{"name":"b","imageID":"b@` + digest + `"}],"initContainerStatuses":[{"name":"c","imageID":"c@` + digest + `"}]`,
			"a:1,b:1@" + digest + ",c:1@" + digest},
		{"an id on the node is no digest", `"containers":[{"name":"web","image":"web:2.0"}]`,
			`"containerStatuses":[{"name":"web","imageID":"docker://` + digest + `"}]`, "web:2.0"},
		{"not started yet", `"containers":[{"name":"web","image":"web:2.0"}]`, `"containerStatuses":[{"name":"web","imageID":""}]`, "web:2.0"},
		{"pinned in the pod", `"containers":[{"name":"web","image":"web:2.0@sha256:aa"}]`,
			`"containerStatuses":[{"name":"web","imageID":"web@` + digest + `"}]`, "web:2.0@sha256:aa"},
	} {
		evs, err := New().Parse(strings.NewReader(`{"items":[{"kind":"Pod","metadata":{"name":"web"},"spec":{`+tc.spec+`},"status":{`+tc.status+`}}]}`), ingestion.Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, n := range evs[0].Nodes {
			if n.Label == ontology.LabelContainer && n.Properties[ontology.PropImageRefs] != tc.want {
				t.Errorf("%s: image_refs = %v, want %s", tc.name, n.Properties[ontology.PropImageRefs], tc.want)
			}
		}
	}
}

// A ClusterRoleBinding whose subject is a GROUP (not a ServiceAccount) still
// grants the role to every workload the group covers. system:serviceaccounts:<ns>
// expands to that namespace's SAs, so the pod that mounts one reaches the role -
// the group-subject privesc the ServiceAccount-only view used to miss entirely.
func TestGroupBindingExpandsToServiceAccounts(t *testing.T) {
	in := `[
	  {"kind":"ServiceAccount","metadata":{"name":"appsa","namespace":"pg-goat3"}},
	  {"kind":"Pod","metadata":{"name":"apppod","namespace":"pg-goat3"},
	   "spec":{"serviceAccountName":"appsa","containers":[{"name":"c","image":"nginx"}]}},
	  {"kind":"ClusterRole","metadata":{"name":"cluster-admin"},
	   "rules":[{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]},
	  {"kind":"ClusterRoleBinding","metadata":{"name":"grp"},
	   "roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
	   "subjects":[{"kind":"Group","name":"system:serviceaccounts:pg-goat3"}]}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev := events[0]
	has := func(tp ontology.EdgeType, from, to string) bool {
		for _, e := range ev.Edges {
			if e.Type == tp && e.From == from && e.To == to {
				return true
			}
		}
		return false
	}
	podID := ontology.NewID(ontology.LabelContainer, "pg-goat3/apppod")
	saID := ontology.NewID(ontology.LabelServiceAccount, "pg-goat3/appsa")
	roleID := ontology.NewID(ontology.LabelIAMRole, "cluster-admin")
	if !has(ontology.EdgeAssumes, podID, saID) {
		t.Error("missing Pod --ASSUMES--> ServiceAccount")
	}
	if !has(ontology.EdgeAssumes, saID, roleID) {
		t.Errorf("group system:serviceaccounts:pg-goat3 should grant appsa the role; edges=%v", ev.Edges)
	}
}

// Binding the system:unauthenticated group to a role means anyone, with no
// credentials, holds it - so the role must be reachable straight from the
// internet via an exposed anonymous principal.
func TestAnonymousGroupBindingIsInternetReachable(t *testing.T) {
	in := `[
	  {"kind":"ClusterRole","metadata":{"name":"cluster-admin"},
	   "rules":[{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]},
	  {"kind":"ClusterRoleBinding","metadata":{"name":"anon"},
	   "roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
	   "subjects":[{"kind":"Group","name":"system:unauthenticated"}]}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev := events[0]
	anonID := ontology.NewID(ontology.LabelUser, "group/system:unauthenticated")
	roleID := ontology.NewID(ontology.LabelIAMRole, "cluster-admin")
	var anon *ontology.Node
	for i := range ev.Nodes {
		if ev.Nodes[i].ID == anonID {
			anon = &ev.Nodes[i]
		}
	}
	if anon == nil || !anon.Bool(ontology.PropInternetExposed) {
		t.Fatalf("anonymous principal should be internet-exposed: %+v", anon)
	}
	found := false
	for _, e := range ev.Edges {
		if e.Type == ontology.EdgeAssumes && e.From == anonID && e.To == roleID {
			found = true
		}
	}
	if !found {
		t.Errorf("system:unauthenticated should ASSUMES the bound role; edges=%v", ev.Edges)
	}
}

func TestEmptySelectorMatchesNothing(t *testing.T) {
	if selectorMatches(nil, map[string]string{"app": "x"}) {
		t.Error("empty selector must not match (matches everything would be wrong)")
	}
	if !selectorMatches(map[string]string{"app": "x"}, map[string]string{"app": "x", "tier": "web"}) {
		t.Error("selector must match a labels superset")
	}
}

// A spec that does not parse must stop the ingest, not produce a benign-looking node.
//
// This is the regression that matters: before, the unmarshal error was discarded, so a
// pod with a malformed spec still became a Container node - with no image_ref, no escape
// reason and the "default" ServiceAccount. The estate then looked SAFER than it was,
// which is the one direction a security tool must never fail in.
func TestMalformedPodSpecIsRefusedRatherThanSilentlyDegraded(t *testing.T) {
	// `containers` is an object where the type expects a list: valid JSON, wrong shape.
	const dump = `{"items":[
		{"kind":"Pod","metadata":{"name":"payments","namespace":"prod"},
		 "spec":{"containers":{"image":"payments:1.0"},"serviceAccountName":"payments-sa"}}
	]}`

	events, err := New().Parse(strings.NewReader(dump), ingestion.Options{})
	if err == nil {
		t.Fatalf("a malformed pod spec was accepted; it produced %d event(s) that would look clean", len(events))
	}
	for _, want := range []string{"Pod", "prod", "payments"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not name %q, so an operator cannot find the resource: %v", want, err)
		}
	}
}

// A Service whose spec will not parse loses its type, and a Service that loses its type
// is never marked internet-exposed - so it stops being a seed and every attack path that
// started there disappears from the board.
func TestMalformedServiceSpecIsRefused(t *testing.T) {
	const dump = `{"items":[
		{"kind":"Service","metadata":{"name":"edge","namespace":"prod"},"spec":{"type":["LoadBalancer"]}}
	]}`
	if _, err := New().Parse(strings.NewReader(dump), ingestion.Options{}); err == nil {
		t.Fatal("a malformed service spec was accepted, so a seed could vanish unnoticed")
	}
}

// A resource with no spec at all is not malformed - it is just empty, and must still parse.
func TestAbsentSpecIsNotAnError(t *testing.T) {
	const dump = `{"items":[{"kind":"Pod","metadata":{"name":"bare","namespace":"prod"}}]}`
	if _, err := New().Parse(strings.NewReader(dump), ingestion.Options{}); err != nil {
		t.Fatalf("a pod with no spec was rejected: %v", err)
	}
}

// kubectl prints the kinds it could read and leaves out the others, so a dump sent as the
// whole of a cluster is held against what every cluster has. The whole dump here is a real
// cluster's; it has no Ingress, which a cluster may lack.
func TestADumpSentAsAWholeClusterHasWhatEveryClusterHas(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/kubehound/cluster.json")
	if err != nil {
		t.Fatal(err)
	}
	var whole struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(raw, &whole); err != nil {
		t.Fatal(err)
	}
	parse := func(items []map[string]any, scope string) (string, int, error) {
		dump, err := json.Marshal(map[string]any{"kind": "List", "items": items})
		if err != nil {
			t.Fatal(err)
		}
		var notes ingestion.Notes
		events, err := New().Parse(bytes.NewReader(dump), ingestion.Options{Snapshot: scope, Notes: &notes})
		if err != nil {
			return "", 0, err
		}
		return notes.Incomplete, len(events[0].Nodes), nil
	}
	for _, tc := range []struct {
		name, scope string
		without     func(kind, name string) bool
		want        string // "" = it can be the whole of it
	}{
		{"as kubectl read it", "cluster:prod", func(kind, _ string) bool { return false }, ""},
		{"no node, which the recipes may leave out", "cluster:prod", func(kind, _ string) bool { return kind == "Node" }, ""},
		{"no pods", "cluster:prod", func(kind, _ string) bool { return kind == "Pod" }, "it has no Pod, and"},
		{"no services", "cluster:prod", func(kind, _ string) bool { return kind == "Service" }, "it has no Service, and"},
		{"no service accounts", "cluster:prod", func(kind, _ string) bool { return kind == "ServiceAccount" }, "it has no ServiceAccount, and"},
		{"no role bindings", "cluster:prod", func(kind, _ string) bool { return kind == "RoleBinding" }, "it has no RoleBinding, and"},
		{"no bindings", "cluster:prod", func(kind, _ string) bool { return strings.HasSuffix(kind, "Binding") }, "it has no ClusterRoleBinding, no RoleBinding, and"},
		{"no roles", "cluster:prod", func(kind, _ string) bool { return strings.HasSuffix(kind, "Role") }, "it has no ClusterRole, and"},
		{"nothing says the API server made roles in a namespace", "cluster:prod", func(kind, name string) bool {
			return kind == "Role" || kind == "RoleBinding" || name == "cluster-admin" && kind == "ClusterRole"
		}, ""},
		{"a scope that is not a cluster's is believed", "namespace:vault", func(kind, _ string) bool { return strings.HasPrefix(kind, "Cluster") }, ""},
		{"nothing is declared", "", func(kind, _ string) bool { return kind != "Pod" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var items []map[string]any
			for _, it := range whole.Items {
				if name, _ := it["metadata"].(map[string]any)["name"].(string); !tc.without(it["kind"].(string), name) {
					items = append(items, it)
				}
			}
			got, nodes, err := parse(items, tc.scope)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("incomplete = %q, want %q in it", got, tc.want)
			}
			if nodes == 0 {
				t.Error("what the dump holds was not taken")
			}
		})
	}

	// kubectl prints an empty list when the API server refuses it or is down.
	for _, scope := range []string{"cluster:prod", "namespace:vault"} {
		if _, _, err := parse(nil, scope); err == nil || !strings.Contains(err.Error(), "holds no object") {
			t.Errorf("an empty list sent as the whole of %s: err = %v, want a refusal", scope, err)
		}
	}
	if _, _, err := parse([]map[string]any{}, ""); err != nil {
		t.Errorf("an empty list that declares nothing takes nothing away: %v", err)
	}
}

// The merge gate answers "is this commit on a path" by looking for the commit's stamp on
// the nodes of a route. Until this, the Kubernetes feed threw its options away, so the one
// change that opens a route - the manifest that publishes a service - could never turn a
// check red, while a dependency bump could. A pull request that renders these manifests
// owns the objects in them, and now says so.
func TestPullRequestContextStampsWhatTheDumpDefines(t *testing.T) {
	const slug, sha = "acme/platform", "cafe1234"
	in := `[
	  {"kind":"Ingress","metadata":{"name":"pay","namespace":"prod"},
	   "spec":{"rules":[{"host":"pay.example.com","http":{"paths":[{"backend":{"service":{"name":"pay"}}}]}}]}},
	  {"kind":"Service","metadata":{"name":"pay","namespace":"prod"},
	   "spec":{"selector":{"app":"pay"},"type":"ClusterIP"}},
	  {"kind":"Pod","metadata":{"name":"pay-1","namespace":"prod","labels":{"app":"pay"}},
	   "spec":{"serviceAccountName":"pay-sa","containers":[{"image":"pay:1.0.0"}]}},
	  {"kind":"ServiceAccount","metadata":{"name":"pay-sa","namespace":"prod"}},
	  {"kind":"Role","metadata":{"name":"secret-reader","namespace":"prod"},
	   "rules":[{"verbs":["get"],"resources":["secrets"],"apiGroups":[""]}]},
	  {"kind":"RoleBinding","metadata":{"name":"b1","namespace":"prod"},
	   "roleRef":{"kind":"Role","name":"secret-reader"},
	   "subjects":[{"kind":"ServiceAccount","name":"pay-sa","namespace":"prod"}]},
	  {"kind":"RoleBinding","metadata":{"name":"b2","namespace":"prod"},
	   "roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
	   "subjects":[{"kind":"ServiceAccount","name":"ops-sa","namespace":"prod"}]}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{RepoSlug: slug, CommitSHA: sha, PRNumber: 42})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]ontology.Node{}
	for _, n := range events[0].Nodes {
		byID[n.ID] = n
	}
	stamped := func(id string) bool { return ontology.StampedWith(byID[id].Properties, slug, sha) }

	for name, id := range map[string]string{
		"ingress":        ontology.NewID(ontology.LabelLoadBalancer, "ing/prod/pay"),
		"service":        ontology.NewID(ontology.LabelLoadBalancer, "svc/prod/pay"),
		"pod":            ontology.NewID(ontology.LabelContainer, "prod/pay-1"),
		"serviceaccount": ontology.NewID(ontology.LabelServiceAccount, "prod/pay-sa"),
		"role":           ontology.NewID(ontology.LabelIAMRole, "prod/secret-reader"), // a Role is namespaced
	} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("%s missing from the graph", name)
		}
		if !stamped(id) {
			t.Errorf("%s should carry the commit that rendered it: %+v", name, byID[id].Properties)
		}
	}
	if pr := byID[ontology.NewID(ontology.LabelContainer, "prod/pay-1")].Properties[ontology.PropPRNumber]; pr != 42 {
		t.Errorf("pod should carry the pull-request number, got %v", pr)
	}

	// The two the dump only MENTIONS. cluster-admin is shipped by Kubernetes and every
	// escalation ends at it: stamping it would put this commit on every route in the
	// cluster, and a gate that is red for everything is a gate nobody reads. ops-sa is
	// named by a binding and defined somewhere else.
	for name, id := range map[string]string{
		"cluster-admin (referenced by a binding)": ontology.NewID(ontology.LabelIAMRole, "cluster-admin"),
		"ops-sa (referenced by a binding)":        ontology.NewID(ontology.LabelServiceAccount, "prod/ops-sa"),
	} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("%s missing from the graph", name)
		}
		if stamped(id) {
			t.Errorf("%s must not be attributed to this commit: %+v", name, byID[id].Properties)
		}
	}
}

// A cluster snapshot belongs to no commit, and a feed without PR context must keep
// producing exactly the graph it always did.
func TestWithoutPullRequestContextNothingIsStamped(t *testing.T) {
	f, err := os.Open("../../../testdata/k8s-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	events, err := New().Parse(f, ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range events[0].Nodes {
		if n.Properties[ontology.PropRepoSlug] != nil || n.Properties[ontology.PropCommitSHA] != nil {
			t.Errorf("node %q carries a commit nobody sent: %+v", n.Name, n.Properties)
		}
	}
}

// A dump sent with ?cluster= is keyed with it, so two clusters' prod/web-sa stay two
// service accounts; one sent without keeps the ids a single-cluster estate always had.
// People are the exception: a user or a named group belongs to the directory, and is the
// same principal in every cluster that binds it.
func TestClusterScopesEveryObjectButPeople(t *testing.T) {
	in := `[
	  {"kind":"Pod","metadata":{"name":"web-1","namespace":"prod"},"spec":{"serviceAccountName":"web-sa"}},
	  {"kind":"ClusterRoleBinding","metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},
	   "subjects":[{"kind":"ServiceAccount","name":"web-sa","namespace":"prod"},{"kind":"User","name":"alice"}]},
	  {"kind":"Pod","metadata":{"name":"bad","namespace":"prod"},"spec":{"containers":[{"securityContext":{"privileged":true}}]}}
	]`
	ids := func(cluster string) map[string]ontology.Node {
		events, err := New().Parse(strings.NewReader(in), ingestion.Options{Cluster: cluster})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]ontology.Node{}
		for _, n := range events[0].Nodes {
			out[n.ID] = n
		}
		return out
	}
	plain, eu := ids(""), ids("eu")

	if _, ok := plain[ontology.NewID(ontology.LabelServiceAccount, "prod/web-sa")]; !ok {
		t.Error("without a cluster the ids must stay the ones a single-cluster estate has")
	}
	for id, n := range eu {
		if n.Label == ontology.LabelUser {
			if _, ok := plain[id]; !ok {
				t.Errorf("%s %q is a person and should be the same node in every cluster", n.Label, n.Name)
			}
			continue
		}
		if _, ok := plain[id]; ok {
			t.Errorf("%s %q kept its unscoped id in cluster eu", n.Label, n.Name)
		}
		if n.Properties["k8s_cluster"] != "eu" {
			t.Errorf("%s %q does not say which cluster it is in", n.Label, n.Name)
		}
	}
	admin := eu[ontology.NewID(ontology.LabelIAMRole, "cluster=eu", "perspectivegraph:cluster-admin")]
	if admin.Name != "cluster-admin (effective, eu)" {
		t.Errorf("synthetic cluster-admin = %q, want it to name its cluster", admin.Name)
	}
}

// A pod says which workload replaces it, so that a route through it can outlive it: the
// controller behind its ReplicaSet or its Job, whose names change with every roll-out and
// every run, and nothing at all for a pod that nothing replaces.
func TestPodsNameTheWorkloadThatReplacesThem(t *testing.T) {
	const controller = `"controller":true`
	pod := func(name, labels, owners string) string {
		return `{"kind":"Pod","metadata":{"name":"` + name + `","namespace":"prod","labels":{` + labels + `},"ownerReferences":[` + owners + `]}}`
	}
	owned := func(kind, name, more string) string {
		return `{"kind":"` + kind + `","name":"` + name + `",` + more + `}`
	}
	cases := []struct{ name, dump, cluster, want string }{
		{"the Deployment behind a ReplicaSet", pod("p", `"app":"api","pod-template-hash":"7d9fb8c6d5"`, owned("ReplicaSet", "api-7d9fb8c6d5", controller)), "", "prod/Deployment/api"},
		{"another roll-out of it", pod("p", `"pod-template-hash":"5c4d8f7b9"`, owned("ReplicaSet", "api-5c4d8f7b9", controller)), "", "prod/Deployment/api"},
		{"a roll-out controller with a label of its own", pod("p", `"rollouts-pod-template-hash":"59dc64f8b8"`, owned("ReplicaSet", "web-59dc64f8b8", controller)), "", "prod/Deployment/web"},
		{"a ReplicaSet nobody rolls out", pod("p", `"app":"api"`, owned("ReplicaSet", "api-7d9f", controller)), "", "prod/ReplicaSet/api-7d9f"},
		{"a StatefulSet", pod("db-0", ``, owned("StatefulSet", "db", controller)), "", "prod/StatefulSet/db"},
		{"a DaemonSet", pod("p", `"pod-template-generation":"3"`, owned("DaemonSet", "agent", controller)), "", "prod/DaemonSet/agent"},
		{"a run of a CronJob", pod("p", ``, owned("Job", "backup-28954380", controller)), "", "prod/CronJob/backup"},
		{"a Job of its own", pod("p", ``, owned("Job", "migrate-v2", controller)), "", "prod/Job/migrate-v2"},
		{"a Job whose owner the dump holds", pod("p", ``, owned("Job", "nightly-1", controller)) +
			`,{"kind":"Job","metadata":{"name":"nightly-1","namespace":"prod","ownerReferences":[` + owned("CronJob", "nightly", controller) + `]}}`, "", "prod/CronJob/nightly"},
		{"a Job the dump holds, that nothing owns", pod("p", ``, owned("Job", "load-20261228", controller)) +
			`,{"kind":"Job","metadata":{"name":"load-20261228","namespace":"prod"}}`, "", "prod/Job/load-20261228"},
		{"the only owner, not marked as the controller", pod("p", ``, owned("StatefulSet", "db", `"controller":false`)), "", "prod/StatefulSet/db"},
		{"the controller among several owners", pod("p", ``, owned("ConfigMap", "x", `"uid":"1"`)+","+owned("StatefulSet", "db", controller)), "", "prod/StatefulSet/db"},
		{"several owners, none the controller", pod("p", ``, owned("ConfigMap", "x", `"uid":"1"`)+","+owned("ConfigMap", "y", `"uid":"2"`)), "", ""},
		{"a static pod, which its node owns", pod("kube-proxy-n1", ``, owned("Node", "n1", controller)), "", ""},
		{"a pod created by hand", pod("p", ``, ``), "", ""},
		{"scoped by the cluster, as its id is", pod("db-0", ``, owned("StatefulSet", "db", controller)), "EU", "cluster=eu/prod/StatefulSet/db"},
	}
	for _, tc := range cases {
		events, err := New().Parse(strings.NewReader("["+tc.dump+"]"), ingestion.Options{Cluster: tc.cluster})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		found := false
		for _, n := range events[0].Nodes {
			if n.Label != ontology.LabelContainer {
				continue
			}
			found = true
			if got, _ := n.Properties[ontology.PropWorkload].(string); got != tc.want {
				t.Errorf("%s: workload = %q, want %q", tc.name, got, tc.want)
			}
		}
		if !found {
			t.Errorf("%s: no pod in the graph", tc.name)
		}
	}
}

// A pod keeps the labels that select its workload, and none that the next pod of the same
// workload has with another value: a generated network policy goes by them.
func TestPodsKeepTheLabelsThatSelectTheirWorkload(t *testing.T) {
	cases := []struct{ name, labels, want string }{
		{"in one order", `"tier":"web","app.kubernetes.io/name":"api","app":"api"`, "app.kubernetes.io/name=api,app=api,tier=web"},
		{"an empty value", `"app":"api","public":""`, "app=api,public="},
		{"what a roll-out changes", `"app":"api","pod-template-hash":"7d9fb8c6d5","rollouts-pod-template-hash":"59dc64f8b8",` +
			`"controller-revision-hash":"api-5c4","pod-template-generation":"3"`, "app=api"},
		{"what each replica has", `"app":"db","statefulset.kubernetes.io/pod-name":"db-0","apps.kubernetes.io/pod-index":"0"`, "app=db"},
		{"what each run of a job has", `"app":"backup","job-name":"backup-28954380","controller-uid":"1","batch.kubernetes.io/job-name":"backup-28954380",` +
			`"batch.kubernetes.io/controller-uid":"1","batch.kubernetes.io/job-completion-index":"0"`, "app=backup"},
		{"what a new version changes", `"app":"api","version":"v2","app.kubernetes.io/version":"2.1.0","helm.sh/chart":"api-2.1.0",` +
			`"istio.io/rev":"1-27","service.istio.io/canonical-revision":"v2"`, "app=api"},
		{"only labels that change", `"pod-template-hash":"7d9fb8c6d5"`, ""},
		{"no label", ``, ""},
	}
	for _, tc := range cases {
		events, err := New().Parse(strings.NewReader(`[{"kind":"Pod","metadata":{"name":"p","namespace":"prod","labels":{`+tc.labels+`}}}]`), ingestion.Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, n := range events[0].Nodes {
			if got, written := n.Properties["k8s_labels"]; n.Label == ontology.LabelContainer && (got != tc.want || !written) {
				t.Errorf("%s: labels = %q, want %q", tc.name, got, tc.want)
			}
		}
	}
}

// A Role belongs to its namespace. Keyed on its name alone, the harmless "deployer" in web
// became the "deployer" in ci that can create pods, and inherited its route to cluster-admin.
func TestRolesOfTheSameNameInTwoNamespacesStayApart(t *testing.T) {
	in := `[
	  {"kind":"Role","metadata":{"name":"deployer","namespace":"ci"},"rules":[{"verbs":["create"],"resources":["pods"]}]},
	  {"kind":"Role","metadata":{"name":"deployer","namespace":"web"},"rules":[{"verbs":["get"],"resources":["configmaps"]}]},
	  {"kind":"RoleBinding","metadata":{"name":"b1","namespace":"ci"},"roleRef":{"kind":"Role","name":"deployer"},
	   "subjects":[{"kind":"ServiceAccount","name":"builder","namespace":"ci"}]},
	  {"kind":"RoleBinding","metadata":{"name":"b2","namespace":"web"},"roleRef":{"kind":"Role","name":"deployer"},
	   "subjects":[{"kind":"ServiceAccount","name":"web-sa","namespace":"web"}]}
	]`
	events, err := New().Parse(strings.NewReader(in), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ci := ontology.NewID(ontology.LabelIAMRole, "ci/deployer")
	web := ontology.NewID(ontology.LabelIAMRole, "web/deployer")
	escalates := map[string]bool{}
	for _, e := range events[0].Edges {
		if e.Type == ontology.EdgeCanEscalateTo {
			escalates[e.From] = true
		}
	}
	if !escalates[ci] {
		t.Error("ci/deployer can create pods and should escalate to cluster-admin")
	}
	if escalates[web] {
		t.Error("web/deployer only reads config maps; it took the escalation of ci/deployer")
	}
}

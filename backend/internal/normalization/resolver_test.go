package normalization

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// managerFor returns a manager whose every tenant resolves to the shared store,
// so a test can assert against it directly.
func managerFor(ctx context.Context, t *testing.T, store graph.Store) *graph.Manager {
	t.Helper()
	m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNormalizeImageRef(t *testing.T) {
	cases := map[string]string{
		"123.dkr.ecr.us-east-1.amazonaws.com/payments-api:1.4.2": "payments-api:1.4.2",
		"docker.io/library/nginx:1.25":                           "nginx:1.25",
		"library/nginx:1.25":                                     "nginx:1.25",
		"nginx:1.25":                                             "nginx:1.25",
		"localhost/app:dev":                                      "app:dev",
		"registry:5000/app:dev":                                  "app:dev",
		"payments-api:1.4.2":                                     "payments-api:1.4.2",
		"nginx":                                                  "nginx:latest",
		"docker.io/library/nginx":                                "nginx:latest",
		"registry:5000/acme/app":                                 "acme/app:latest",
		"proxy.corp/registry:5000/app":                           "registry:5000/app:latest",
		"ghcr.io/acme/app@sha256:ab":                             "acme/app@sha256:ab",
		"ghcr.io/acme/app:1.4@sha256:ab":                         "acme/app@sha256:ab",
		// What a scan of files goes by is a path, and no tag belongs on it.
		".":                           ".",
		"./services/api":              "services/api",
		"/tmp/image":                  "/tmp/image",
		"services/api/":               "services/api/",
		"https://github.com/acme/web": "/github.com/acme/web",
		"":                            "",
	}
	for in, want := range cases {
		if got := NormalizeImageRef(in); got != want {
			t.Errorf("NormalizeImageRef(%q) = %q, want %q", in, got, want)
		}
	}
}

// An ECR-qualified image and a bare repo:tag must converge on one Image node.
func TestImageDedupAcrossRegistries(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	n := New(managerFor(ctx, t, store))

	// Trivy-style: bare name.
	_ = n.Handle(ctx, ontology.Event{Nodes: []ontology.Node{
		{ID: ontology.NewID(ontology.LabelImage, "payments-api:1.4.2"), Label: ontology.LabelImage, Name: "payments-api:1.4.2"},
	}})
	// Cloud-style: same image via ECR URI (different raw id/name).
	ecr := "123.dkr.ecr.us-east-1.amazonaws.com/payments-api:1.4.2"
	_ = n.Handle(ctx, ontology.Event{Nodes: []ontology.Node{
		{ID: ontology.NewID(ontology.LabelImage, ecr), Label: ontology.LabelImage, Name: ecr},
	}})

	snap, _ := store.Snapshot(ctx)
	images := 0
	for _, node := range snap.Nodes {
		if node.Label == ontology.LabelImage {
			images++
		}
	}
	if images != 1 {
		t.Fatalf("expected the two image refs to dedup to 1 node, got %d", images)
	}
}

// A runtime Container that declares its image gets a HOSTS edge to the Image
// node, stitching runtime context to the scanner's findings.
func TestInferHostsEdgeFromImageRef(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	n := New(managerFor(ctx, t, store))

	containerID := ontology.NewID(ontology.LabelContainer, "payments")
	_ = n.Handle(ctx, ontology.Event{Nodes: []ontology.Node{{
		ID:         containerID,
		Label:      ontology.LabelContainer,
		Name:       "payments",
		Properties: map[string]any{ontology.PropImageRef: "registry.example.com/payments-api:1.4.2"},
	}}})

	snap, _ := store.Snapshot(ctx)
	wantImg := ontology.NewID(ontology.LabelImage, "payments-api:1.4.2")
	var hosts bool
	for _, e := range snap.Edges {
		if e.Type == ontology.EdgeHosts && e.From == containerID && e.To == wantImg {
			hosts = true
		}
	}
	if !hosts {
		t.Fatalf("expected inferred HOSTS edge %s -> %s; edges=%v", containerID, wantImg, snap.Edges)
	}
}

// A reference with a tag and a digest gives its image two names, and a scan may go by either.
// They are one image all the same: in the risk simulation the two edges hold or fail together,
// not as two chances to reach it.
func TestTwoNamesOfAnImageAreOneCause(t *testing.T) {
	const digest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	ev := inferImageHosts(ontology.Event{Nodes: []ontology.Node{{ID: "Container:web", Label: ontology.LabelContainer,
		Properties: map[string]any{ontology.PropImageRef: "proxy:1", ontology.PropImageRefs: "proxy:1,ghcr.io/acme/web:1.4@" + digest}}}})
	got := map[string]string{}
	for _, e := range ev.Edges {
		cause, _ := e.Properties[ontology.PropWeightCause].(string)
		got[e.To] = fmt.Sprintf("%v %.4f %s", e.Properties[ontology.PropResolutionMethod], e.ExploitProbability, cause)
	}
	cause := "Container:web runs ghcr.io/acme/web@" + digest
	for name, want := range map[string]string{
		"proxy:1": "tag 0.8975 ", "acme/web:1.4": "tag 0.8975 " + cause, "acme/web@" + digest: "digest 0.9500 " + cause,
	} {
		if id := ontology.NewID(ontology.LabelImage, name); got[id] != want {
			t.Errorf("the edge to %s is %q, want %q", name, got[id], want)
		}
	}
	if len(got) != 3 {
		t.Errorf("%d edges, want 3: %v", len(got), got)
	}
}

func TestInferCrownJewels(t *testing.T) {
	ev := inferCrownJewels(ontology.Event{Nodes: []ontology.Node{
		{ID: "Database:customer-pii-db", Label: ontology.LabelDatabase, Name: "customer-pii-db"},
		{ID: "Bucket:public-assets", Label: ontology.LabelBucket, Name: "public-assets"},
		{ID: "Database:already", Label: ontology.LabelDatabase, Name: "billing-store",
			Properties: map[string]any{ontology.PropCrownJewel: false}}, // explicit tag wins
		{ID: "Container:payments", Label: ontology.LabelContainer, Name: "payments-secret"}, // not a data store
	}})
	byID := map[string]ontology.Node{}
	for _, n := range ev.Nodes {
		byID[n.ID] = n
	}
	if n := byID["Database:customer-pii-db"]; !n.Bool(ontology.PropCrownJewel) ||
		n.Properties[ontology.PropCrownJewelBasis] != "inferred:pii" {
		t.Errorf("PII-named DB should be inferred a crown jewel: %+v", n.Properties)
	}
	if byID["Bucket:public-assets"].Bool(ontology.PropCrownJewel) {
		t.Error("a benign bucket must not be inferred a crown jewel")
	}
	if byID["Database:already"].Bool(ontology.PropCrownJewel) {
		t.Error("an explicit crown_jewel=false tag must not be overridden")
	}
	if byID["Container:payments"].Bool(ontology.PropCrownJewel) {
		t.Error("only data stores are inferred, not containers")
	}
}

// imageMatch must grade the container→image join by how precisely the ref pins
// the image: a digest is an exact identity, a tag is strong, a bare name is a
// weak correlation an analyst should distrust.
func TestImageMatchConfidence(t *testing.T) {
	cases := []struct {
		ref        string
		wantMethod string
		wantConf   float64
	}{
		{"nginx@sha256:" + strings.Repeat("a", 64), "digest", 1.0},
		{"registry.example.com/payments-api:1.4.2", "tag", 0.85},
		{"payments-api", "name", 0.6},
		{"docker.io/library/nginx", "name", 0.6},
	}
	for _, tc := range cases {
		_, method, conf := imageMatch(tc.ref)
		if method != tc.wantMethod || conf != tc.wantConf {
			t.Errorf("imageMatch(%q) = (%q, %v), want (%q, %v)", tc.ref, method, conf, tc.wantMethod, tc.wantConf)
		}
	}
}

// The inferred Image node and HOSTS edge must carry the resolution provenance so
// the API/UI can flag a heuristic join, and a weak join must weight lower than a
// strong one.
func TestInferHostsCarriesResolutionProvenance(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	n := New(managerFor(ctx, t, store))

	containerID := ontology.NewID(ontology.LabelContainer, "web")
	// Bare name → weak "name" join.
	_ = n.Handle(ctx, ontology.Event{Nodes: []ontology.Node{{
		ID:         containerID,
		Label:      ontology.LabelContainer,
		Name:       "web",
		Properties: map[string]any{ontology.PropImageRef: "internal-web"},
	}}})

	snap, _ := store.Snapshot(ctx)
	var img *ontology.Node
	for i := range snap.Nodes {
		if snap.Nodes[i].Label == ontology.LabelImage {
			img = &snap.Nodes[i]
		}
	}
	if img == nil {
		t.Fatal("expected an inferred Image node")
	}
	if got := img.Properties[ontology.PropResolutionMethod]; got != "name" {
		t.Errorf("image resolution_method = %v, want name", got)
	}
	if got, _ := img.Properties[ontology.PropResolutionConfidence].(float64); got != 0.6 {
		t.Errorf("image resolution_confidence = %v, want 0.6", got)
	}
	if got := img.Properties[ontology.PropResolutionAlias]; got != "internal-web" {
		t.Errorf("image resolution_alias = %v, want internal-web", got)
	}
	for _, e := range snap.Edges {
		if e.Type == ontology.EdgeHosts {
			// 0.6 + 0.35*0.6 = 0.81
			if e.ExploitProbability >= 0.95 {
				t.Errorf("weak join HOSTS probability = %v, want < 0.95", e.ExploitProbability)
			}
		}
	}
}

func TestClassifyCrownJewels(t *testing.T) {
	ev := ontology.Event{Nodes: []ontology.Node{
		{ID: "b1", Label: ontology.LabelBucket, Name: "exports", Properties: map[string]any{ontology.PropClassification: "PII"}},
		{ID: "b2", Label: ontology.LabelBucket, Name: "logs", Properties: map[string]any{ontology.PropClassification: "internal"}},
		{ID: "b3", Label: ontology.LabelBucket, Name: "tagged", Properties: map[string]any{ontology.PropClassification: "pci", ontology.PropCrownJewel: true}},
		{ID: "b4", Label: ontology.LabelDatabase, Name: "macie-db", Properties: map[string]any{ontology.PropClassification: "phi", ontology.PropCrownJewelBasis: "classified:macie:phi"}},
	}}
	out := classifyCrownJewels(ev)
	get := func(id string) ontology.Node {
		for _, n := range out.Nodes {
			if n.ID == id {
				return n
			}
		}
		return ontology.Node{}
	}

	// PII (case-insensitive) → crown jewel with basis classified:pii.
	if get("b1").Properties[ontology.PropCrownJewel] != true || get("b1").Properties[ontology.PropCrownJewelBasis] != "classified:pii" {
		t.Errorf("b1 = %+v, want crown jewel classified:pii", get("b1").Properties)
	}
	// A non-sensitive classification is not a jewel.
	if _, ok := get("b2").Properties[ontology.PropCrownJewel]; ok {
		t.Error("non-sensitive classification (internal) must not become a crown jewel")
	}
	// An explicit owner tag is never overwritten by a classification basis.
	if get("b3").Properties[ontology.PropCrownJewelBasis] == "classified:pci" {
		t.Error("explicit crown_jewel tag should not be overwritten")
	}
	// A richer basis already set by the source is preserved.
	if get("b4").Properties[ontology.PropCrownJewel] != true || get("b4").Properties[ontology.PropCrownJewelBasis] != "classified:macie:phi" {
		t.Errorf("b4 should be a jewel keeping its richer basis, got %+v", get("b4").Properties)
	}
}

// TestScrubSensitive checks the C5 data-hygiene pass: a secret captured in a
// finding's property value is redacted (and the node stamped), while identifiers
// the graph joins on are left exactly as they were.
func TestScrubSensitive(t *testing.T) {
	ev := ontology.Event{
		Nodes: []ontology.Node{
			{ID: "w1", Label: ontology.LabelWeakness, Name: "hardcoded-credential",
				Properties: map[string]any{
					"message": "hardcoded AKIAIOSFODNN7EXAMPLE in src/config.py:7",
					"sha":     "deadbeefcafebabe1234567890abcdef12345678",
				}},
			{ID: "img", Label: ontology.LabelImage, Name: "acme/payments-api:1.4.2",
				Properties: map[string]any{"digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}},
		},
	}

	out := scrubSensitive(ev)
	w1 := out.Nodes[0].Properties
	if msg, _ := w1["message"].(string); strings.Contains(msg, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("secret survived scrubbing: %q", msg)
	}
	if msg, _ := w1["message"].(string); !strings.Contains(msg, "src/config.py:7") {
		t.Errorf("finding context lost: %q", msg)
	}
	if w1[ontology.PropSecretsScrubbed] != true {
		t.Error("scrubbed node should be stamped secrets_scrubbed")
	}
	// A git SHA must NOT look like a secret (it's a correlation key).
	if w1["sha"] != "deadbeefcafebabe1234567890abcdef12345678" {
		t.Errorf("commit sha was mangled: %v", w1["sha"])
	}
	// An image digest must survive untouched, and a clean node is not stamped.
	img := out.Nodes[1].Properties
	if img["digest"] != "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" {
		t.Errorf("image digest was mangled: %v", img["digest"])
	}
	if _, stamped := img[ontology.PropSecretsScrubbed]; stamped {
		t.Error("a node with no secret should not be stamped")
	}
	// Nor one behind an image named like a secret.
	pod := scrubSensitive(inferImageHosts(ontology.Event{Nodes: []ontology.Node{{ID: "pod", Label: ontology.LabelContainer,
		Properties: map[string]any{ontology.PropImageRefs: "acme/rotate-secret:1.4@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}}}}))
	for _, n := range pod.Nodes {
		if _, stamped := n.Properties[ontology.PropSecretsScrubbed]; stamped {
			t.Errorf("the reference of an image was taken for a secret: %s %v", n.Label, n.Properties)
		}
	}
}

// A raw event may put the environment of a workload into a list, or its settings into an
// object. What stood in either was stored as it came.
func TestScrubLooksInsideListsAndObjects(t *testing.T) {
	const secret = "hunter2hunter2"
	node := scrubSensitive(ontology.Event{Nodes: []ontology.Node{{ID: "c", Label: ontology.LabelContainer, Name: "web",
		Properties: map[string]any{
			"env": []any{"DB_HOST=db", "DB_PASSWORD=" + secret,
				map[string]any{"name": "API_TOKEN", "value": secret}, map[string]any{"name": "LOG_LEVEL", "value": "information"}},
			"settings":            map[string]any{"db": map[string]any{"password": secret + " and a second word", "port": 5432.0, "secret": "arn:aws:secretsmanager:eu-north-1:123456789012:secret:prod/db"}},
			ontology.PropImageRef: "rotate-secret:2024.11.03",
			ontology.PropARN:      "arn:aws:secretsmanager:eu-north-1:123456789012:secret:a=b,c",
		}}}}).Nodes[0]

	want := map[string]any{
		"env": []any{"DB_HOST=db", "DB_PASSWORD=***redacted:secret***",
			map[string]any{"name": "API_TOKEN", "value": "***redacted:secret***"}, map[string]any{"name": "LOG_LEVEL", "value": "information"}},
		"settings":                   map[string]any{"db": map[string]any{"password": "***redacted:secret***", "port": 5432.0, "secret": "arn:aws:secretsmanager:eu-north-1:123456789012:secret:prod/db"}},
		ontology.PropImageRef:        "rotate-secret:2024.11.03",
		ontology.PropARN:             "arn:aws:secretsmanager:eu-north-1:123456789012:secret:a=b,c",
		ontology.PropSecretsScrubbed: true,
	}
	if !reflect.DeepEqual(node.Properties, want) {
		t.Errorf("stored %v\nwant   %v", node.Properties, want)
	}

	clean := ontology.Event{Nodes: []ontology.Node{{ID: "c", Properties: map[string]any{"ports": []any{80.0, "443"}, "labels": map[string]any{"app": "web"}}}}}
	if n := scrubSensitive(clean).Nodes[0]; n.Properties[ontology.PropSecretsScrubbed] != nil {
		t.Errorf("a list and an object without a secret were stamped: %v", n.Properties)
	}
}

// Pods share images, a pod may name one image twice, and an export may hold the join already.
func TestEachImageAndEachJoinIsThereOnce(t *testing.T) {
	pod := func(id, refs string) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelContainer, Name: id, Properties: map[string]any{ontology.PropImageRefs: refs}}
	}
	ev := ontology.Event{Nodes: []ontology.Node{pod("a", "acme/web:1"), pod("b", "acme/web:1,acme/web:1")}}
	for _, pass := range []string{"first", "second"} {
		ev = inferImageHosts(ev)
		if len(ev.Nodes) != 3 || len(ev.Edges) != 2 {
			t.Errorf("%s pass: %d nodes and %d edges, want the two pods, one image and an edge from each pod:\n%+v", pass, len(ev.Nodes), len(ev.Edges), ev)
		}
	}
}

// A classifier takes back what it said itself, of what runs or in the same pull request: another
// pull request's report does not, and neither does a word that says nothing, or a source that speaks
// for another one.
func TestWhoTakesAClassificationBack(t *testing.T) {
	const by = "claim:crown_jewel:classified:macie"
	bucket := func(props map[string]any) ontology.Node {
		return ontology.Node{ID: "bucket:x", Label: ontology.LabelBucket, Name: "x", Properties: props}
	}
	class := func(kind string) map[string]any {
		return map[string]any{ontology.PropClassification: kind, ontology.PropCrownJewelBasis: "classified:macie:" + kind}
	}
	inPR := func(number int, props map[string]any) map[string]any {
		return graph.MergeProps(props, map[string]any{ontology.PropRepoSlug: "acme/infra", ontology.PropPRNumber: number, ontology.PropCommitSHA: "c0ffee"})
	}
	for _, tc := range []struct {
		name  string
		first map[string]any
		then  map[string]any
		jewel bool
	}{
		{"it says that the data is public", class("pii"), class("public"), false},
		{"it says that the data is internal", class("pii"), class("Internal"), false},
		{"a word that nobody knows", class("pii"), class("policy"), true},
		{"a pull request says so", class("pii"), inPR(4, class("public")), true},
		{"somebody answers in its place", class("pii"), map[string]any{by: false}, true},
		{"the pull request that brought it says so", inPR(4, class("pii")), inPR(4, class("public")), false},
		{"another pull request says so", inPR(4, class("pii")), inPR(5, class("public")), true},
	} {
		ctx, store := context.Background(), memory.New()
		m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
		if err != nil {
			t.Fatal(err)
		}
		n := New(m)
		for i, props := range []map[string]any{tc.first, tc.then} {
			if err := n.Handle(ctx, ontology.Event{Source: "dataclass", Received: time.Now().Add(time.Duration(i-5) * time.Minute),
				Nodes: []ontology.Node{bucket(props)}}); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := snap.Nodes[0].Bool(ontology.PropCrownJewel); got != tc.jewel {
			t.Errorf("%s: a crown jewel = %v, want %v", tc.name, got, tc.jewel)
		}
	}
	if ev := classifyCrownJewels(ontology.Event{Nodes: []ontology.Node{bucket(class("policy"))}}); ev.Nodes[0].Bool(ontology.PropCrownJewel) {
		t.Error("a word that nobody knows makes a crown jewel")
	}
	// What the graph keeps for itself comes from nobody else.
	ev := dropInternal(ontology.Event{Nodes: []ontology.Node{bucket(map[string]any{
		by: false, "proposed:internet_exposed:k8s#1": nil, "proposed_internet_exposed": false, "proposed_by": "me", "claimed": true})}})
	if left := ev.Nodes[0].Properties; len(left) != 2 || left["proposed_by"] != "me" || left["claimed"] != true {
		t.Errorf("left of what was sent: %v", left)
	}
}

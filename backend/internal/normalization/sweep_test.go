package normalization

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func imageScan(ref, lib string, taken time.Time, props map[string]any) ontology.Event {
	img := ontology.NewID(ontology.LabelImage, ref)
	libID := ontology.NewID(ontology.LabelLibrary, lib)
	return ontology.Event{Source: "trivy", ObservedAt: taken,
		Snapshot: &ontology.Snapshot{Scope: ontology.ImageScopePrefix + ref, Taken: taken},
		Nodes: []ontology.Node{{ID: img, Label: ontology.LabelImage, Name: ref, Properties: props},
			{ID: libID, Label: ontology.LabelLibrary, Name: lib}},
		Edges: []ontology.Edge{{Type: ontology.EdgeDependsOn, From: img, To: libID, ExploitProbability: 0.9}}}
}

func hasLib(t *testing.T, store *memory.Store, lib string) bool {
	t.Helper()
	snap, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, ok := snap.NodeByID()[ontology.NewID(ontology.LabelLibrary, lib)]
	return ok
}

// partial makes a scan one that did not get to the end.
func partial(ev ontology.Event) ontology.Event {
	ev.Received, ev.PartialOf, ev.Snapshot = ev.Snapshot.Taken, ev.Snapshot.Scope, nil
	return ev
}

// Two scans of one image under two registry spellings are one scope: the image's id is
// normalized, and so is the scope, in Handle and in Sweep alike. Otherwise the second
// scan could never retract what the first one said, whether that was all of it or a part.
func TestAnImageScopeIsTheImageWhateverTheRegistrySpelling(t *testing.T) {
	ctx := context.Background()
	t0, t1 := time.Now().Add(-time.Hour), time.Now()
	whole := imageScan("docker.io/library/app:1.0", "log4j@2.14", t0, nil)
	for name, first := range map[string]ontology.Event{"a whole scan": whole, "a part of one": partial(whole)} {
		store := memory.New()
		n := New(managerFor(ctx, t, store))
		if err := n.Handle(ctx, first); err != nil {
			t.Fatal(err)
		}
		if err := n.Handle(ctx, imageScan("app:1.0", "log4j@2.17", t1, nil)); err != nil {
			t.Fatal(err)
		}
		// The broker hands Sweep the scope as the event carried it, before normalization.
		if err := n.Sweep(ctx, "default", "trivy", "image:app:1.0", t1); err != nil {
			t.Fatal(err)
		}
		if hasLib(t, store, "log4j@2.14") || !hasLib(t, store, "log4j@2.17") {
			t.Errorf("%s: the rescan under another registry spelling did not retract the old library", name)
		}
	}
}

// Two registries can hold two images under one name and tag, one per environment for
// instance. They share a node, but a scan of one does not know what the other holds, and
// takes nothing of it away.
func TestAScanLeavesWhatAnotherRegistrysImageHas(t *testing.T) {
	const prod, dev = "222222222222.dkr.ecr.eu-west-1.amazonaws.com/web:latest", "111111111111.dkr.ecr.eu-west-1.amazonaws.com/web:latest"
	ctx, store := context.Background(), memory.New()
	n := New(managerFor(ctx, t, store))
	start := time.Now().Add(-time.Hour)
	scan := func(ref, lib string, after time.Duration) {
		t.Helper()
		if err := n.Handle(ctx, imageScan(ref, lib, start.Add(after), nil)); err != nil {
			t.Fatal(err)
		}
		if err := n.Sweep(ctx, "default", "trivy", ontology.ImageScopePrefix+ref, start.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	scan(prod, "log4j@2.14", 1*time.Minute)
	scan(dev, "log4j@2.17", 2*time.Minute)
	if !hasLib(t, store, "log4j@2.14") {
		t.Fatal("the scan of dev's image took away what the scan of prod's had found")
	}
	scan(prod, "log4j@2.17", 3*time.Minute)
	if hasLib(t, store, "log4j@2.14") || !hasLib(t, store, "log4j@2.17") {
		t.Fatal("prod's next scan did not retract the library its image no longer has")
	}
}

// Up to 1.44.1 the registry was no part of a scan's scope. The first scan after the upgrade
// takes away what was recorded that way and is no longer there: nothing else would.
func TestAScanRetractsWhatWasRecordedWithoutTheRegistry(t *testing.T) {
	const original, copied = "ghcr.io/acme/app", "proxy.corp/ghcr.io/acme/app"
	for _, tc := range []struct{ name, recorded, scanned, scope string }{
		{"by a registry's name", "image:web:1.4", "ghcr.io/web:1.4", "image:ghcr.io/web:1.4"},
		{"without a tag", "image:nginx", "nginx", "image:docker.io/library/nginx:latest"},
		{"by tag and digest", "image:acme/app:1.4@sha256:ab", original + ":1.4@sha256:ab", "image:ghcr.io/acme/app@sha256:ab"},
		// The former scope of a copy is the one the original has now, and stays.
		{"a copy under the original's name", "", copied + ":1.4", "image:proxy.corp/ghcr.io/acme/app:1.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, store := context.Background(), memory.New()
			t0, t1 := time.Now().Add(-time.Hour), time.Now()
			if tc.recorded == "" {
				tc.recorded = ImageScope(original + ":1.4")
			}
			old := imageScan("app", "log4j@2.14", t0, nil)
			old.Snapshot.Scope = tc.recorded
			if err := graph.ApplyEvent(ctx, store, old); err != nil {
				t.Fatal(err)
			}
			if got := CanonicalScope(ontology.ImageScopePrefix + tc.scanned); got != tc.scope {
				t.Errorf("scope %q, want %q", got, tc.scope)
			}
			if err := New(managerFor(ctx, t, store)).Sweep(ctx, "default", "trivy", ontology.ImageScopePrefix+tc.scanned, t1); err != nil {
				t.Fatal(err)
			}
			if kept, want := hasLib(t, store, "log4j@2.14"), tc.scanned == copied+":1.4"; kept != want {
				t.Errorf("the library recorded under %s stayed = %v, want %v", tc.recorded, kept, want)
			}
		})
	}
}

// A pull request's event is recorded as a partial observation, however it reached the
// bus with a declaration: the webhook refuses to declare one complete, and a declaration
// that got through is dropped by the rule the broker schedules sweeps by as well. What it
// brought stays until staleness pruning, and the next complete scan of the running image
// does not take it for its own.
func TestAPullRequestsEventIsAPartialObservation(t *testing.T) {
	ctx := context.Background()
	t0, t1, t2 := time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), time.Now()
	declared := imageScan("app:1.0", "log4j@2.17", t1, map[string]any{ontology.PropRepoSlug: "acme/app", ontology.PropCommitSHA: "abc"})
	for name, pr := range map[string]ontology.Event{"declared complete": declared, "declared a part": partial(declared)} {
		store := memory.New()
		n := New(managerFor(ctx, t, store))
		if err := n.Handle(ctx, imageScan("app:1.0", "log4j@2.14", t0, nil)); err != nil {
			t.Fatal(err)
		}
		if pr.CompleteSnapshot() != nil || pr.PartialScope() != "" {
			t.Errorf("%s: a pull request's event passes for a description of what runs", name)
		}
		if err := n.Handle(ctx, pr); err != nil {
			t.Fatal(err)
		}
		if err := n.Handle(ctx, imageScan("app:1.0", "log4j@2.14", t2, nil)); err != nil {
			t.Fatal(err)
		}
		if err := n.Sweep(ctx, "default", "trivy", "image:app:1.0", t2); err != nil {
			t.Fatal(err)
		}
		if !hasLib(t, store, "log4j@2.17") {
			t.Errorf("%s: the pull request's library was recorded under the image's scope and retracted by its next scan", name)
		}
	}
}

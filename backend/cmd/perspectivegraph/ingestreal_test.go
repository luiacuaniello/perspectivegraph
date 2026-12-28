package main

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/trivy"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The topology the command models meets the image Trivy scanned, whatever its reference
// leaves out or adds: the engine keys an image without its registry, and with its tag.
func TestIngestRealPutsTheScannedImageOnAPath(t *testing.T) {
	for _, image := range []string{"acme/web:1.4", "ghcr.io/acme/web:1.4", "ghcr.io/acme/web"} {
		ctx, store := context.Background(), memory.New()
		manager, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(ingestion.NewServer(applier{normalization.New(manager)}, trivy.New()).Handler())
		err = runIngestReal([]string{"-ingest", srv.URL, "-token", "", "-report", report(t, `{"ArtifactName":"`+image+`","ArtifactType":"container_image",
			"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j-core","InstalledVersion":"2.14.1","Severity":"CRITICAL"}]}]}`)})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if paths := analyzer.FindCriticalPaths(snap); len(paths) != 1 {
			t.Errorf("%s: %d paths, want the one through the scanned image", image, len(paths))
		}
	}
}

// applier is a bus that hands each event to the engine at once.
type applier struct{ n *normalization.Normalizer }

func (a applier) Publish(ctx context.Context, ev ontology.Event) error { return a.n.Handle(ctx, ev) }

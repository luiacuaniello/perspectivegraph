package main

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The window the operator sets (FALCO_ALERT_WINDOW) is the one the graph is read with.
func TestTheAlertWindowIsTheOneConfigured(t *testing.T) {
	defer graph.SetAlertWindow(graph.DefaultAlertWindow)
	mgr, err := graph.NewManager(context.Background(), func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	newAnalyzer(config.Config{AlertWindow: 90 * time.Minute}, mgr, nil, notify.Noop{}, nil, nil, nil)

	fired := time.Now().UTC().Truncate(time.Second)
	pod := ontology.Node{ID: "pod", Label: ontology.LabelContainer, Properties: map[string]any{
		ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: fired.Format(time.RFC3339)}}
	if got, want := graph.NextAlertEnd([]ontology.Node{pod}), fired.Add(90*time.Minute); !got.Equal(want) {
		t.Errorf("an alert of now counts until %v, want %v", got, want)
	}
}

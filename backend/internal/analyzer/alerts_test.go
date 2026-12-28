package analyzer

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// sharedMemory is the in-memory store with a version of its own, as a database keeps one, and
// with the reads of what changed that sharedVersionStore hides.
type sharedMemory struct {
	*memory.Store
	version int64
}

func (s *sharedMemory) GraphVersion(context.Context) (int64, error) { return s.version, nil }

// Nobody writes that an alert is over: the time passes. The route goes back to its own
// priority then, though the graph was not written, on every replica at the fingerprint the
// dashboard polls - and once, not at every tick from then on.
func TestAnAlertStopsRaisingItsRouteWithTime(t *testing.T) {
	for name, incremental := range map[string]bool{"full reads": false, "incremental reads": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				shared := &sharedMemory{Store: memory.New(), version: 7}
				mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return shared, nil })
				if err != nil {
					t.Fatal(err)
				}
				store, err := mgr.For(ctx, graph.DefaultTenant)
				if err != nil {
					t.Fatal(err)
				}
				seedOnePath(t, store)
				svc := NewService(mgr, time.Minute, nil).WithIncremental(incremental)
				pass := func() (AttackPath, Status) {
					t.Helper()
					svc.runTenant(ctx, graph.DefaultTenant)
					paths := svc.Latest(graph.DefaultTenant)
					if len(paths) != 1 {
						t.Fatalf("%d paths, want the seeded one", len(paths))
					}
					return paths[0], svc.Status(graph.DefaultTenant)
				}
				quiet, before := pass()

				fired := time.Now().Add(-time.Hour).UTC()
				if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "falco", Nodes: []ontology.Node{{ID: quiet.Source().ID,
					Label: quiet.Source().Label, Properties: map[string]any{ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: fired.Format(time.RFC3339)}}}}); err != nil {
					t.Fatal(err)
				}
				shared.version++
				live, _ := pass()
				if !live.RuntimeConfirmed || live.PriorityLabel != "P1" || !strings.Contains(live.PriorityReason, fired.Format("(2006-01-02 15:04 UTC)")) {
					t.Fatalf("with an alert of an hour ago: confirmed %v, %s, %q", live.RuntimeConfirmed, live.PriorityLabel, live.PriorityReason)
				}
				// Another asset is written, so an incremental read no longer brings this one.
				time.Sleep(time.Minute)
				if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "k8s", Nodes: []ontology.Node{{ID: "other", Label: ontology.LabelContainer, Name: "other"}}}); err != nil {
					t.Fatal(err)
				}
				shared.version++
				_, during := pass()

				time.Sleep(23*time.Hour - time.Minute - time.Second)
				if p, st := pass(); !p.RuntimeConfirmed || st.Passes != during.Passes {
					t.Errorf("a second before it ends, 24 hours after it fired: confirmed %v, after %d passes, want %d", p.RuntimeConfirmed, st.Passes, during.Passes)
				}
				time.Sleep(time.Second)
				over, after := pass()
				if over.RuntimeConfirmed || over.Priority != quiet.Priority || over.PriorityReason != quiet.PriorityReason {
					t.Errorf("when it ends: confirmed %v at %.1f (%s), want %.1f as before the alert", over.RuntimeConfirmed, over.Priority, over.PriorityReason, quiet.Priority)
				}
				if after.Fingerprint == during.Fingerprint || during.Fingerprint == before.Fingerprint {
					t.Errorf("fingerprints %q, %q, %q: want it to move when the alert comes and when it ends", before.Fingerprint, during.Fingerprint, after.Fingerprint)
				}
				if _, st := pass(); st.Passes != after.Passes {
					t.Errorf("the graph is analysed again at the next tick: %d passes, want %d", st.Passes, after.Passes)
				}
			})
		})
	}
}

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A bus configured twice - a NATS server to use, and one to run inside the process - is a
// guess either way, and the wrong guess is silent: the events go to a bus other than the
// one the operator watches. Startup refuses it, before anything is opened.
func TestABusConfiguredTwiceRefusesToStart(t *testing.T) {
	_, err := checkStartup(config.Config{GraphStore: graphStoreAuto, NATSURL: "nats://bus.internal:4222", NATSEmbeddedDir: "/var/lib/perspectivegraph/nats"})
	if err == nil || !strings.Contains(err.Error(), "NATS_URL and NATS_EMBEDDED_DIR are both set") {
		t.Fatalf("checkStartup with both set = %v, want the refusal naming both", err)
	}
	for _, cfg := range []config.Config{
		{GraphStore: graphStoreAuto, NATSURL: "nats://bus.internal:4222"},
		{GraphStore: graphStoreAuto, NATSEmbeddedDir: "/var/lib/perspectivegraph/nats"},
	} {
		if _, err := checkStartup(cfg); err != nil {
			t.Errorf("checkStartup(%+v) = %v, want one bus accepted", cfg, err)
		}
	}
}

// NATS_EMBEDDED_DIR is all a single node needs: no NATS server, no address, and the
// transport settings of one are not in the way.
func TestOpenBusRunsTheBusInsideTheProcessWhenToldWhere(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bus, err := openBus(ctx, config.Config{
		NATSEmbeddedDir: t.TempDir(),
		NATSStream:      "OPENBUS",
		NATSSubject:     "perspective.events.*",
		NATSUser:        "perspectivegraph",
		NATSTLSCAFile:   "/nonexistent/ca.pem",
	}, func(err error) { t.Errorf("the bus was lost: %v", err) })
	if err != nil {
		t.Fatalf("openBus: %v", err)
	}
	defer bus.Close()
	if err := bus.Publish(ctx, ontology.Event{Source: "trivy"}); err != nil {
		t.Fatalf("publish on the embedded bus: %v", err)
	}
}

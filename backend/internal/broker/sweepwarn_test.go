package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

// A snapshot record the sweep cannot read retracts nothing - keeping is the safe side -
// but it is named in a warning: what the snapshot omitted stays in the graph until the
// next snapshot of its scope, and the operator is told why. It used to be skipped without
// a word. A readable record of the same batch is still swept.
func TestAnUnreadableSnapshotRecordIsNamedAndTheOthersStillSwept(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b := embedded(t, ctx, t.TempDir(), Options{})
	t.Cleanup(b.Close)
	kv := b.batches()
	if kv == nil {
		t.Fatal("the embedded bus has no batch bucket")
	}

	var mu sync.Mutex
	var swept []string
	b.WithSweeper(func(_ context.Context, tenant, source, scope string, _ time.Time) error {
		mu.Lock()
		defer mu.Unlock()
		swept = append(swept, tenant+"/"+source+"/"+scope)
		return nil
	})

	const id = "0123456789abcdef0123456789abcdef"
	good, _ := json.Marshal(snapshotRecord{Tenant: "acme", Source: "k8s", Scope: "cluster:prod", Taken: time.Now().UTC()})
	for key, value := range map[string]string{
		id + ".total":          "1|acme", // a batch of one message ...
		id + ".m1":             "1",      // ... and that message applied
		"snap." + id + ".aaaa": "{not json",
		"snap." + id + ".bbbb": string(good),
	} {
		if _, err := kv.Put(ctx, key, []byte(value)); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
	}

	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h := nats.Header{}
	h.Set(hdrBatch, id)
	h.Set(hdrSnapshot, "1")
	b.maybeSweep(ctx, h)

	mu.Lock()
	defer mu.Unlock()
	if len(swept) != 1 || swept[0] != "acme/k8s/cluster:prod" {
		t.Errorf("swept %v, want the readable record only", swept)
	}
	if out := logged.String(); !strings.Contains(out, "unreadable") || !strings.Contains(out, "snap."+id+".aaaa") {
		t.Errorf("the unreadable record was not named in a warning; logged:\n%s", out)
	}
}

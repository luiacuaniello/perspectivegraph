package audit

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/reqid"
)

// kept is a Recorder that keeps what it is given, with the request id it came with.
type kept struct {
	mu   sync.Mutex
	recs []keptRecord
}

type keptRecord struct {
	action, subject, tenant, requestID string
	fields                             map[string]any
}

func (k *kept) Record(ctx context.Context, action, subject, _, tenant string, fields map[string]any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.recs = append(k.recs, keptRecord{action: action, subject: subject, tenant: tenant, requestID: reqid.FromContext(ctx), fields: fields})
}

func (k *kept) all() []keptRecord {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]keptRecord(nil), k.recs...)
}

// folding returns a Reads over a kept recorder whose clock the test moves, and whose window
// - an hour - never ends on its own during a test: the test ends it with flush.
func folding(t *testing.T) (*Reads, *kept, *time.Time) {
	t.Helper()
	next := &kept{}
	r := NewReads(next, time.Hour, "view.attack_paths", "api")
	clock := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return clock }
	t.Cleanup(func() { _ = r.Close() })
	return r, next, &clock
}

// The first read is recorded as it happens, with the request it came from; the same read
// made again is counted, and at the window's end the repeats are one record saying how many
// and when.
func TestARepeatedReadIsOneRecordAWindow(t *testing.T) {
	r, next, clock := folding(t)
	paths := map[string]any{"count": 2, "paths": []string{"p1", "p2"}}
	r.Record(reqid.NewContext(context.Background(), "req-1"), "view.attack_paths", "alice", "viewer", "acme", paths)
	if got := next.all(); len(got) != 1 || got[0].requestID != "req-1" || got[0].fields["count"] != 2 {
		t.Fatalf("the first read: %+v, want it recorded at once with its request", got)
	}
	first := clock.Add(5 * time.Second)
	for i := 1; i <= 11; i++ {
		*clock = clock.Add(5 * time.Second)
		r.Record(reqid.NewContext(context.Background(), fmt.Sprintf("req-%d", i+1)), "view.attack_paths", "alice", "viewer", "acme",
			map[string]any{"count": 2, "paths": []string{"p1", "p2"}})
	}
	if got := next.all(); len(got) != 1 {
		t.Fatalf("%d records before the window ended, want the first alone", len(got))
	}

	r.flush(false)
	got := next.all()
	if len(got) != 2 {
		t.Fatalf("%d records after the window, want the first and one for its repeats", len(got))
	}
	rep := got[1]
	if rep.action != "view.attack_paths" || rep.subject != "alice" || rep.tenant != "acme" || rep.requestID != "" {
		t.Fatalf("the repeats were recorded as %+v", rep)
	}
	if rep.fields["repeats"] != 11 || rep.fields["count"] != 2 ||
		rep.fields["first"] != first.Format(time.RFC3339Nano) || rep.fields["last"] != clock.Format(time.RFC3339Nano) {
		t.Fatalf("the repeats' fields: %v", rep.fields)
	}
	if _, ok := paths["repeats"]; ok {
		t.Fatal("the caller's fields were written to")
	}

	// A read is not forgotten before a whole window without it: a flush that comes ten
	// seconds after the last repeat writes nothing, and the next read still counts as one.
	*clock = clock.Add(10 * time.Second)
	r.flush(false)
	r.Record(context.Background(), "view.attack_paths", "alice", "viewer", "acme", map[string]any{"count": 2, "paths": []string{"p1", "p2"}})
	if got := next.all(); len(got) != 2 {
		t.Fatalf("%d records, want a read made within the window counted, not recorded", len(got))
	}
	r.flush(false)
	if got := next.all(); len(got) != 3 || got[2].fields["repeats"] != 1 {
		t.Fatalf("the next window's repeats: %+v", got[2:])
	}

	// A window with no repeat writes nothing, and the read is forgotten: the next one is
	// recorded at once again.
	*clock = clock.Add(time.Hour)
	r.flush(false)
	if got := next.all(); len(got) != 3 {
		t.Fatalf("a quiet window wrote %d records", len(got)-3)
	}
	r.Record(context.Background(), "view.attack_paths", "alice", "viewer", "acme", map[string]any{"count": 2, "paths": []string{"p1", "p2"}})
	if got := next.all(); len(got) != 4 {
		t.Fatal("a read not made for a window was not recorded at once")
	}
}

// What makes two reads the same is everything they record: a view that showed other paths,
// another principal, another tenant or another action is another read, recorded at once.
func TestAReadWithAnythingDifferentIsRecordedAtOnce(t *testing.T) {
	r, next, _ := folding(t)
	read := func(action, subject, tenant string, paths ...string) {
		r.Record(context.Background(), action, subject, "viewer", tenant, map[string]any{"paths": paths})
	}
	read("view.attack_paths", "alice", "acme", "p1")
	read("view.attack_paths", "alice", "acme", "p2")
	read("view.attack_paths", "bob", "acme", "p1")
	read("view.attack_paths", "alice", "globex", "p1")
	read("api", "alice", "acme", "p1")
	if got := next.all(); len(got) != 5 {
		t.Fatalf("%d of 5 different reads recorded at once", len(got))
	}
}

// Only the actions given are folded: a write, an export, a credential turned away is one record
// per event.
func TestOnlyTheReadsAreFolded(t *testing.T) {
	r, next, _ := folding(t)
	for i := 0; i < 3; i++ {
		r.Record(context.Background(), "export.oscal", "alice", "admin", "acme", map[string]any{"paths": 9})
		r.Record(context.Background(), "auth.deny", "unknown", "", "", map[string]any{"remote": "203.0.113.9"})
	}
	if got := next.all(); len(got) != 6 {
		t.Fatalf("%d of 6 records went through", len(got))
	}
}

// A write refused for the caller's role is folded like a read: a script that goes on asking
// would otherwise add a record each time, as fast as the rate limit lets it. Another path, or
// another caller, is another refusal.
func TestTheSameRefusedWriteIsOneRecordAWindow(t *testing.T) {
	r, next, _ := folding(t)
	refused := func(subject, path string) {
		r.Record(context.Background(), "auth.deny", subject, "viewer", "acme",
			map[string]any{"reason": "write_forbidden", "method": "POST", "path": path, "remote": "203.0.113.9"})
	}
	for i := 0; i < 5; i++ {
		refused("token:ab12", "/suppressions")
	}
	refused("token:ab12", "/tickets")
	refused("token:cd34", "/suppressions")
	if got := next.all(); len(got) != 3 {
		t.Fatalf("%d records, want one for each of the 3 refusals that differ", len(got))
	}
	r.flush(false)
	got := next.all()
	if len(got) != 4 || got[3].action != "auth.deny" || got[3].fields["repeats"] != 4 || got[3].fields["path"] != "/suppressions" {
		t.Fatalf("after the window %+v, want one more record that counts the 4 repeats", got[3:])
	}
}

// Closing writes the repeats not yet written - a shutdown does not lose them - and after it
// every read goes straight through.
func TestClosingWritesTheRepeatsLeft(t *testing.T) {
	r, next, _ := folding(t)
	for i := 0; i < 3; i++ {
		r.Record(context.Background(), "api", "alice", "admin", "acme", map[string]any{"path": "/graphql"})
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	got := next.all()
	if len(got) != 2 || got[1].fields["repeats"] != 2 {
		t.Fatalf("closing wrote %+v, want the first read and its 2 repeats", got)
	}
	r.Record(context.Background(), "api", "alice", "admin", "acme", map[string]any{"path": "/graphql"})
	if got := next.all(); len(got) != 3 {
		t.Fatal("a read after Close was not recorded")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("a second close: %v", err)
	}
}

// Folding follows a bounded number of kinds of read; past it, a new kind is recorded every
// time, as if nothing were folded. Memory stays bounded, and nothing is lost.
func TestPastTheBoundEveryReadIsRecorded(t *testing.T) {
	r, next, _ := folding(t)
	for i := 0; i < maxReadKinds; i++ {
		r.Record(context.Background(), "api", "alice", "admin", "acme", map[string]any{"path": fmt.Sprintf("/x/%d", i)})
	}
	for i := 0; i < 3; i++ {
		r.Record(context.Background(), "api", "alice", "admin", "acme", map[string]any{"path": "/one/too/many"})
	}
	if got := len(next.all()); got != maxReadKinds+3 {
		t.Fatalf("%d records, want each kind's first and every read of the one past the bound", got)
	}
}

// A window of zero folds nothing.
func TestAZeroWindowFoldsNothing(t *testing.T) {
	next := &kept{}
	r := NewReads(next, 0, "api")
	for i := 0; i < 3; i++ {
		r.Record(context.Background(), "api", "alice", "admin", "acme", nil)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(next.all()); got != 3 {
		t.Fatalf("%d of 3 reads recorded", got)
	}
}

package ticket

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCreateValidationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s, _ := New("", "")

	if _, err := s.Create(ctx, Ticket{Owner: "alice"}); !errors.Is(err, ErrMissingPathID) {
		t.Fatalf("want ErrMissingPathID, got %v", err)
	}
	if _, err := s.Create(ctx, Ticket{PathID: "ap-1"}); !errors.Is(err, ErrMissingOwner) {
		t.Fatalf("want ErrMissingOwner, got %v", err)
	}

	first, err := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "alice", Route: "a → b"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != StatusOpen || first.ID == "" || first.CreatedAt.IsZero() {
		t.Fatalf("unexpected ticket %+v", first)
	}
	// A second create for the same open path returns the same ticket (no fork).
	again, _ := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "bob"})
	if again.ID != first.ID || again.Owner != "alice" {
		t.Fatalf("create should be idempotent per open path; got %+v", again)
	}
	if got, ok, _ := s.OpenForPath(context.Background(), "default", "ap-1"); !ok || got.ID != first.ID {
		t.Fatalf("OpenForPath mismatch: %+v ok=%v", got, ok)
	}
}

func TestCloseReopensPath(t *testing.T) {
	ctx := context.Background()
	s, _ := New("", "")
	tk, _ := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "alice"})

	closed, err := s.Close(context.Background(), "default", tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != StatusClosed || closed.ClosedAt == nil {
		t.Fatalf("ticket should be closed, got %+v", closed)
	}
	if _, ok, _ := s.OpenForPath(context.Background(), "default", "ap-1"); ok {
		t.Error("no open ticket should remain after close")
	}
	// Path can be ticketed again once the prior one is closed.
	reopened, _ := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "carol"})
	if reopened.ID == tk.ID {
		t.Error("a new ticket should be created after the prior closed")
	}
	if _, err := s.Close(context.Background(), "default", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("closing a missing ticket should be ErrNotFound, got %v", err)
	}
}

func TestWebhookDispatchAndPersistence(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "nested", "tickets.json")
	s, err := New(path, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Dispatches() || !s.Persistent() {
		t.Fatal("store should be dispatching + persistent")
	}
	tk, _ := s.Create(context.Background(), Ticket{PathID: "ap-9", Owner: "secops", Tenant: "globex"})
	if atomic.LoadInt32(&hits) != 1 {
		t.Errorf("webhook should have been called once, got %d", hits)
	}

	// Reload from disk: the ticket survives a restart.
	s2, err := New(path, "")
	if err != nil {
		t.Fatal(err)
	}
	got, ok, _ := s2.OpenForPath(context.Background(), "globex", "ap-9")
	if !ok || got.ID != tk.ID || got.Owner != "secops" {
		t.Fatalf("ticket should survive reload; got %+v ok=%v", got, ok)
	}
}

// A ticket that cannot be written is not opened: not here, and not in the tracker. The tracker
// used to be told first, so that each new try left one more ticket there.
func TestATicketThatCannotBeSavedReachesNoTracker(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "stores")
	path := filepath.Join(dir, "tickets.json")
	s, err := New(path, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "alice"})
	if err != nil || hits.Load() != 1 {
		t.Fatalf("%v, and the tracker heard of %d tickets, want 1", err, hits.Load())
	}
	// A file where the directory was: nothing can be written there, by root either.
	if err := errors.Join(os.Rename(dir, dir+".away"), os.WriteFile(dir, nil, 0o600)); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if _, err := s.Create(ctx, Ticket{PathID: "ap-2", Owner: "bob"}); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("a ticket with nowhere to write it: %v, want an error that names %s", err, path)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("the tracker heard of %d tickets, want only the one that was saved", hits.Load())
	}
	if _, err := s.Close(ctx, "default", first.ID); err == nil {
		t.Error("closing a ticket with nowhere to write that: no error")
	}
	if list, _ := s.List(ctx, "default"); len(list) != 1 || list[0].Status != StatusOpen {
		t.Errorf("after the refusals the store holds %+v, want the first ticket, open", list)
	}
}

func TestNilStoreIsNoop(t *testing.T) {
	var s *Store
	if l, _ := s.List(context.Background(), "default"); l != nil || s.Persistent() || s.Dispatches() {
		t.Error("nil store should be empty/no-op")
	}
	if _, ok, _ := s.OpenForPath(context.Background(), "default", "ap-1"); ok {
		t.Error("nil store OpenForPath should be false")
	}
}

package main

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
)

// leaderSwitch is a leader election the test decides.
type leaderSwitch struct{ on atomic.Bool }

func (l *leaderSwitch) IsLeader(context.Context) bool { return l.on.Load() }

// With a window, the repeats of a read reach the log as one record - written before the
// log closes, so a shutdown keeps them. Without one, every read is a record.
func TestRepeatedReadsReachTheAuditLogFolded(t *testing.T) {
	for _, tc := range []struct {
		window time.Duration
		want   int
	}{{time.Hour, 2}, {0, 3}} {
		path := filepath.Join(t.TempDir(), "audit.log")
		var cl closers
		rec, err := openAuditLog(context.Background(), config.Config{AuditLogPath: path, AuditReadsWindow: tc.window},
			nil, cryptostore.Nop(), &leaderSwitch{}, &cl)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			rec.Record(context.Background(), "api", "token:abc123", "viewer", "acme", map[string]any{"path": "/graphql"})
		}
		cl.close()
		if n, err := audit.Verify(path); err != nil || n != tc.want {
			t.Errorf("window %s: %d records (%v), want %d", tc.window, n, err, tc.want)
		}
	}
}

// Retention is due once a day at a window of 90 days, and a process that lives for less than a
// day still prunes: the first time comes minutes after the start. A replica that is not the
// leader leaves the chains alone, and prunes minutes after it has become the leader.
func TestAuditRetentionPrunesSoonAfterAStartAndThenOnceADay(t *testing.T) {
	const window = 90 * 24 * time.Hour
	synctest.Test(t, func(t *testing.T) { // the clock is synctest's: no time passes here
		var (
			leader leaderSwitch
			prunes atomic.Int64
		)
		ctx, cancel := context.WithCancel(t.Context())
		go auditRetention(ctx, func(_ context.Context, cutoff time.Time) (int64, error) {
			prunes.Add(1)
			if want := time.Now().Add(-window); !cutoff.Equal(want) {
				t.Errorf("pruned before %s, want %s", cutoff, want)
			}
			return 0, nil
		}, window, &leader)
		after := func(d time.Duration, want int64, when string) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if got := prunes.Load(); got != want {
				t.Fatalf("%s: %d prune(s), want %d", when, got, want)
			}
		}
		after(20*time.Hour, 0, "20 hours as a follower")
		leader.on.Store(true)
		after(10*time.Minute, 1, "minutes after it leads")
		after(23*time.Hour, 1, "within the same day")
		after(2*time.Hour, 2, "a day later")
		cancel()
	})
}

// Only the leader anchors the audit chains: every replica doing it would write the same
// heads into the system chain once each.
func TestOnlyTheLeaderAnchorsTheAuditChains(t *testing.T) {
	db, _ := govDB(t)
	recordPG(t, db, 1)
	log, err := audit.OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	anchors := func() int {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM audit_chain WHERE tenant = '' AND action = 'audit.anchor'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	var leader leaderSwitch
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		auditAnchors(ctx, log, 10*time.Millisecond, &leader)
	}()
	defer func() { cancel(); <-done }()

	time.Sleep(150 * time.Millisecond) // a dozen intervals as a follower
	if n := anchors(); n != 0 {
		t.Fatalf("a replica that is not the leader wrote %d anchor(s)", n)
	}
	leader.on.Store(true)
	for deadline := time.Now().Add(10 * time.Second); anchors() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the leader wrote no anchor")
		}
	}
}

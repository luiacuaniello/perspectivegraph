package leader

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

// Two replicas of one role draw their member and lease locks from one pair of classes, and
// another role from another pair, never the graph write lock's: replicas of different
// deployments - or tests - sharing a database do not count each other.
func TestLeaseClassesArePerRole(t *testing.T) {
	a, err := NewLeases("host=127.0.0.1 sslmode=disable", "analyzer")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewLeases("host=127.0.0.1 sslmode=disable", "analyzer")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := NewLeases("host=127.0.0.1 sslmode=disable", "other")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if a.memberClass != b.memberClass || a.leaseClass != b.leaseClass {
		t.Fatal("two replicas of one role use different classes")
	}
	if a.memberClass == c.memberClass || a.leaseClass == c.leaseClass {
		t.Fatal("two roles share a class")
	}
	const graphWriteLockClass = 0x50475752
	for _, l := range []*Leases{a, c} {
		if l.leaseClass != l.memberClass|1 || l.memberClass%2 != 0 || l.memberClass < 0x40000000 || l.leaseClass >= graphWriteLockClass {
			t.Fatalf("classes %#x/%#x out of their range", l.memberClass, l.leaseClass)
		}
	}
	if a.seed == b.seed {
		t.Fatal("two replicas prefer the tenants in the same order")
	}
}

// Without a database a replica holds no lease and analyses nothing, rather than every
// tenant on the assumption that it is alone.
func TestLeasesWithoutADatabaseAssignNothing(t *testing.T) {
	l, err := NewLeases("host=127.0.0.1 port=1 connect_timeout=1 sslmode=disable", "analyzer")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got := l.Assign(ctx, []string{"a", "b"}); len(got) != 0 {
		t.Fatalf("assigned %v with no database", got)
	}
	if l.Holds(ctx, "a") {
		t.Fatal("holds a lease with no database")
	}
}

func leasesDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set PERSPECTIVE_TEST_POSTGRES_DSN to run the lease integration tests")
	}
	return dsn
}

func newTestLeases(t *testing.T, dsn, role string) *Leases {
	t.Helper()
	l, err := NewLeases(dsn, role)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// Two replicas share four tenants out, two each, and never hold one both. One that joins
// gets its share at the next tick of the other; one that goes leaves its tenants to the
// rest; a tenant no longer listed is given back.
func TestLeasesShareTheTenantsOut(t *testing.T) {
	dsn := leasesDSN(t)
	ctx := context.Background()
	role := fmt.Sprintf("test-%d", time.Now().UnixNano())
	tenants := []string{"t1", "t2", "t3", "t4"}

	a := newTestLeases(t, dsn, role)
	if got := a.Assign(ctx, tenants); !slices.Equal(got, tenants) {
		t.Fatalf("alone, a replica analyses every tenant: %v", got)
	}

	b := newTestLeases(t, dsn, role)
	if got := b.Assign(ctx, tenants); len(got) != 0 {
		t.Fatalf("a replica that joins takes no tenant another holds: %v", got)
	}
	gotA := a.Assign(ctx, tenants) // two members now: a gives two back
	gotB := b.Assign(ctx, tenants)
	if len(gotA) != 2 || len(gotB) != 2 {
		t.Fatalf("shares %v and %v, want two each", gotA, gotB)
	}
	if all := slices.Sorted(slices.Values(append(slices.Clone(gotA), gotB...))); !slices.Equal(all, tenants) {
		t.Fatalf("the shares %v and %v do not cover the tenants once each", gotA, gotB)
	}
	for _, tenant := range gotA {
		if !a.Holds(ctx, tenant) || b.Holds(ctx, tenant) {
			t.Fatalf("%s: a holds %v, b holds %v", tenant, a.Holds(ctx, tenant), b.Holds(ctx, tenant))
		}
	}
	// Steady: a second round changes nothing.
	if again := a.Assign(ctx, tenants); !slices.Equal(again, gotA) {
		t.Fatalf("a's share moved with nothing changed: %v, was %v", again, gotA)
	}

	// A tenant no longer listed is given back.
	listed := slices.DeleteFunc(slices.Clone(tenants), func(t string) bool { return t == gotA[0] })
	if got := a.Assign(ctx, listed); slices.Contains(got, gotA[0]) || a.Holds(ctx, gotA[0]) {
		t.Fatalf("a still holds %s, no longer listed: %v", gotA[0], got)
	}
	// Three tenants over two replicas: one holds two, and none is left to no one.
	gotB = b.Assign(ctx, listed)
	gotA = a.Assign(ctx, listed)
	if all := slices.Sorted(slices.Values(append(slices.Clone(gotA), gotB...))); !slices.Equal(all, listed) {
		t.Fatalf("three tenants over two replicas: shares %v and %v, want each tenant held once", gotA, gotB)
	}

	// a goes; its leases are released with its session, and b takes every tenant.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := b.Assign(ctx, tenants)
		if slices.Equal(got, tenants) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after a left, b holds %v, want every tenant", got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The server is asked to probe the session the leases are held on, so a replica that
// vanishes without closing it - its node lost - releases its leases within about half a
// minute, not two hours.
func TestTheLeaseSessionIsKeptAlive(t *testing.T) {
	dsn := leasesDSN(t)
	ctx := context.Background()
	l := newTestLeases(t, dsn, fmt.Sprintf("test-%d", time.Now().UnixNano()))
	if got := l.Assign(ctx, []string{"t"}); len(got) != 1 {
		t.Fatalf("assigned %v", got)
	}
	var idle, interval, count string
	l.mu.Lock()
	err := l.conn.QueryRowContext(ctx, `SELECT current_setting('tcp_keepalives_idle'), current_setting('tcp_keepalives_interval'),
		current_setting('tcp_keepalives_count')`).Scan(&idle, &interval, &count)
	l.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Over a Unix socket the server ignores them and reports 0.
	if idle != "0" && (idle != "10" || interval != "5" || count != "3") {
		t.Fatalf("keepalives idle=%s interval=%s count=%s, want 10/5/3", idle, interval, count)
	}
}

// A session that drops - the server restarted, the connection was killed - takes the
// leases with it: the replica no longer holds them, and takes them again at the next tick.
func TestALeaseSessionThatDropsIsTakenAgain(t *testing.T) {
	dsn := leasesDSN(t)
	ctx := context.Background()
	l := newTestLeases(t, dsn, fmt.Sprintf("test-%d", time.Now().UnixNano()))
	if got := l.Assign(ctx, []string{"t"}); len(got) != 1 {
		t.Fatalf("assigned %v", got)
	}
	var pid int
	l.mu.Lock()
	err := l.conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid)
	l.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	admin := newTestLeases(t, dsn, "admin") // any session will do to terminate it
	if _, err := admin.db.ExecContext(ctx, `SELECT pg_terminate_backend($1)`, pid); err != nil {
		t.Skipf("cannot terminate a session here: %v", err)
	}
	if l.Holds(ctx, "t") {
		t.Fatal("a replica whose session was killed still claims the lease")
	}
	if got := l.Assign(ctx, []string{"t"}); len(got) != 1 || !l.Holds(ctx, "t") {
		t.Fatalf("the lease was not taken again: %v", got)
	}
}

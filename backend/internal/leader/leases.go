package leader

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"log/slog"
	"slices"
	"sync"
)

// Leases shares the tenants' analysis out among the replicas. Each tenant is analysed by
// one replica at a time, the holder of its lease, and each replica holds about as many
// leases as the next - so N replicas stop computing every pass N times.
//
// A lease is a session-scoped advisory lock, like the leadership above, and a replica takes
// all of its leases on one connection: when the replica dies the connection drops, its
// leases are released, and the replicas left take them at their next tick. The replicas
// count themselves through the same locks - each holds a member lock, and pg_locks says how
// many are held - and a replica's share is the tenants over that count, rounded up. A
// replica holding more than its share gives the surplus back, so one that joins finds
// tenants free at the next tick of the others.
type Leases struct {
	db   *sql.DB
	seed [8]byte // orders the tenants this replica prefers, apart from the others' orders

	// The two-key advisory locks the leases take, a pair of classes per role. PostgreSQL
	// keeps the two-key form apart from the single bigint keys of the leader election, the
	// audit chain and the migrations, and the classes stay below the graph write lock's.
	memberClass, leaseClass int32

	mu   sync.Mutex
	conn *sql.Conn       // the session holding the member lock and the leases
	held map[string]bool // the tenants leased on conn
}

// NewLeases opens a small pool for the session the leases are held on. role names what is
// shared out, as for NewPostgres: replicas share it with the replicas of the same role.
func NewLeases(dsn, role string) (*Leases, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	h := fnv.New32a()
	_, _ = h.Write([]byte("perspectivegraph:leases:" + role))
	// In [0x40000000, 0x4fffffff], so never the graph write lock's class (0x50475752); the
	// member class is even and the lease class the odd one after it.
	base := int32(0x40000000 | h.Sum32()&0x0ffffffe) // #nosec G115 -- masked into int32 range
	l := &Leases{db: db, held: map[string]bool{}, memberClass: base, leaseClass: base | 1}
	_, _ = rand.Read(l.seed[:]) // crypto/rand.Read does not fail (Go 1.24+)
	return l, nil
}

// Assign returns the tenants this replica analyses until the next call, sorted. It keeps
// the leases it holds up to its share, gives the rest back - those on tenants no longer
// listed first, then the ones it prefers least - and takes free ones up to its share. With
// no session to hold leases on it returns none: the replica then serves what the holders
// publish.
func (l *Leases) Assign(ctx context.Context, tenants []string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.connect(ctx); err != nil {
		slog.Warn("leases: no session to hold the tenants' leases on; analysing none until there is one", "err", err)
		return nil
	}
	members, err := l.members(ctx)
	if err != nil {
		slog.Warn("leases: the replicas could not be counted; keeping the leases held", "err", err)
		return l.listed(tenants)
	}
	share := (len(tenants) + members - 1) / members

	listed := make(map[string]bool, len(tenants))
	for _, t := range tenants {
		listed[t] = true
	}
	held := make([]string, 0, len(l.held))
	for t := range l.held {
		held = append(held, t)
	}
	kept := 0
	for _, t := range l.preferred(held) {
		if listed[t] && kept < share {
			kept++
			continue
		}
		if !l.release(ctx, t) {
			return nil
		}
	}
	for _, t := range l.preferred(tenants) {
		if len(l.held) >= share {
			break
		}
		if !l.held[t] && !l.acquire(ctx, t) {
			return nil
		}
	}
	return l.listed(tenants)
}

// Holds reports whether this replica still holds the tenant's lease - asked before a pass's
// side effects, which only the holder performs.
func (l *Leases) Holds(ctx context.Context, tenant string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.held[tenant] || l.conn == nil {
		return false
	}
	if err := l.conn.PingContext(ctx); err != nil {
		l.drop("the session holding the leases dropped", err)
		return false
	}
	return true
}

// Close gives every lease back, by closing the session, and closes the pool.
func (l *Leases) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != nil {
		_ = l.conn.Close()
		l.conn, l.held = nil, map[string]bool{}
	}
	return l.db.Close()
}

// connect makes sure there is a session, with this replica's member lock on it. A session
// that dropped took its leases with it, and they are taken again from nothing.
func (l *Leases) connect(ctx context.Context) error {
	if l.conn != nil {
		err := l.conn.PingContext(ctx)
		if err == nil {
			return nil
		}
		l.drop("the session holding the leases dropped", err)
	}
	conn, err := l.db.Conn(ctx)
	if err != nil {
		return err
	}
	keepAlive(ctx, conn)
	// A member key another replica holds is refused, and another is drawn: two replicas
	// never share one, or they would count as one.
	for range 8 {
		var key [4]byte
		_, _ = rand.Read(key[:])
		var ok bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1, $2)`,
			l.memberClass, int32(binary.LittleEndian.Uint32(key[:])>>1)).Scan(&ok); err != nil { // #nosec G115 -- shifted into int32 range
			_ = conn.Close()
			return err
		}
		if ok {
			l.conn, l.held = conn, map[string]bool{}
			return nil
		}
	}
	_ = conn.Close()
	return errors.New("no free member key")
}

// members counts the replicas holding a member lock in this database, this one included.
func (l *Leases) members(ctx context.Context) (int, error) {
	var n int
	err := l.conn.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_locks
		WHERE locktype = 'advisory' AND granted AND objsubid = 2 AND classid = $1::oid
		  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
		l.memberClass).Scan(&n)
	if err != nil {
		return 0, err
	}
	return max(n, 1), nil
}

// acquire tries the tenant's lease. A lease another replica holds is no error; a failed
// query drops the session, and with it every lease, and reports false.
func (l *Leases) acquire(ctx context.Context, tenant string) bool {
	var ok bool
	if err := l.conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1, $2)`, l.leaseClass, leaseKey(tenant)).Scan(&ok); err != nil {
		l.drop("a lease could not be taken", err)
		return false
	}
	if ok {
		l.held[tenant] = true
	}
	return true
}

// release gives the tenant's lease back; false, with the session dropped, when it fails.
func (l *Leases) release(ctx context.Context, tenant string) bool {
	if _, err := l.conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1, $2)`, l.leaseClass, leaseKey(tenant)); err != nil {
		l.drop("a lease could not be given back", err)
		return false
	}
	delete(l.held, tenant)
	return true
}

// drop closes the session, which releases every lock on it server-side.
func (l *Leases) drop(why string, err error) {
	slog.Warn("leases: "+why+"; every lease of this replica is released, and taken again at the next tick", "err", err)
	if l.conn != nil {
		_ = l.conn.Close()
	}
	l.conn, l.held = nil, map[string]bool{}
}

// preferred orders tenants as this replica prefers them: by a hash of the replica's own
// seed and the tenant, so two replicas looking for free tenants try them in different
// orders and seldom race for the same one.
func (l *Leases) preferred(tenants []string) []string {
	rank := make(map[string]uint64, len(tenants))
	for _, t := range tenants {
		h := fnv.New64a()
		_, _ = h.Write(l.seed[:])
		_, _ = h.Write([]byte(t))
		rank[t] = h.Sum64()
	}
	out := slices.Clone(tenants)
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(cmp.Compare(rank[b], rank[a]), cmp.Compare(a, b)) })
	return out
}

// listed returns the tenants among these that this replica holds a lease on, sorted.
func (l *Leases) listed(tenants []string) []string {
	var out []string
	for _, t := range tenants {
		if l.held[t] {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// leaseKey is the tenant's lease within leaseClass. Two tenants whose names hash alike share
// one lock, which the same replica then holds for both: never two holders of one tenant.
func leaseKey(tenant string) int32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenant))
	return int32(h.Sum32() >> 1) // #nosec G115 -- shifted into int32 range
}

// keepAlive asks the server to probe the session's connection while it idles. A replica that
// vanishes without closing its connection - its node lost, the network cut - would otherwise
// keep its locks until the operating system gives up on the connection, two hours by default
// on Linux; with these the server notices within about half a minute and releases them. Each
// setting is best effort: a server that refuses one keeps its own.
func keepAlive(ctx context.Context, conn *sql.Conn) {
	for _, set := range []string{
		"SET tcp_keepalives_idle = 10",
		"SET tcp_keepalives_interval = 5",
		"SET tcp_keepalives_count = 3",
		"SET tcp_user_timeout = 30000", // PostgreSQL 12 and later
	} {
		if _, err := conn.ExecContext(ctx, set); err != nil {
			slog.Debug("leader: a keepalive setting was refused", "setting", set, "err", err)
		}
	}
}

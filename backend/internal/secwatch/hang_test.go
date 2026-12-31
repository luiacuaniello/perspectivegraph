package secwatch

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// deafDB is a database with one table of lockouts. While locked holds nil it takes a query and
// gives no answer, as one does in the middle of a failover.
type deafDB struct {
	locked atomic.Pointer[map[string]time.Time]
}

func (d *deafDB) Connect(context.Context) (driver.Conn, error) { return deafConn{d}, nil }
func (d *deafDB) Driver() driver.Driver                        { return nil }

type deafConn struct{ *deafDB }

func (deafConn) Prepare(string) (driver.Stmt, error) { return nil, errors.ErrUnsupported }
func (deafConn) Begin() (driver.Tx, error)           { return nil, errors.ErrUnsupported }
func (deafConn) Close() error                        { return nil }

func (c deafConn) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), c.answer(ctx)
}

func (c deafConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	if err := c.answer(ctx); err != nil {
		return nil, err
	}
	rows := &lockouts{}
	for key, until := range *c.locked.Load() {
		rows.left = append(rows.left, []driver.Value{key, until})
	}
	return rows, nil
}

func (c deafConn) answer(ctx context.Context) error {
	if c.locked.Load() == nil {
		<-ctx.Done()
	}
	return ctx.Err()
}

type lockouts struct{ left [][]driver.Value }

func (*lockouts) Columns() []string { return []string{"key", "locked_until"} }
func (*lockouts) Close() error      { return nil }
func (l *lockouts) Next(dest []driver.Value) error {
	if len(l.left) == 0 {
		return io.EOF
	}
	copy(dest, l.left[0])
	l.left = l.left[1:]
	return nil
}

// The request that found the shared list old read it again, and with a database that took the
// query and gave no answer, every request was that one: each waited five seconds before anybody
// looked at its credential. The list in hand answers them, and is read again beside them.
func TestADatabaseThatDoesNotAnswerHoldsUpNoRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const here, elsewhere = "198.51.100.7", "203.0.113.9"
		server := &deafDB{}
		server.locked.Store(&map[string]time.Time{here: time.Now().Add(time.Hour)})
		db := sql.OpenDB(server)
		defer func() { _ = db.Close() }()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		trips, err := NewPGTrips(ctx, db)
		if err != nil {
			t.Fatal(err)
		}

		server.locked.Store(nil)
		for range 200 { // half a second apart, over several attempts to read the list
			time.Sleep(500 * time.Millisecond)
			asked := time.Now()
			if !trips.Locked(here) || trips.Locked(elsewhere) {
				t.Fatal("the lockouts in hand are forgotten while the database does not answer")
			}
			if waited := time.Since(asked); waited != 0 {
				t.Fatalf("a request waited %s for the database", waited)
			}
		}

		// The database is back, with a lockout that another replica set. Nobody asks here
		// meanwhile, and the first who does is not let in by a list from before.
		server.locked.Store(&map[string]time.Time{elsewhere: time.Now().Add(time.Hour)})
		time.Sleep(refreshEvery + refreshTimeout)
		synctest.Wait()
		if trips.Locked(here) || !trips.Locked(elsewhere) {
			t.Error("the list is not the database's half a minute after it answers again")
		}

		stop()
		synctest.Wait() // nothing goes on reading it after the shutdown: the bubble would not end
	})
}

// slowTrips is a store whose write is under way until answer is closed.
type slowTrips struct{ writing, answer chan struct{} }

func (s slowTrips) Trip(string, time.Time) { s.writing <- struct{}{}; <-s.answer }
func (slowTrips) Locked(string) bool       { return false }

// A lockout was written to the database under the lock that every request takes, so one address
// that guessed held up all the others for as long as the database took.
func TestALockoutBeingWrittenHoldsUpNobodyElse(t *testing.T) {
	store := slowTrips{writing: make(chan struct{}), answer: make(chan struct{})}
	w := New(1, time.Minute, time.Hour, nil).WithTripStore(store)
	guessing := make(chan bool)
	go func() { guessing <- w.Observe("198.51.100.7", 1) }()
	<-store.writing

	others := make(chan bool)
	go func() { others <- w.Tripped("198.51.100.7") && !w.Tripped("203.0.113.9") }()
	select {
	case right := <-others:
		if !right {
			t.Error("the address that guessed is not locked out yet, or another one is")
		}
	case <-time.After(10 * time.Second):
		t.Error("everybody waits for the lockout to be written")
	}
	close(store.answer)
	if !<-guessing {
		t.Error("the guess that crossed the threshold did not count as the one that did")
	}
}

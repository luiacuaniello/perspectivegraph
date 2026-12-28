package audit

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// brokenDB answers the verifier as a database with empty chains does, and breaks off at one
// of its queries: before the answer, or midway through it.
type brokenDB struct {
	at, seen int
	midway   bool
}

var errGone = errors.New("connection reset by peer")

func (d *brokenDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *brokenDB) Driver() driver.Driver                        { return nil }
func (d *brokenDB) Prepare(string) (driver.Stmt, error)          { return nil, errGone }
func (d *brokenDB) Close() error                                 { return nil }
func (d *brokenDB) Begin() (driver.Tx, error)                    { return nil, errGone }
func (d *brokenDB) Commit() error                                { return nil }
func (d *brokenDB) Rollback() error                              { return nil }

func (d *brokenDB) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	if d.seen++; d.seen == d.at {
		return nil, errGone
	}
	return d, nil
}

func (d *brokenDB) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	d.seen++
	switch {
	case d.seen == d.at && !d.midway:
		return nil, errGone
	case d.seen == d.at:
		return &fewRows{end: errGone}, nil
	case strings.Contains(query, "to_regclass"):
		return &fewRows{rows: []driver.Value{true}, end: io.EOF}, nil
	}
	return &fewRows{end: io.EOF}, nil
}

// fewRows are rows of one column, and how they end.
type fewRows struct {
	rows []driver.Value
	end  error
}

func (r *fewRows) Columns() []string { return []string{""} }
func (r *fewRows) Close() error      { return nil }
func (r *fewRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return r.end
	}
	dest[0], r.rows = r.rows[0], r.rows[1:]
	return nil
}

// A connection that breaks while the chains are read says nothing of them: the error has to
// tell, wherever it happens, or verify-audit reports a log that somebody altered.
func TestAChainThatCannotBeReadIsNotOneThatWasAltered(t *testing.T) {
	var unread *NotRead
	for _, midway := range []bool{false, true} {
		for at := 1; ; at++ {
			d := &brokenDB{at: at, midway: midway}
			_, err := VerifyChainsPG(t.Context(), sql.OpenDB(d), nil)
			if d.seen < at {
				if err != nil || at < 7 {
					t.Fatalf("a database that answers all of its %d queries: %v", d.seen, err)
				}
				break
			}
			if !errors.As(err, &unread) || !errors.Is(err, errGone) {
				t.Errorf("broken off at query %d, midway %v: %v, want a NotRead", at, midway, err)
			}
		}
	}
	// A folder opens like a file, and does not read like one.
	if _, err := Verify(t.TempDir()); !errors.As(err, &unread) {
		t.Errorf("a folder for the log: %v, want a NotRead", err)
	}
	log := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(log, bytes.Repeat([]byte("x"), 9<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(filepath.Join(log, "audit.log")); !errors.As(err, &unread) {
		t.Errorf("a log that cannot be opened: %v, want a NotRead", err)
	}
	// A line longer than any record was read well enough to see that it is none.
	if _, err := Verify(log); err == nil || errors.As(err, &unread) {
		t.Errorf("a line of 9 MB: %v, want an error that is no NotRead", err)
	}
}

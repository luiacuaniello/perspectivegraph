package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

var errDiskFull = errors.New("no space left on device")

// fullDisk is the log's file on a disk that fills: it hands writes to the real file until
// told to fail, then writes part of the next record, or none of it, and says the disk is
// full - as a write that runs into ENOSPC part way does. Syncs and truncations can be made
// to fail the same way.
type fullDisk struct {
	*os.File
	failWrites, failSyncs, failTruncates int
	partial                              bool // write half the record before failing
}

func (d *fullDisk) Write(b []byte) (int, error) {
	if d.failWrites == 0 {
		return d.File.Write(b)
	}
	d.failWrites--
	n := 0
	if d.partial {
		n, _ = d.File.Write(b[:len(b)/2])
	}
	return n, errDiskFull
}

func (d *fullDisk) Sync() error {
	if d.failSyncs == 0 {
		return d.File.Sync()
	}
	d.failSyncs--
	return errDiskFull
}

func (d *fullDisk) Truncate(size int64) error {
	if d.failTruncates == 0 {
		return d.File.Truncate(size)
	}
	d.failTruncates--
	return errDiskFull
}

// onFullDisk opens a log at a new path whose file fails when told to.
func onFullDisk(t *testing.T) (*Log, *fullDisk, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	disk := &fullDisk{File: l.f.(*os.File)}
	l.f = disk
	return l, disk, path
}

// actions reads the log back, verifying it, and returns each record's action, and the
// records themselves.
func actions(t *testing.T, path string) ([]string, []Record) {
	t.Helper()
	if _, err := Verify(path); err != nil {
		t.Fatalf("the log no longer verifies: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var recs []Record
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("a line of the log is not a record (%v): %q", err, line)
		}
		names = append(names, rec.Action)
		recs = append(recs, rec)
	}
	return names, recs
}

// failures reads perspectivegraph_audit_write_failures_total for the file log, as
// Prometheus scrapes it.
func failures(t *testing.T, outcome string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	sample := `perspectivegraph_audit_write_failures_total{backend="file",outcome="` + outcome + `"} `
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, sample); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	t.Fatalf("%s is not exported", strings.TrimSpace(sample))
	return 0
}

// A full disk once stopped the file log for good, and in silence: Record returned on the
// first error without a word, the buffered writer kept that error and failed every write
// after it until a restart, and the chain - never advanced past what was written - still
// verified whole, so nothing but the missing lines said that anything had been lost. Now
// each record that is not written is logged and counted, the log writes again as soon as
// the disk does, and the first record it writes then is one that names the gap: how many
// records were lost and since when, inside the chain an auditor verifies.
func TestAFullDiskLeavesAGapTheChainNames(t *testing.T) {
	ctx := context.Background()
	l, disk, path := onFullDisk(t)
	lostBefore := failures(t, "lost")

	l.Record(ctx, "before", "tok", "viewer", "acme", nil)
	disk.failWrites, disk.partial = 1, true // half of the next record reaches the disk
	l.Record(ctx, "lost-1", "tok", "admin", "acme", map[string]any{"path": "/suppressions/x"})
	disk.failWrites, disk.partial = 1, false
	l.Record(ctx, "lost-2", "tok", "admin", "acme", nil)
	l.Record(ctx, "after", "tok", "viewer", "acme", nil)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	got, recs := actions(t, path)
	if strings.Join(got, ",") != "before,audit.gap,after" {
		t.Fatalf("the log holds %v, want before, a gap record, after", got)
	}
	if n, _ := recs[1].Fields["records_lost"].(float64); n != 2 {
		t.Errorf("the gap record says %v records were lost, want 2: %v", recs[1].Fields["records_lost"], recs[1].Fields)
	}
	if recs[1].Fields["first_lost_at"] == nil {
		t.Errorf("the gap record does not say since when: %v", recs[1].Fields)
	}
	if d := failures(t, "lost") - lostBefore; d != 2 {
		t.Errorf("%v lost records counted, want 2", d)
	}

	// The torn half line was cut back, so the log opens again and its chain continues.
	again, err := Open(path)
	if err != nil {
		t.Fatalf("after a failed write the log does not open: %v", err)
	}
	again.Record(ctx, "reopened", "tok", "viewer", "acme", nil)
	_ = again.Close()
	if got, _ := actions(t, path); len(got) != 4 || got[3] != "reopened" {
		t.Fatalf("reopened, the log holds %v", got)
	}
}

// A record whose sync fails may never reach the disk, so it is not counted as written: it
// is cut back like a failed write, and the gap is named when the log writes again.
func TestARecordWhoseSyncFailsIsCutBack(t *testing.T) {
	ctx := context.Background()
	l, disk, path := onFullDisk(t)
	l.Record(ctx, "before", "tok", "viewer", "", nil)
	disk.failSyncs = 1
	l.Record(ctx, "unsynced", "tok", "viewer", "", nil)
	l.Record(ctx, "after", "tok", "viewer", "", nil)
	_ = l.Close()
	if got, _ := actions(t, path); strings.Join(got, ",") != "before,audit.gap,after" {
		t.Fatalf("the log holds %v, want before, a gap record, after", got)
	}
}

// A torn record that cannot be cut back - the disk refuses that too - leaves the file
// ending in half a line, and anything appended after it would make the rest of the log
// unreadable to Verify and to the next Open. So nothing is appended until the cut
// succeeds; then the gap is named and the log goes on.
func TestNothingIsAppendedAfterATornRecordUntilItIsCutBack(t *testing.T) {
	ctx := context.Background()
	l, disk, path := onFullDisk(t)
	l.Record(ctx, "before", "tok", "viewer", "", nil)
	disk.failWrites, disk.partial, disk.failTruncates = 1, true, 2
	l.Record(ctx, "torn", "tok", "viewer", "", nil)  // half written, and the cut fails
	l.Record(ctx, "held", "tok", "viewer", "", nil)  // the cut fails again: not appended
	l.Record(ctx, "after", "tok", "viewer", "", nil) // the cut succeeds
	_ = l.Close()
	got, recs := actions(t, path)
	if strings.Join(got, ",") != "before,audit.gap,after" {
		t.Fatalf("the log holds %v, want before, a gap record, after", got)
	}
	if n, _ := recs[1].Fields["records_lost"].(float64); n != 2 {
		t.Errorf("the gap record says %v records were lost, want 2", recs[1].Fields["records_lost"])
	}
}

// A machine that loses power while a record is written leaves the start of a line at the end
// of the file, and the next start used to stop on it. The part is cut off, the chain names
// the gap at once, so it verifies before the next record comes, and the log goes on. With
// only the newline missing the record is whole, and it is kept.
func TestARecordCutShortByACrashDoesNotStopTheNextStart(t *testing.T) {
	ctx := context.Background()
	key, err := cryptostore.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, sealer := range map[string]cryptostore.Sealer{"plaintext": cryptostore.Nop(), "sealed": key} {
		path := filepath.Join(t.TempDir(), "audit.log")
		reopen := func() *Log {
			t.Helper()
			l, err := Open(path, WithSealer(sealer))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return l
		}
		l := reopen()
		l.Record(ctx, "first", "tok", "viewer", "", nil)
		l.Record(ctx, "last", "tok", "viewer", "", nil)
		_ = l.Close()
		whole, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		start := bytes.IndexByte(whole, '\n') + 1 // of the last record
		for _, cut := range []int{start + 1, start + 4, start + 12, (start + len(whole)) / 2, len(whole) - 2, len(whole) - 1} {
			if err := os.WriteFile(path, whole[:cut], 0o600); err != nil {
				t.Fatal(err)
			}
			l := reopen()
			if n, err := Verify(path, WithSealer(sealer)); err != nil || n != 2 {
				t.Errorf("%s, cut at byte %d of %d: started, the log verifies %d record(s), %v; want 2", name, cut, len(whole), n, err)
			}
			l.Record(ctx, "after", "tok", "viewer", "", nil)
			_ = l.Close()
			if n, err := Verify(path, WithSealer(sealer)); err != nil || n != 3 {
				t.Errorf("%s, cut at byte %d of %d: with one more record the log verifies %d, %v; want 3", name, cut, len(whole), n, err)
			}
			if sealer.Enabled() {
				continue
			}
			want := "first,audit.gap,after"
			if cut == len(whole)-1 {
				want = "first,last,after"
			}
			if got, _ := actions(t, path); strings.Join(got, ",") != want {
				t.Errorf("cut at byte %d of %d: the log holds %v, want %s", cut, len(whole), got, want)
			}
		}
	}
}

// Nothing else is taken for a record cut short, and what stops the start leaves the file as
// it was: a damaged line that has its newline, and a last line the key did not seal. The engine
// is down then, so the error names the file, the line and the way out. A file with another
// system's line endings is whole, and nothing is cut from it.
func TestOnlyALineWithoutItsEndIsCutOff(t *testing.T) {
	ctx := context.Background()
	key, err := cryptostore.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := cryptostore.New(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	records := func(sealer cryptostore.Sealer) []byte {
		t.Helper()
		_ = os.Remove(path)
		l, err := Open(path, WithSealer(sealer))
		if err != nil {
			t.Fatal(err)
		}
		l.Record(ctx, "first", "tok", "viewer", "", nil)
		l.Record(ctx, "last", "tok", "viewer", "", nil)
		_ = l.Close()
		whole, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return whole
	}
	whole, sealed := records(cryptostore.Nop()), records(key)
	second := func(log []byte) []byte { return log[bytes.IndexByte(log, '\n')+1 : len(log)-1] }
	then := func(log, line []byte) []byte { return append(bytes.Clone(log[:bytes.IndexByte(log, '\n')+1]), line...) }
	const newLog = "move the file to a safe place and start again"
	for _, tc := range []struct {
		name   string
		data   []byte
		sealer cryptostore.Sealer
		says   []string // nothing for a log that opens
	}{
		{"half a line and a newline", append(bytes.Clone(whole[:len(whole)-20]), '\n'), cryptostore.Nop(), []string{"line 2: ", newLog}},
		{"a damaged line before a whole one", append([]byte("{}}\n"), whole...), cryptostore.Nop(), []string{"line 1: ", newLog}},
		{"a line longer than any record", append(bytes.Clone(whole), bytes.Repeat([]byte("x"), 9<<20)...), cryptostore.Nop(), []string{"line 3: ", newLog}},
		{"another key", sealed, other, []string{"line 1: ", "if STORE_ENCRYPTION_KEY was changed, set the one before"}},
		{"a last line the key did not seal", then(sealed, second(whole)), key, []string{"line 2: ", "not sealed with STORE_ENCRYPTION_KEY"}},
		{"a sealed last line, without the key", then(whole, second(sealed)), cryptostore.Nop(), []string{"line 2: ", "set STORE_ENCRYPTION_KEY"}},
		{"other line endings", bytes.ReplaceAll(whole, []byte("\n"), []byte("\r\n")), cryptostore.Nop(), nil},
	} {
		if err := os.WriteFile(path, tc.data, 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := Open(path, WithSealer(tc.sealer))
		if (err == nil) != (tc.says == nil) {
			t.Errorf("%s: Open = %v, want it to open: %v", tc.name, err, tc.says == nil)
		}
		for _, want := range tc.says {
			if err != nil && (!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), path)) {
				t.Errorf("%s: %v\nwant the file, and %q", tc.name, err, want)
			}
		}
		if l != nil {
			_ = l.Close()
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, tc.data) {
			t.Errorf("%s: the file changed from %d bytes to %d", tc.name, len(tc.data), len(got))
		}
	}
}

// A record whose fields will not encode is not the disk's fault, and the file log dropped
// it without a trace. It is now replaced by a tombstone, as the database log replaces it:
// the action, subject and tenant are kept, the detail is replaced by why it is missing.
func TestARecordThatWillNotEncodeIsTombstoned(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	before := failures(t, "tombstoned")
	l.Record(ctx, "suppress", "tok", "admin", "acme", map[string]any{"handle": make(chan int)})
	_ = l.Close()

	got, recs := actions(t, path)
	if len(got) != 1 || got[0] != "suppress" || recs[0].Subject != "tok" || recs[0].Tenant != "acme" {
		t.Fatalf("the log holds %v (%+v), want the tombstone of the suppress record", got, recs)
	}
	if recs[0].Fields["audit_error"] == nil {
		t.Errorf("the tombstone does not say why the detail is missing: %v", recs[0].Fields)
	}
	if d := failures(t, "tombstoned") - before; d != 1 {
		t.Errorf("%v tombstones counted, want 1", d)
	}
}

// JSON has no NaN or infinity, and encoding either failed: the record was lost on file and
// tombstoned in the database. Kept as text, the record is written whole - in the same
// spelling in both backends, so a log moved between them still verifies.
func TestNonFiniteNumbersAreKeptAsText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(context.Background(), "whatif", "tok", "viewer", "", map[string]any{
		"score": math.NaN(), "bound": math.Inf(1), "floor": float32(math.Inf(-1)), "ok": 0.5,
	})
	_ = l.Close()
	_, recs := actions(t, path)
	f := recs[0].Fields
	if f["score"] != "NaN" || f["bound"] != "+Inf" || f["floor"] != "-Inf" || f["ok"] != 0.5 {
		t.Fatalf("fields read back as %v", f)
	}
}

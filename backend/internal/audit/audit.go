// Package audit is a tamper-evident, append-only audit log.
//
// Each record carries the SHA-256 hash of the previous record, forming a hash
// chain: altering or deleting any past entry breaks every hash after it, so
// tampering is detectable by re-walking the chain (Verify). Records are written
// as one JSON object per line (JSONL), fsync'd, so the file is append-only and
// survives a crash. This is the pragmatic, dependency-free "WORM" an MVP needs;
// shipping the chain head to an external notary (or a managed append-only store)
// is the production hardening.
package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/reqid"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// Record is one audit entry. Hash is sha256 over the canonical encoding of all
// fields including PrevHash, so the chain is verifiable end-to-end.
type Record struct {
	Seq      int64          `json:"seq"`
	Time     time.Time      `json:"time"`
	Action   string         `json:"action"` // "api" | "ingest" | "auth.deny" | …
	Subject  string         `json:"subject"`
	Role     string         `json:"role,omitempty"`
	Tenant   string         `json:"tenant,omitempty"`
	Fields   map[string]any `json:"fields,omitempty"`
	PrevHash string         `json:"prev_hash"`
	Hash     string         `json:"hash"`
}

// Recorder appends audit records. Implementations must be safe for concurrent
// use by the HTTP middlewares.
type Recorder interface {
	Record(ctx context.Context, action, subject, role, tenant string, fields map[string]any)
}

// Nop discards records (audit disabled).
type Nop struct{}

func (Nop) Record(context.Context, string, string, string, string, map[string]any) {}

// Log is a file-backed, hash-chained Recorder.
type Log struct {
	mu       sync.Mutex
	f        logFile
	seq      int64
	prevHash string
	sealer   cryptostore.Sealer
	// size is how much of the file holds whole, synced records: where a write that failed
	// part way is cut back to, so the next record starts on a line of its own.
	size int64
	// torn is set while the file may still hold part of a record whose write failed - it
	// could not be cut back - and nothing is appended until it is.
	torn bool
	// lost counts the records not written since the last one that was, and lostSince is
	// when the first of them was recorded. The next record written is preceded by one that
	// says so (audit.gap), so the gap is in the chain, where an auditor reads, and not only
	// in a log line.
	lost      int
	lostSince time.Time
}

// logFile is what the log needs of its file: an *os.File, or in a test one whose disk fills.
type logFile interface {
	Write([]byte) (int, error)
	Sync() error
	Truncate(size int64) error
	Close() error
}

// Option configures a Log (or Verify).
type Option func(*cryptostore.Sealer)

// WithSealer encrypts each record at rest. The hash chain still runs over the
// plaintext record, so tamper-evidence and confidentiality compose; lines
// written before encryption was enabled are still read (transparent migration).
// The default Nop sealer writes plaintext JSONL.
func WithSealer(sealer cryptostore.Sealer) Option {
	return func(s *cryptostore.Sealer) {
		if sealer != nil {
			*s = sealer
		}
	}
}

func sealerFrom(opts []Option) cryptostore.Sealer {
	s := cryptostore.Nop()
	for _, opt := range opts {
		opt(&s)
	}
	return s
}

// Open opens (or creates) the audit log at path, resuming the chain from the
// last record so appends continue the existing chain. A log whose last record was cut
// short, as a machine that loses power leaves it, is cut back to the record before, and
// the chain goes on with one that names the gap.
func Open(path string, opts ...Option) (*Log, error) {
	sealer := sealerFrom(opts)
	seq, prev, end, err := tail(path, sealer)
	if err != nil {
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- operator-configured audit-log path, not attacker-controlled
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	l := &Log{f: f, seq: seq, prevHash: prev, sealer: sealer, size: st.Size()}
	if end > l.size { // the last record is whole, and only its newline is missing
		if _, err := f.Write([]byte("\n")); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		l.size = end
	}
	if end < l.size {
		slog.Warn("audit: the log ended in part of a record, as after a power loss - it is cut back to the last whole record",
			"path", path, "bytes_cut", l.size-end)
		l.size, l.torn = end, true
		l.lost, l.lostSince = 1, st.ModTime().UTC()
		if err := l.nameGap(time.Now().UTC()); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("open audit log: %w", err)
		}
	}
	return l, nil
}

// encodeLine renders a record line for the file: plaintext JSON when the sealer
// is off, else base64(sealed(json)). decodeLine inverts it. A line that starts with
// '{' is plaintext (base64 output never does): read as such with the sealer off, and
// refused with it on - the chain's hashes carry no key, so a log rewritten in plaintext
// from the first line would verify. Lines written before the key are sealed once, by
// seal-stores.
func encodeLine(line []byte, sealer cryptostore.Sealer) ([]byte, error) {
	if !sealer.Enabled() {
		return line, nil
	}
	sealed, err := sealer.Seal(line)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(sealed)), nil
}

func decodeLine(line []byte, sealer cryptostore.Sealer) ([]byte, error) {
	if len(line) > 0 && line[0] == '{' {
		if sealer.Enabled() {
			return nil, cryptostore.ErrPlaintext
		}
		return line, nil
	}
	raw, err := base64.StdEncoding.DecodeString(string(line))
	if err != nil {
		return nil, fmt.Errorf("audit: undecodable line: %w", err)
	}
	return sealer.Open(raw)
}

func (l *Log) Record(ctx context.Context, action, subject, role, tenant string, fields map[string]any) {
	// The request id rides in Fields rather than in a new Record column on purpose:
	// Record is hash-chained, and widening the struct would change what every future
	// hash covers for a value that is not always present. Fields is already the place
	// for per-action detail, and `omitempty` keeps records without one byte-identical
	// to the ones this log has always written.
	if id := reqid.FromContext(ctx); id != "" {
		// Copy rather than mutate: callers build these maps inline, but a shared or
		// reused map would otherwise be written to under our lock and read outside it.
		merged := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			merged[k] = v
		}
		merged["request_id"] = id
		fields = merged
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UTC()
	// A failure is logged and counted, never returned, as the database log does: an audit
	// write must not fail the request it records, or making the log unwritable would
	// suppress the trail of whoever did it. It used to be returned from in silence - and
	// the buffered writer kept its first error, so one full disk stopped the log until a
	// restart, while the chain, never advanced past what was written, verified whole.
	if l.lost > 0 {
		// The log writes again: first, what it could not write meanwhile.
		if err := l.nameGap(now); err != nil {
			l.drop(now, action, subject, tenant, err)
			return
		}
	}
	err := l.append(l.chained(now, action, subject, role, tenant, fields))
	if errors.Is(err, errUnencodable) {
		// The record, not the file: a tombstone takes its place, as in the database log, so
		// the who and what survive and an auditor sees an acknowledged gap.
		tomb := l.chained(now, action, subject, role, tenant,
			map[string]any{"audit_error": "the detail of this event could not be stored"})
		if terr := l.append(tomb); terr != nil {
			err = terr
		} else {
			metrics.AuditWriteFailures.WithLabelValues("file", "tombstoned").Inc()
			slog.Error("audit: record detail could not be stored, a tombstone was chained in its place",
				"action", action, "subject", subject, "tenant", tenant, "err", err)
			return
		}
	}
	if err != nil {
		l.drop(now, action, subject, tenant, err)
	}
}

// nameGap chains the record that says how many records were lost, and since when.
func (l *Log) nameGap(now time.Time) error {
	gap := l.chained(now, "audit.gap", "", "", "", map[string]any{
		"records_lost":  l.lost,
		"first_lost_at": l.lostSince.Format(time.RFC3339Nano),
	})
	if err := l.append(gap); err != nil {
		return err
	}
	slog.Warn("audit: the log writes again; a record in the chain names the records it lost",
		"records_lost", l.lost, "first_lost_at", l.lostSince)
	l.lost = 0
	return nil
}

// chained is rec as the next link of the chain: the sequence and back-link after the last
// record written, and the hash over both.
func (l *Log) chained(at time.Time, action, subject, role, tenant string, fields map[string]any) Record {
	rec := Record{
		Seq:      l.seq + 1,
		Time:     at,
		Action:   action,
		Subject:  stripNUL(subject),
		Role:     role,
		Tenant:   stripNUL(tenant),
		Fields:   storableFields(fields),
		PrevHash: l.prevHash,
	}
	rec.Hash = hashRecord(rec)
	return rec
}

// errUnencodable is a record that cannot be written as it is - its fields will not encode -
// whatever the state of the file.
var errUnencodable = errors.New("the record cannot be encoded")

// append writes rec at the end of the file, syncs it, and only then makes it the end of
// the chain. A record is in the file whole or not at all: a write or sync that fails is
// cut back to the last whole record, since the next record appended after a torn line
// would leave every record after it unreadable to Verify and to the next Open.
func (l *Log) append(rec Record) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("%w: %v", errUnencodable, err)
	}
	out, err := encodeLine(line, l.sealer)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if l.torn {
		if err := l.f.Truncate(l.size); err != nil {
			return fmt.Errorf("the file still ends in part of a record that failed, and could not be cut back: %w", err)
		}
		l.torn = false
	}
	out = append(out, '\n')
	_, err = l.f.Write(out)
	if err == nil {
		// Durability: an audit entry that isn't on disk didn't happen - and one whose sync
		// failed may not be on disk, so it is cut back like a failed write.
		err = l.f.Sync()
	}
	if err != nil {
		if terr := l.f.Truncate(l.size); terr != nil {
			l.torn = true
		}
		return err
	}
	l.size += int64(len(out))
	l.seq, l.prevHash = rec.Seq, rec.Hash
	return nil
}

// drop counts a record that was not written; the next record written is preceded by one
// naming how many were lost and since when.
func (l *Log) drop(at time.Time, action, subject, tenant string, err error) {
	if l.lost == 0 {
		l.lostSince = at
	}
	l.lost++
	metrics.AuditWriteFailures.WithLabelValues("file", "lost").Inc()
	slog.Error("audit: record NOT written - the chain names the gap once the log writes again",
		"action", action, "subject", subject, "tenant", tenant, "records_lost", l.lost, "err", err)
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lost > 0 {
		slog.Error("audit: closing with records that were never written; this chain does not say so",
			"records_lost", l.lost, "first_lost_at", l.lostSince)
	}
	return l.f.Close()
}

// storable strips code points a backing store cannot round-trip, so what gets hashed is
// what can actually be persisted.
//
// U+0000 is the case that matters. Go encodes it in JSON as the escape sequence for a NUL
// byte, and PostgreSQL's jsonb rejects that outright (22P05) because its text type cannot
// hold a NUL. The audit fields are attacker-reachable - RequireRole records r.URL.Path on
// a denial, before authentication succeeds, and Go's ServeMux passes a percent-encoded NUL
// straight through into a wildcard segment. So `DELETE /suppressions/x%00` made the INSERT
// fail, and because a rolled-back append consumes no sequence number, the next record took
// the seq the dropped one would have had and the chain re-linked over the hole. The
// verifier then certified a log an unauthenticated attacker had selectively edited.
//
// Stripping here rather than at the SQL layer keeps both backends byte-identical: the file
// log accepts NUL happily, and a log migrated between the two must still verify.
func storable(v any) any {
	switch t := v.(type) {
	case string:
		return stripNUL(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[stripNUL(k)] = storable(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = storable(val)
		}
		return out
	case float64:
		// JSON has no NaN or infinity, and encoding one fails: the record would be lost
		// (the database log tombstones it, and the file log dropped it). Written as text,
		// it is kept, and the same text in both backends.
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return strconv.FormatFloat(t, 'g', -1, 64)
		}
	case float32:
		if f := float64(t); math.IsNaN(f) || math.IsInf(f, 0) {
			return strconv.FormatFloat(f, 'g', -1, 32)
		}
	}
	return v
}

func stripNUL(s string) string {
	if !strings.ContainsRune(s, 0) {
		return s // the overwhelmingly common path, allocation-free
	}
	return strings.ReplaceAll(s, "\x00", "")
}

// storableFields applies storable to a whole field map, returning nil unchanged so a
// record without fields stays byte-identical to the ones already in the log.
func storableFields(fields map[string]any) map[string]any {
	if len(fields) == 0 {
		return fields
	}
	m, _ := storable(fields).(map[string]any)
	return m
}

// hashRecord computes the chain hash over everything but Hash itself.
func hashRecord(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// errDamaged is what to do about a line that is no record, and that no crash cut short: the
// chain is not continued behind it, since every record after it would be one nobody can check.
var errDamaged = errors.New("the log is damaged there, and the engine does not go on from it - if STORE_ENCRYPTION_KEY " +
	"was changed, set the one before; if not, move the file to a safe place and start again, and a new log begins")

// tail returns the last seq + hash in an existing log (0, "" if absent), and where in the
// file the next record goes: after the last whole one and its newline. That is short of the
// file's end when a record cut short follows, and one past it when only the newline is missing.
func tail(path string, sealer cryptostore.Sealer) (seq int64, hash string, end int64, err error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured audit-log path, not attacker-controlled
	if os.IsNotExist(err) {
		return 0, "", 0, nil
	}
	if err != nil {
		return 0, "", 0, err
	}
	defer f.Close()

	var (
		last    Record
		n       int   // the line at hand, counted from one
		read    int64 // the file up to its end
		newline bool  // whether it has one
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		n, line, err := bufio.ScanLines(data, atEOF)
		read += int64(n)
		newline = n > 0 && data[n-1] == '\n'
		return n, line, err
	})
	for sc.Scan() {
		n++
		if line := sc.Bytes(); len(line) > 0 {
			var rec Record
			dec, err := decodeLine(line, sealer)
			if err == nil {
				if err = json.Unmarshal(dec, &rec); err != nil {
					err = fmt.Errorf("corrupt audit log line: %w", err)
				}
			}
			if err != nil {
				// A record is synced with its newline before the next is written, so only a
				// line with no newline behind it can be one cut short. A line the key did not
				// seal is not that, wherever it sits, and nor is a sealed one without the key.
				if errors.Is(err, cryptostore.ErrPlaintext) || errors.Is(err, cryptostore.ErrSealed) {
					return 0, "", 0, fmt.Errorf("line %d: %w", n, err)
				}
				if !newline {
					return last.Seq, last.Hash, end, nil
				}
				return 0, "", 0, fmt.Errorf("line %d: %w: %w", n, err, errDamaged)
			}
			last = rec
		}
		end = read
		if !newline {
			end++
		}
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		return 0, "", 0, fmt.Errorf("line %d: %w: %w", n+1, err, errDamaged)
	} else if err != nil {
		return 0, "", 0, err
	}
	return last.Seq, last.Hash, end, nil
}

// Verify re-walks the chain in path and returns an error at the first record
// whose hash or back-link doesn't match - i.e. evidence of tampering.
func Verify(path string, opts ...Option) (records int, err error) {
	sealer := sealerFrom(opts)
	return verifyFile(path, func(line []byte) ([]byte, error) { return decodeLine(line, sealer) })
}

// verifyFile is Verify with the decoding of each line handed in: seal-stores walks the
// chain with one that also reads the lines written before the key, before it seals them.
func verifyFile(path string, decode func([]byte) ([]byte, error)) (records int, err error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured audit-log path, not attacker-controlled
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, &NotRead{Err: err}
	}
	defer f.Close()

	prev := ""
	var seq int64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		dec, err := decode(line)
		if err != nil {
			return records, fmt.Errorf("record %d: %w", records+1, err)
		}
		var rec Record
		if err := json.Unmarshal(dec, &rec); err != nil {
			return records, fmt.Errorf("record %d: %w", records+1, err)
		}
		if rec.PrevHash != prev {
			return records, fmt.Errorf("record %d (seq %d): broken chain link", records+1, rec.Seq)
		}
		if rec.Seq != seq+1 {
			return records, fmt.Errorf("record %d: seq jumped to %d", records+1, rec.Seq)
		}
		if hashRecord(rec) != rec.Hash {
			return records, fmt.Errorf("record %d (seq %d): hash mismatch (tampered)", records+1, rec.Seq)
		}
		prev = rec.Hash
		seq = rec.Seq
		records++
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		// Something in the file that no record is, and not a file that could not be read.
		return records, fmt.Errorf("record %d: %w", records+1, err)
	} else if err != nil {
		return records, &NotRead{Err: err}
	}
	return records, nil
}

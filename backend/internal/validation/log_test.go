package validation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
)

func rec(pathID string, o Outcome) Record {
	return Record{PathID: pathID, Outcome: o, Source: "test", Tenant: "acme"}
}

func mustPut(t *testing.T, s *Store, r Record) Record {
	t.Helper()
	got, err := s.Put(context.Background(), r)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return got
}

// The point of the append-only log: a write must cost the same whether the store holds
// ten verdicts or ten thousand. The previous format rewrote, re-sorted and re-encrypted
// the whole dataset per verdict, so this ratio grew without bound - and it grew with
// exactly the thing the product asks customers to accumulate.
func TestWriteCostDoesNotGrowWithDatasetSize(t *testing.T) {
	dir := t.TempDir()
	grown := func(name string, n int) *Store {
		s, err := New(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			mustPut(t, s, rec("", Missed)) // Missed accumulates: the store really grows
		}
		return s
	}
	small := grown("small.log", 0)    // holds 0 to 300 while it is measured
	large := grown("large.log", 4600) // 4600 to 4900

	// The two stores are written IN TURN, and each is judged by its median write. A write
	// is one append and an fsync, and fsync latency on a shared CI runner comes in bursts.
	// Measured one window after the other, a burst inside the second moved the mean 7.2x
	// (234µs → 1.68ms) with nothing in the code changed - and a slowdown that outlasts a
	// whole window moves its median too. In turn, a slowdown lands on both stores alike;
	// the regression this guards against lands on the large one only.
	const n = 300
	onSmall, onLarge := make([]time.Duration, n), make([]time.Duration, n)
	timed := func(s *Store) time.Duration {
		start := time.Now()
		mustPut(t, s, rec("", Missed))
		return time.Since(start)
	}
	for i := 0; i < n; i++ {
		onSmall[i] = timed(small)
		onLarge[i] = timed(large)
	}
	median := func(d []time.Duration) time.Duration {
		slices.Sort(d)
		return d[len(d)/2]
	}
	early, late := median(onSmall), median(onLarge)

	if large.liveCountLocked() < 4000 {
		t.Fatalf("store only holds %d records - the test did not grow it", large.liveCountLocked())
	}
	// Measured in turn, correct code reads within a few percent of 1x. The old format was
	// strictly linear, and a full rewrite forced on every write reads 5-8x here even with
	// its fixed cost diluting the ratio - so 3x fails a regression and nothing else.
	if late > 3*early {
		t.Fatalf("median write cost is %v on up to 300 records and %v on ~4600 (%.1fx) - writes are not O(1)",
			early, late, float64(late)/float64(early))
	}
	t.Logf("median write: %v on up to 300 records, %v on ~4600", early, late)
}

// Replay must reproduce the live store exactly, including the replacement rule (a new
// path-scoped verdict supersedes the previous one for that path) and deletions.
func TestLogRoundTripsThroughReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.log")

	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, rec("ap-1", Confirmed))
	mustPut(t, s, rec("ap-2", Refuted))
	mustPut(t, s, rec("ap-1", Partial)) // supersedes the ap-1 verdict above
	doomed := mustPut(t, s, rec("ap-3", Confirmed))
	mustPut(t, s, rec("", Missed))
	if err := s.Delete(context.Background(), "acme", doomed.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	before, _ := s.List(context.Background(), "acme")

	reloaded, err := New(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	after, _ := reloaded.List(context.Background(), "acme")

	if len(before) != len(after) {
		t.Fatalf("reloaded %d records, live store had %d", len(after), len(before))
	}
	bj, _ := json.Marshal(before)
	aj, _ := json.Marshal(after)
	if string(bj) != string(aj) {
		t.Errorf("reloaded state differs from live state:\n live: %s\n disk: %s", bj, aj)
	}
	for _, r := range after {
		if r.ID == doomed.ID {
			t.Error("a deleted verdict came back after reload")
		}
		if r.PathID == "ap-1" && r.Outcome != Partial {
			t.Errorf("ap-1 reloaded as %q, want the superseding verdict %q", r.Outcome, Partial)
		}
	}
}

// Encryption at rest still applies, now per line. The file must not contain plaintext,
// and must reload with the same key.
func TestLogStaysSealedAtRest(t *testing.T) {
	sealer, err := cryptostore.New(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "v.log")

	s, err := New(path, WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	mustPut(t, s, Record{PathID: "ap-secret", Outcome: Confirmed, Source: "test",
		Tenant: "acme", Evidence: "TOTALLY-SECRET-EVIDENCE"})

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "TOTALLY-SECRET-EVIDENCE") || strings.Contains(string(raw), "ap-secret") {
		t.Fatal("verdict contents are readable on disk despite a sealer")
	}

	reloaded, err := New(path, WithSealer(sealer))
	if err != nil {
		t.Fatalf("reload with the same key: %v", err)
	}
	if got, _ := reloaded.List(context.Background(), "acme"); len(got) != 1 || got[0].Evidence != "TOTALLY-SECRET-EVIDENCE" {
		t.Fatalf("sealed round-trip lost the record: %+v", got)
	}
}

// Existing deployments hold v1 files. They must keep loading, and loading must not
// rewrite them - an operator who starts and stops the binary should find the file as
// they left it. Migration happens on the first write.
func TestLegacyFileLoadsAndMigratesOnFirstWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.json")

	legacy := fileShape{Records: []Record{
		{ID: "vd-old1", PathID: "ap-1", Tenant: "acme", Outcome: Confirmed, Source: "legacy", TestedAt: time.Now().UTC()},
		{ID: "vd-old2", PathID: "ap-2", Tenant: "acme", Outcome: Refuted, Source: "legacy", TestedAt: time.Now().UTC()},
	}}
	b, _ := json.MarshalIndent(legacy, "", "  ")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := New(path)
	if err != nil {
		t.Fatalf("loading a v1 file: %v", err)
	}
	if got := lenOf(s.List(context.Background(), "acme")); got != 2 {
		t.Fatalf("loaded %d legacy records, want 2", got)
	}
	if after, _ := os.ReadFile(path); string(after) != string(b) {
		t.Error("loading rewrote the file - load must be read-only")
	}

	mustPut(t, s, rec("ap-3", Confirmed))

	after, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(after), logMagicV2) {
		t.Fatalf("first write did not migrate the file to v2: %.40q", after)
	}
	reloaded, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := lenOf(reloaded.List(context.Background(), "acme")); got != 3 {
		t.Fatalf("after migration the store holds %d records, want 3 (2 legacy + 1 new)", got)
	}
}

// 1.44.1 kept each report of a missed route, and these are the lines it wrote for two of one route,
// the second of them deleted. A log that is read back must not lose the first.
func TestALogOfAnEarlierReleaseKeepsItsMissedRoutes(t *testing.T) {
	log := logMagicV2 + "\n"
	for _, line := range []string{
		`{"op":"put","rec":{"id":"vd-23d80969c027","tenant":"default","outcome":"missed","source":"bas","route":"web -\u003e db","tested_at":"2026-12-30T19:28:16.449614Z"}}`,
		`{"op":"put","rec":{"id":"vd-77b6ca869864","tenant":"default","outcome":"missed","source":"bas","route":"web -\u003e db","tested_at":"2026-12-30T19:28:16.453659Z"}}`,
		`{"op":"del","tenant":"default","id":"vd-77b6ca869864"}`,
	} {
		log += base64.StdEncoding.EncodeToString([]byte(line)) + "\n"
	}
	path := filepath.Join(t.TempDir(), "v.log")
	if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := s.List(context.Background(), "default")
	if m, _ := s.Metrics(context.Background(), "default"); len(list) != 1 || list[0].ID != "vd-23d80969c027" || m.Missed != 1 {
		t.Errorf("the log has %+v and counts %d missed, want the first report and 1", list, m.Missed)
	}
}

// Compaction has to actually run, or replay cost grows without bound even though each
// individual write is cheap.
func TestLogCompactsAsItGrows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.log")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}

	// Re-verdicting the same path repeatedly: each write appends an event but the live
	// set stays at one record, which is the worst case for log drift.
	for i := 0; i < 500; i++ {
		mustPut(t, s, rec("ap-1", Confirmed))
	}
	if live := s.liveCountLocked(); live != 1 {
		t.Fatalf("live set is %d, want 1 - the replacement rule did not apply", live)
	}
	if s.logEvents > compactThreshold(1) {
		t.Fatalf("log holds %d events for 1 live record - compaction never ran", s.logEvents)
	}

	reloaded, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := lenOf(reloaded.List(context.Background(), "acme")); got != 1 {
		t.Fatalf("compacted log replays to %d records, want 1", got)
	}
}

// A crash during an append leaves a partial final line. That event never completed, so
// dropping it is correct - and the records before it must survive.
func TestTornFinalLineIsTolerated(t *testing.T) {
	const half = "dGhpcyBpcyBhIHRvcn"
	for name, torn := range map[string]func(log string) string{
		"half a line":              func(log string) string { return log + half },
		"all but the last newline": func(log string) string { return strings.TrimSuffix(log, "\n") },
		"half a line that an earlier release wrote on to": func(log string) string { return log + half + "dGhlIG5leHQgb25l\n" },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v.log")
			s, err := New(path)
			if err != nil {
				t.Fatal(err)
			}
			mustPut(t, s, rec("ap-1", Confirmed))
			mustPut(t, s, rec("ap-2", Confirmed))

			if err := os.WriteFile(path, []byte(torn(string(mustRead(t, path)))), 0o600); err != nil {
				t.Fatal(err)
			}

			reloaded, err := New(path)
			if err != nil {
				t.Fatalf("a torn tail made the whole store unreadable: %v", err)
			}
			if got := lenOf(reloaded.List(context.Background(), "acme")); got != 2 {
				t.Fatalf("recovered %d records after a torn tail, want 2", got)
			}

			// The next one is not written on to what is left of the line: it would be lost with it, and
			// with one more after it the log would be refused at the next start.
			for i, id := range []string{"ap-3", "ap-4"} {
				mustPut(t, reloaded, rec(id, Confirmed))
				again, err := New(path)
				if err != nil {
					t.Fatalf("the log is unreadable after %d more: %v", i+1, err)
				}
				if got := lenOf(again.List(context.Background(), "acme")); got != 3+i {
					t.Errorf("%d more were recorded, and %d are there after a restart, want %d", i+1, got, 3+i)
				}
			}
		})
	}
}

// Corruption in the MIDDLE is not a torn write. Loading a silent subset of someone's
// calibration evidence and then grading a model against it is the failure this package
// exists to prevent, so it must be an error.
func TestMidFileCorruptionIsAnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.log")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		mustPut(t, s, rec("", Missed))
	}

	lines := strings.Split(string(mustRead(t, path)), "\n")
	lines[2] = "!!!! not base64 !!!!"
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := New(path); err == nil {
		t.Fatal("a corrupted line in the middle of the log loaded silently")
	}
}

// away takes the directory of a store away and leaves a file in its place, so that nothing can
// be written there, by root either. What it returns brings the directory back.
func away(t *testing.T, dir string) (back func()) {
	t.Helper()
	if err := errors.Join(os.Rename(dir, dir+".away"), os.WriteFile(dir, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.Remove(dir), os.Rename(dir+".away", dir)); err != nil {
			t.Fatal(err)
		}
	}
}

// A verdict that cannot be written is refused, and does not count. It used to count from then
// on, though its sender was told that it had failed, until a restart took it back in silence.
func TestAVerdictThatCannotBeSavedDoesNotCount(t *testing.T) {
	ctx := context.Background()
	for name, first := range map[string][]Record{
		"a new store": nil, "a log": {rec("ap-1", Confirmed), rec("ap-2", Confirmed)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "stores")
			path := filepath.Join(dir, "v.log")
			s, err := New(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range first {
				mustPut(t, s, r)
			}
			held := func() string {
				list, _ := s.List(ctx, "acme")
				b, _ := json.Marshal(list)
				return string(b)
			}
			before := held()
			if len(first) == 0 {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			back := away(t, dir)
			for range 2 {
				if _, err := s.Put(ctx, rec("ap-1", Refuted)); err == nil || !strings.Contains(err.Error(), path) {
					t.Errorf("a verdict with nowhere to go: %v, want an error that names %s", err, path)
				}
			}
			if list, _ := s.List(ctx, "acme"); len(list) > 0 {
				if err := s.Delete(ctx, "acme", list[0].ID); err == nil || errors.Is(err, ErrNotFound) {
					t.Errorf("deleting one: %v, want the store's error", err)
				}
			}
			if got := held(); got != before {
				t.Errorf("after the refusals the store holds\n%s\nwant what it held:\n%s", got, before)
			}

			// The next one that can be written is saved with everything that was in force.
			back()
			mustPut(t, s, rec("ap-3", Partial))
			after := held()
			if s, err = New(path); err != nil {
				t.Fatal(err)
			}
			if got := held(); got != after || strings.Contains(got, string(Refuted)) || strings.Count(got, `"id"`) != len(first)+1 {
				t.Errorf("after a restart the store holds\n%s\nand held\n%s", got, after)
			}
		})
	}
}

// Shortening the log is housekeeping. When it fails the verdict that set it off is saved all
// the same, and its sender used to be told that it was not.
func TestAVerdictIsSavedThoughTheLogCannotBeShortened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.log")
	sealer := &failAfterSealer{n: 1 << 20}
	s, err := New(path, WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	for s.logEvents <= compactThreshold(1)-1 {
		mustPut(t, s, rec("ap-1", Confirmed))
	}
	sealer.n = 1 // the verdict itself, and not the rewrite it sets off
	last := mustPut(t, s, rec("ap-1", Refuted))
	sealer.n = 1 << 20
	if s, err = New(path, WithSealer(sealer)); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := s.Get(context.Background(), "acme", "ap-1"); !ok || got.ID != last.ID {
		t.Errorf("after a restart the verdict is %+v (found %v), want the last one", got, ok)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

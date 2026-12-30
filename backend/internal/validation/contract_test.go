package validation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Both backends must satisfy the same contract.
var (
	_ Verdicts = (*Store)(nil)
	_ Verdicts = (*PGStore)(nil)
)

// aFile opens one file, again each time it is called, as a restart does.
func aFile(t *testing.T) (open func() Verdicts) {
	path := filepath.Join(t.TempDir(), "verdicts.log")
	return func() Verdicts {
		s, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestTheFileKeepsWhatEachSourceFound(t *testing.T) {
	open := aFile(t)
	eachSourceKeepsWhatItFound(t, open)

	// Shortened, the log has a line for each verdict there is, in the order of their ids.
	ctx, s := context.Background(), open().(*Store)
	before, _ := s.List(ctx, "acme")
	if err := s.compact(); err != nil {
		t.Fatal(err)
	}
	if after, _ := open().List(ctx, "acme"); len(before) != 5 || !reflect.DeepEqual(after, before) {
		t.Errorf("the shortened log has\n%+v\nand the store had\n%+v", after, before)
	}

	// The log of an earlier release, which kept one verdict for a path, whoever sent it. With the last
	// one deleted there was none, and a restart does not bring back the one before it.
	of := func(source string) Record {
		return Record{Tenant: "of old", PathID: "ap-1", Outcome: Confirmed, Source: source}
	}
	mustPut(t, s, of("bas"))
	last := mustPut(t, s, of("ana"))
	for _, s := range []Verdicts{s, open()} {
		if list, _ := s.List(ctx, "of old"); len(list) != 1 || list[0].ID != last.ID {
			t.Errorf("of old there are %+v, want the last one alone", list)
		}
	}
	if err := s.Delete(ctx, "of old", last.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := open().List(ctx, "of old"); len(list) != 0 {
		t.Errorf("deleted of old, and there are %+v", list)
	}
}

func TestTheTableKeepsWhatEachSourceFound(t *testing.T) {
	pg := pgStore(t)
	eachSourceKeepsWhatItFound(t, func() Verdicts {
		s, err := NewPG(pg.db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// Of the verdicts on one path the newest counts, whoever sent it. What another source found stays
// beside it: the next report of that source is filed by it (TestedBy), and it counts again when the
// newest is deleted. Both stores say so, and say the same after a restart.
func eachSourceKeepsWhatItFound(t *testing.T, open func() Verdicts) {
	ctx, s := context.Background(), open()
	day := 0
	put := func(path, source string, o Outcome, by string) Record {
		t.Helper()
		day++
		r, err := s.Put(ctx, Record{Tenant: "acme", PathID: path, Outcome: o, Source: source, PredictedBy: by,
			TestedAt: time.Date(2026, 3, day, 8, 0, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	says := func(when, path, want string) {
		t.Helper()
		for who, s := range map[string]Verdicts{"the store": s, "after a restart, the store": open()} {
			one, _, err := s.Get(ctx, "acme", path)
			list, listErr := s.List(ctx, "acme")
			m, sumErr := s.Metrics(ctx, "acme")
			if err := errors.Join(err, listErr, sumErr); err != nil {
				t.Fatal(err)
			}
			if of := Current(list)[path]; of.ID != one.ID {
				t.Errorf("%s: %s has %+v for the page of the path, and %+v for the list", when, who, one, of)
			}
			found := map[string]Outcome{}
			for _, source := range []string{"bas", "ana"} {
				for _, r := range TestedBy(list, source, ScopePath) {
					if r.PathID == path {
						found[source] = r.Outcome
					}
				}
			}
			got := fmt.Sprintf("%s %s, found %v, counted %d+%d, apart %d", one.Outcome, one.Source, found, m.Confirmed, m.Refuted, m.Unlisted)
			if got != want {
				t.Errorf("%s: %s says %q, want %q", when, who, got, want)
			}
		}
	}

	put("ap-1", "bas", Confirmed, PredictedByEngine)
	newest := put("ap-1", "ana", Refuted, PredictedByEngine)
	says("two sources", "ap-1", "refuted ana, found map[ana:refuted bas:confirmed], counted 0+1, apart 0")
	if err := s.Delete(ctx, "acme", newest.ID); err != nil {
		t.Fatal(err)
	}
	says("the newest deleted", "ap-1", "confirmed bas, found map[bas:confirmed], counted 1+0, apart 0")
	put("ap-1", "ana", Confirmed, PredictedByEngine)
	put("ap-1", "bas", Refuted, PredictedByEngine)
	says("both once more", "ap-1", "refuted bas, found map[ana:confirmed bas:refuted], counted 0+1, apart 0")

	// A path that was closed already when somebody walked it. The next test says that it is mended, and
	// nothing of the path as it was.
	put("ap-2", "bas", Confirmed, PredictedBySender)
	put("ap-2", "bas", Refuted, PredictedBySender)
	says("one source on a closed path", "ap-2", "confirmed bas, found map[bas:refuted], counted 0+1, apart 1")

	// A missed route that is reported twice counts once. Without the newer report the older one counts.
	report := func() Record {
		t.Helper()
		day++
		r, err := s.Put(ctx, Record{Tenant: "acme", Outcome: Missed, Source: "bas", Route: "web -> db",
			TestedAt: time.Date(2026, 3, day, 8, 0, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	missed := func(when string, reports int) {
		t.Helper()
		for who, s := range map[string]Verdicts{"the store": s, "after a restart, the store": open()} {
			list, err := s.List(ctx, "acme")
			m, sumErr := s.Metrics(ctx, "acme")
			if err := errors.Join(err, sumErr); err != nil {
				t.Fatal(err)
			}
			held := len(slices.DeleteFunc(list, func(r Record) bool { return r.Outcome != Missed }))
			if held != reports || m.Missed != 1 {
				t.Errorf("%s: %s holds %d reports of the missed route and counts %d, want %d and 1", when, who, held, m.Missed, reports)
			}
		}
	}
	report()
	newest = report()
	missed("reported twice", 2)
	if err := s.Delete(ctx, "acme", newest.ID); err != nil {
		t.Fatal(err)
	}
	missed("the newer report deleted", 1)
}

func TestTheFileCountsAnAssetOnce(t *testing.T) {
	open := aFile(t)
	anAssetCountsOnce(t, open)
	ctx, s := context.Background(), open().(*Store)
	before, _ := s.Metrics(ctx, "acme")
	if err := s.compact(); err != nil {
		t.Fatal(err)
	}
	if after, _ := open().Metrics(ctx, "acme"); after != before {
		t.Errorf("the shortened log counts %+v, and the store counted %+v", after, before)
	}
}

func TestTheTableCountsAnAssetOnce(t *testing.T) {
	pg := pgStore(t)
	anAssetCountsOnce(t, func() Verdicts {
		s, err := NewPG(pg.db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// A test of an asset names one of the paths to it, and another one once that is fixed. It is one test
// of one asset all the same, and its last outcome counts. The engine writes the asset down for a path
// that it lists. For one that is closed the earlier verdicts on that path know it.
func anAssetCountsOnce(t *testing.T, open func() Verdicts) {
	ctx, s := context.Background(), open()
	for week, tc := range []struct {
		when string
		r    Record
		want string
	}{
		{"by an earlier release", Record{PathID: "ap-1", Outcome: Confirmed}, "1+0, apart 0"},
		{"by it, and another source", Record{PathID: "ap-1", Outcome: Refuted, Source: "ana"}, "0+1, apart 0"},
		{"by one of its paths", Record{PathID: "ap-1", Outcome: Confirmed, PredictedBy: PredictedByEngine, AssetID: "db-eu"}, "1+0, apart 0"},
		{"once that one is fixed", Record{PathID: "ap-2", Outcome: Confirmed, PredictedBy: PredictedByEngine, AssetID: "db-eu"}, "1+0, apart 0"},
		{"once nothing reaches it", Record{PathID: "ap-2", Outcome: Refuted, PredictedBy: PredictedBySender}, "1+0, apart 1"},
		{"and a week later", Record{PathID: "ap-2", Outcome: Refuted, PredictedBy: PredictedBySender}, "1+0, apart 1"},
		{"by the first path again, closed", Record{PathID: "ap-1", Outcome: Refuted, PredictedBy: PredictedByEngine}, "0+1, apart 1"},
		{"another asset", Record{PathID: "ap-3", Outcome: Confirmed, PredictedBy: PredictedByEngine, AssetID: "db-us"}, "1+1, apart 1"},
		{"one whose id no table can hold", Record{PathID: "ap-4", Outcome: Confirmed, PredictedBy: PredictedByEngine, AssetID: "db\x00"}, "2+1, apart 1"},
	} {
		tc.r.Tenant, tc.r.Scope, tc.r.TestedAt = "acme", ScopeTarget, time.Date(2026, 3, 1+week, 8, 0, 0, 0, time.UTC)
		tc.r.Source = cmp.Or(tc.r.Source, "bas")
		if _, err := s.Put(ctx, tc.r); err != nil {
			t.Fatalf("%s: %v", tc.when, err)
		}
		for who, s := range map[string]Verdicts{"the store": s, "after a restart, the store": open()} {
			m, err := s.Metrics(ctx, "acme")
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%d+%d, apart %d", m.Confirmed, m.Refuted, m.Unlisted); got != tc.want {
				t.Errorf("%s: %s counts %s, want %s", tc.when, who, got, tc.want)
			}
		}
	}
	list, err := s.List(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	var tested []string
	for _, r := range TestedBy(list, "bas", ScopeTarget) {
		tested = append(tested, r.PathID+" "+r.AssetID)
	}
	if want := []string{"ap-4 ", "ap-3 db-us", "ap-1 db-eu"}; !slices.Equal(tested, want) {
		t.Errorf("the last test of each asset is %q, want %q", tested, want)
	}
}

func TestTheMarkOfTheTableMovesWithEveryWrite(t *testing.T) {
	pg := pgStore(t)
	markMovesWithEveryWrite(t, func() Verdicts {
		s, err := NewPG(pg.db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})

	// The KEV hold-out gives its verdicts an id. When two replicas grade the same forecasts, the second
	// writes them again, all with one time.
	ctx, before := context.Background(), ""
	for day := 1; day <= 2; day++ {
		for _, id := range []string{"vd-1", "vd-2"} {
			if _, err := pg.Put(ctx, Record{
				ID: id, Tenant: "initech", Outcome: Refuted, Scope: ScopeEdge, Source: "kev-holdout",
				TestedAt: time.Date(2026, 3, day, 8, 0, 0, 0, time.UTC),
			}); err != nil {
				t.Fatal(err)
			}
			mark, err := pg.Mark(ctx, "initech")
			if err != nil || mark == before {
				t.Errorf("%s written for the %d. time: the mark is %q (%v), as before", id, day, mark, err)
			}
			before = mark
		}
	}
}

// The open pages load everything again when the mark moves. One that stood still after a write would
// leave them on what it replaced, and one that moved by itself, or was another on each replica, would
// have them load at every poll. open gives the same verdicts to another replica.
func markMovesWithEveryWrite(t *testing.T, open func() Verdicts) {
	ctx, s := context.Background(), open()
	seen := map[string]string{}
	moved := func(what string) {
		t.Helper()
		mark, err := s.Mark(ctx, "acme")
		if err != nil {
			t.Fatal(err)
		}
		if before, known := seen[mark]; known {
			t.Errorf("after %s the mark is %q, as after %s", what, mark, before)
		}
		seen[mark] = what
		for who, asked := range map[string]Verdicts{"asked again, it": s, "another replica": open()} {
			if got, err := asked.Mark(ctx, "acme"); err != nil || got != mark {
				t.Errorf("after %s the mark is %q, and %s says %q (%v)", what, mark, who, got, err)
			}
		}
	}
	put := func(day int, r Record) Record {
		t.Helper()
		r.TestedAt = time.Date(2026, 3, day, 8, 0, 0, 0, time.UTC)
		r, err := s.Put(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	forecast := Record{Tenant: "acme", Outcome: Refuted, Scope: ScopeEdge, Source: "kev-holdout", Route: "CVE-2026-0001"}

	if mark, err := s.Mark(ctx, "acme"); mark != "" || err != nil {
		t.Errorf("with no verdicts the mark is %q (%v), want none", mark, err)
	}
	put(1, verdict("acme", "ap-1", Confirmed))
	moved("a verdict")
	put(4, verdict("acme", "ap-2", Confirmed))
	moved("one on another path")
	put(5, verdict("acme", "ap-1", Confirmed))
	moved("the same result again")
	put(5, verdict("acme", "ap-1", Refuted))
	moved("another in the place of the newest, with its time")
	put(3, verdict("acme", "ap-2", Refuted))
	moved("one that is dated before the newest")
	graded := put(2, forecast)
	moved("a graded forecast")

	put(6, verdict("globex", "ap-1", Confirmed))
	if mark, _ := s.Mark(ctx, "acme"); seen[mark] != "a graded forecast" {
		t.Errorf("a verdict of another tenant moved the mark to %q", mark)
	}
	if err := s.Delete(ctx, "acme", graded.ID); err != nil {
		t.Fatal(err)
	}
	put(1, forecast)
	moved("one deleted and one recorded between two polls")
	put(5, Record{Tenant: "acme", Outcome: Missed, Source: "tester", Route: "vpn -> db"})
	moved("a missed route")
}

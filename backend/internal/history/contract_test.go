package history

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Both backends must satisfy the same contract.
var (
	_ Temporal = (*Store)(nil)
	_ Temporal = (*PGStore)(nil)
)

// onBothBackends runs a test on the file store and, where there is a database, on the
// PostgreSQL one. Each reads the time from now.
func onBothBackends(t *testing.T, run func(t *testing.T, s Temporal, now *time.Time)) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	t.Run("file", func(t *testing.T) {
		now := start
		run(t, storeAt(t, &now), &now)
	})
	t.Run("postgres", func(t *testing.T) {
		now, s := start, pgStore(t)
		s.now = func() time.Time { return now }
		run(t, s, &now)
	})
}

// restarted is the store as the next process opens it.
func restarted(t *testing.T, s Temporal) Temporal {
	t.Helper()
	switch s := s.(type) {
	case *Store:
		s.path = filepath.Join(t.TempDir(), "history.json")
		s.flush()
		next, err := New(s.path)
		if err != nil {
			t.Fatal(err)
		}
		next.now = s.now
		return next
	case *PGStore:
		next, err := NewPG(s.db, s.sampleEvery, s.maxPoints)
		if err != nil {
			t.Fatal(err)
		}
		next.now = s.now
		return next
	}
	t.Fatalf("no restart for %T", s)
	return nil
}

// A path that a likelier one hides is open still: it keeps its record, and with it its age,
// and nobody is told that it was resolved. It used to be closed there and reopened when it
// came back: a resolution in the MTTR that never happened, and an age that began again.
func TestAHiddenPathStaysOpenWithItsAge(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		start := *now
		later := func() time.Time { *now = now.Add(time.Hour); return *now }
		isOpen := func(when string, want ...string) {
			t.Helper()
			recs, err := s.Open(tenant)
			var got []string
			for _, rec := range recs {
				got = append(got, rec.ID+": "+rec.Legs)
			}
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s, open: %q %v, want %q", when, got, err, want)
			}
		}
		get := func(id string) PathRecord {
			t.Helper()
			rec, ok, err := s.Get(tenant, id)
			if !ok || err != nil {
				t.Fatalf("no record of %s: %v", id, err)
			}
			return rec
		}

		s.ObservePass(tenant, []Observation{{ID: "a", Legs: "1 2 3"}, {ID: "b", Legs: "4"}}, 30)
		isOpen("after the first pass", "a: 1 2 3", "b: 4")

		// c overtakes a; b is closed.
		second := later()
		s.ObservePass(tenant, []Observation{{ID: "c", Legs: "5"}, {ID: "a", Hidden: true}}, 20)
		if a := get("a"); !a.Open || a.ResolvedAt != nil || a.Reopens != 0 || !a.FirstSeen.Equal(start) || !a.LastSeen.Equal(start) {
			t.Errorf("the hidden path is %+v, want it open since %v and last seen then", a, start)
		}
		isOpen("with a hidden", "a: 1 2 3", "c: 5")
		if st := s.Stats(tenant); st.OpenPaths != 1 || st.ResolvedPaths != 1 || st.MTTRSeconds != 3600 ||
			st.OldestOpenSince == nil || !st.OldestOpenSince.Equal(start) {
			t.Errorf("stats with a hidden path: %+v, want 1 path listed, 1 resolved after an hour, and the oldest open since %v", st, start)
		}
		if trend := s.Trend(tenant, 0); len(trend) != 2 || trend[1].CriticalPaths != 1 || !trend[1].At.Equal(second) {
			t.Errorf("the trend is %+v, want the 1 path the pass listed as its last point", trend)
		}

		// c is closed, and a is listed again.
		third := later()
		s.ObservePass(tenant, []Observation{{ID: "a", Legs: "1 2 9"}}, 10)
		if a := get("a"); !a.Open || a.Reopens != 0 || !a.FirstSeen.Equal(start) || !a.LastSeen.Equal(third) {
			t.Errorf("the path that is back is %+v, want it open since %v and never reopened", a, start)
		}
		isOpen("with a back", "a: 1 2 9")

		// And a path that is not even hidden is resolved, with the age it had all along.
		fourth := later()
		s.ObservePass(tenant, nil, 0)
		if a := get("a"); a.Open || a.ResolvedAt == nil || !a.ResolvedAt.Equal(fourth) || !a.FirstSeen.Equal(start) {
			t.Errorf("the closed path is %+v, want it resolved at %v after 3 hours", a, fourth)
		}
		isOpen("with every path closed")

		// One recorded without its legs, by an earlier release, says so.
		s.ObservePass(tenant, []Observation{{ID: "d"}}, 5)
		isOpen("with a path of no legs", "d: ")
	})
}

// A path listed only because a likelier one is suppressed or refuted has a record like any
// other: its age is shown where it is listed. The trend does not count it. A decision opens no
// path, and must not read as one that did.
func TestAPathListedForADecisionIsNotInTheTrend(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		s.ObservePass(tenant, []Observation{{ID: "a"}, {ID: "b", Beside: true}}, 30)
		if rec, ok, _ := s.Get(tenant, "b"); !ok || !rec.Open || !rec.FirstSeen.Equal(*now) {
			t.Errorf("the record of the path is %+v (%v), want it open since %v", rec, ok, *now)
		}
		if st := s.Stats(tenant); st.OpenPaths != 2 {
			t.Errorf("%d paths open, want the 2 that are listed", st.OpenPaths)
		}
		if trend := s.Trend(tenant, 0); len(trend) != 1 || trend[0].CriticalPaths != 1 {
			t.Errorf("the trend is %+v, want 1 path in its one point", trend)
		}
	})
}

// A pass is recorded before its simulation, which can take minutes. The trend has no point for it
// until its risk is known: one that carried another pass's would show a risk that never was.
func TestAPassIsRecordedBeforeItsRiskIsKnown(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		if err := s.ObservePass(tenant, obs("a"), RiskLater); err != nil {
			t.Fatal(err)
		}
		if rec, ok, err := s.Get(tenant, "a"); err != nil || !ok || !rec.Open || !rec.FirstSeen.Equal(*now) {
			t.Errorf("the record of the path is %+v (%v, %v), want it open since %v", rec, ok, err, *now)
		}
		if trend := s.Trend(tenant, 0); len(trend) != 0 {
			t.Errorf("the trend is %+v before the risk is known, want no point", trend)
		}
		*now = now.Add(5 * time.Minute)
		s.SampleTrend(tenant, 1, 40)
		if trend := s.Trend(tenant, 0); len(trend) != 1 || trend[0].CriticalPaths != 1 || trend[0].RiskPct != 40 {
			t.Errorf("the trend is %+v, want 1 path at 40%% in its one point", trend)
		}
	})
}

// Where no path is open, a pass found none or there was no pass yet: the paths of the next one are news
// after the first, and none after the second. The trend cannot tell the two apart. It has points of
// passes that were not recorded, and forgets the oldest.
func TestATenantIsKnownFromItsFirstPassOn(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, _ *time.Time) {
		known := func(when, tenant string, want bool) {
			t.Helper()
			if got, err := s.Known(tenant); err != nil || got != want {
				t.Errorf("%s: %q is known: %v (%v), want %v", when, tenant, got, err, want)
			}
		}
		known("nothing recorded", "acme", false)
		s.SampleTrend("acme", 3, 40)
		s.SampleCalibration("acme", 0.2, 0.1, 5)
		known("a point of the trends alone", "acme", false)
		s = restarted(t, s)
		known("and after a restart", "acme", false)
		if err := s.ObservePass("acme", nil, RiskLater); err != nil {
			t.Fatal(err)
		}
		known("a pass that found no path", "acme", true)
		known("the pass of another tenant", "globex", false)
		if err := s.ObservePass("", obs("a"), RiskLater); err != nil {
			t.Fatal(err)
		}
		known("the default tenant", "default", true)
		s = restarted(t, s)
		known("a restart after the pass", "acme", true)
		known("and the other tenant", "globex", false)
	})
}

// The record of a path says whether it was suppressed or refuted when a pass last listed it. Hidden, it
// keeps that; closed, it says nothing.
func TestAnOpenPathIsRecordedAsDecidedOn(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		pass := func(when, want string, open ...Observation) {
			t.Helper()
			*now = now.Add(time.Hour)
			if err := s.ObservePass("acme", open, RiskLater); err != nil {
				t.Fatal(err)
			}
			s = restarted(t, s)
			recs, err := s.Open("acme")
			if err != nil {
				t.Fatal(err)
			}
			listed, got := Listed(recs), ""
			for _, rec := range recs {
				got += rec.ID
				if rec.Decided {
					got += " decided"
				}
				if !slices.ContainsFunc(listed, func(l PathRecord) bool { return l.ID == rec.ID }) {
					got += " hidden"
				}
				got += ", "
			}
			if got != want {
				t.Errorf("%s: open are %q, want %q", when, got, want)
			}
		}
		a, b, hiddenA := Observation{ID: "a", Decided: true}, Observation{ID: "b", Beside: true}, Observation{ID: "a", Hidden: true}
		pass("a is suppressed, and b behind it is not", "a decided, b, ", a, b)
		pass("c hides a", "a decided hidden, c, ", hiddenA, Observation{ID: "c"})
		pass("a is back", "a decided, ", a)
		pass("the suppression ended", "a, ", Observation{ID: "a"})
		pass("a is suppressed again, and named twice", "a decided, ", Observation{ID: "a"}, a)
		pass("a is closed", "")
		if rec, ok, err := s.Get("acme", "a"); !ok || err != nil || rec.Decided {
			t.Errorf("the closed path is %+v (%v, %v), want it recorded and not as decided on", rec, ok, err)
		}
	})
}

// The MTTR is a mean over repairs, not over paths: what a repair took stays in it when the path
// comes back. A path's record has its last opening alone, and the mean was taken from the
// records, so it lost a slow repair as soon as somebody undid it, and got better for it.
func TestARepairStaysInTheMTTRWhenThePathComesBack(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		pass := func(after time.Duration, open ...string) {
			*now = now.Add(after)
			s.ObservePass(tenant, obs(open...), 10)
		}
		mttr := func(when string, hours ...float64) {
			t.Helper()
			var want float64
			for _, h := range hours {
				want += h * 3600 / float64(len(hours))
			}
			if st := s.Stats(tenant); st.MTTRCount != len(hours) || st.ResolvedPaths != len(hours) || math.Abs(st.MTTRSeconds-want) > 1e-6 {
				t.Errorf("%s: an MTTR of %.1f h over %d, and %d resolved, want %.1f h over %d",
					when, st.MTTRSeconds/3600, st.MTTRCount, st.ResolvedPaths, want/3600, len(hours))
			}
		}
		pass(0, "a", "b", "c")
		mttr("nothing repaired")
		pass(10*time.Hour, "b", "c")
		pass(190 * time.Hour)
		mttr("three repaired", 10, 200, 200)
		pass(time.Hour, "b", "c")
		mttr("the two slow ones are back", 10, 200, 200)
		pass(time.Hour)
		mttr("and repaired again, in an hour", 10, 200, 200, 1, 1)
	})
}

// The clock of a host that starts an hour fast is set back while the engine runs. What was
// dated by it lies ahead: a path was resolved before it was first seen, which made the MTTR
// negative, and the trend stood still until the clock had caught up with its last point.
func TestAClockThatIsSetBack(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		later := func(after time.Duration, o ...Observation) {
			*now = now.Add(after)
			s.SampleCalibration(tenant, 0.2, 0.1, 5)
			s.ObservePass(tenant, o, 50)
		}
		a, b, c, hidden := Observation{ID: "a"}, Observation{ID: "b"}, Observation{ID: "c", Decided: true}, Observation{ID: "c", Hidden: true}
		start := *now
		later(0, a, c)
		later(10*time.Hour, a, c)
		later(2*time.Minute, a, b, c)
		later(2*time.Minute, a, b, hidden)

		later(-time.Hour, a, b, hidden)
		back := *now
		for range 10 {
			later(2*time.Minute, a, b, hidden)
		}
		if st := s.Stats(tenant); st.OpenPaths != 2 || st.OldestOpenSince == nil || !st.OldestOpenSince.Equal(start) {
			t.Errorf("with the clock right again: %+v, want the 2 paths listed, and the oldest open since %v", st, start)
		}
		if rec, _, err := s.Get(tenant, "c"); err != nil || !rec.Open || !rec.Decided || rec.LastSeen.After(back) {
			t.Errorf("the hidden path is %+v (%v), want it open, decided on as when it was listed, and not seen later than now", rec, err)
		}
		trend, calibration := s.Trend(tenant, 0), s.CalibrationTrend(tenant, 0)
		if len(trend) != 12 || !trend[1].At.Equal(back) || !trend[11].At.Equal(*now) {
			t.Errorf("the trend is %+v, want its first point, none that lies ahead, and one for each of the 11 passes since the clock was set", trend)
		}
		if len(calibration) != 12 || !calibration[1].At.Equal(back) || !calibration[11].At.Equal(*now) {
			t.Errorf("the calibration trend is %+v, want the same points", calibration)
		}

		later(2*time.Minute, a, hidden)
		rec, _, _ := s.Get(tenant, "b")
		if rec.ResolvedAt == nil || rec.ResolvedAt.Before(rec.FirstSeen) || rec.LastSeen.Before(rec.FirstSeen) {
			t.Fatalf("the path opened by the fast clock and closed by the right one is %+v, want it resolved after it was seen, and seen after it was opened", rec)
		}
		if open := rec.ResolvedAt.Sub(rec.FirstSeen).Round(time.Second); open != 22*time.Minute {
			t.Errorf("it was open for %v, want the 22 minutes since the clock was set", open)
		}
		if st := s.Stats(tenant); st.MTTRSeconds < 22*60 || st.MTTRSeconds > 22*60+1 {
			t.Errorf("the MTTR is %v seconds, want 22 minutes", st.MTTRSeconds)
		}
	})
}

// A host can start years behind, until its clock is set. The engine cannot tell that from a
// clock that was ahead before, so it leaves what was written as it is: the ages are right again
// when the clock is, the trend goes on after its last point, and a path closed in between
// counts as a repair that took no time, not less.
func TestAClockThatIsNotSetYet(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		start := *now
		s.ObservePass(tenant, obs("a", "b"), 50)
		s.SampleCalibration(tenant, 0.2, 0.1, 5)
		s = restarted(t, s)
		*now = start.AddDate(-6, 0, 0)
		s.ObservePass(tenant, obs("a"), 50)
		s.SampleCalibration(tenant, 0.2, 0.1, 6)
		*now = start.Add(time.Hour)
		s.ObservePass(tenant, obs("a"), 50)
		s.SampleCalibration(tenant, 0.2, 0.1, 7)

		if rec, _, _ := s.Get(tenant, "a"); !rec.Open || !rec.FirstSeen.Equal(start) || !rec.LastSeen.Equal(*now) {
			t.Errorf("the open path is %+v, want it open since %v and seen now", rec, start)
		}
		if st := s.Stats(tenant); st.ResolvedPaths != 1 || st.MTTRSeconds != 0 || st.OpenPaths != 1 {
			t.Errorf("%+v, want 1 path open, and 1 repaired in no time", st)
		}
		if trend := s.Trend(tenant, 0); len(trend) != 2 || !trend[0].At.Equal(start) || !trend[1].At.Equal(*now) {
			t.Errorf("the trend is %+v, want a point at %v and one now", trend, start)
		}
		if trend := s.CalibrationTrend(tenant, 0); len(trend) != 2 || !trend[0].At.Equal(start) || !trend[1].At.Equal(*now) {
			t.Errorf("the calibration trend is %+v, want the same points", trend)
		}
	})
}

// Closed paths pile up: a release of an image gives the paths through it new ids. The last to
// be resolved are kept, for they tell a path that comes back from a new one. What the others
// took to repair stays in the MTTR. All of them used to be kept, and the file store writes all
// it has at every pass.
func TestOnlyTheLastClosedPathsAreKept(t *testing.T) {
	onBothBackends(t, func(t *testing.T, s Temporal, now *time.Time) {
		const tenant = "acme"
		switch s := s.(type) {
		case *Store:
			s.maxClosed = 3
		case *PGStore:
			s.maxClosed = 3
		}
		kept := func(when, want string) {
			t.Helper()
			got := ""
			for _, id := range strings.Split("abcdefgh", "") {
				if _, ok, _ := s.Get(tenant, id); ok {
					got += id
				}
			}
			if got != want {
				t.Errorf("%s: the paths kept are %q, want %q", when, got, want)
			}
		}
		// Each hour the first ones of those open are closed, c and d in one pass.
		for _, open := range []string{"abcdefgh", "bcdefgh", "cdefgh", "efgh", "fgh", "gh"} {
			s.ObservePass(tenant, obs(strings.Split(open, "")...), 10)
			*now = now.Add(time.Hour)
		}
		kept("the third last was closed with another", "cdefgh")
		if st := s.Stats(tenant); st.OpenPaths != 2 || st.ResolvedPaths != 6 || st.MTTRSeconds != 3*3600 {
			t.Errorf("%+v, want 2 open, and 6 repaired after 1, 2, 3, 3, 4 and 5 hours", st)
		}

		s.ObservePass(tenant, obs("b", "d", "g", "h"), 10)
		kept("b and d are back", "bcdefgh")
		for id, reopens := range map[string]int{"b": 0, "d": 1} {
			if rec, _, _ := s.Get(tenant, id); !rec.Open || rec.Reopens != reopens {
				t.Errorf("%s is back with the record %+v, want it open and reopened %d times", id, rec, reopens)
			}
		}
	})
}

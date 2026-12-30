package validation

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// refused are the records that no store takes.
var refused = []struct {
	name string
	rec  Record
	want error
}{
	{"bad outcome", Record{Outcome: "nope", Source: "caldera", PathID: "ap-1"}, ErrInvalidOutcome},
	{"bad scope", Record{Outcome: Confirmed, Source: "caldera", PathID: "ap-1", Scope: "galaxy"}, ErrInvalidScope},
	{"missing source", Record{Outcome: Confirmed, PathID: "ap-1"}, ErrMissingSource},
	{"missing path (non-missed)", Record{Outcome: Confirmed, Source: "caldera"}, ErrMissingPathID},
	{"a character that PostgreSQL refuses", Record{Outcome: Confirmed, Source: "caldera", PathID: "ap-1", Evidence: "raw \x00 bytes"}, ErrNUL},
}

func TestPutValidation(t *testing.T) {
	s, _ := New("")
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Put(context.Background(), tc.rec); !errors.Is(err, tc.want) {
				t.Fatalf("Put = %v, want %v", err, tc.want)
			}
		})
	}
	// "missed" is allowed without a PathID.
	if _, err := s.Put(context.Background(), Record{Outcome: Missed, Source: "redteam", Route: "internet → saas → db"}); err != nil {
		t.Fatalf("missed verdict should be allowed without path id: %v", err)
	}
}

func TestLatestVerdictPerPathWins(t *testing.T) {
	s, _ := New("")
	_, _ = s.Put(context.Background(), Record{Outcome: Refuted, Source: "bas", PathID: "ap-1"})
	_, _ = s.Put(context.Background(), Record{Outcome: Confirmed, Source: "redteam", PathID: "ap-1"}) // retest
	rec, ok, _ := s.Get(context.Background(), "default", "ap-1")
	if !ok || rec.Outcome != Confirmed || rec.Source != "redteam" {
		t.Fatalf("latest verdict should win, got %+v ok=%v", rec, ok)
	}
	if m, _ := s.Metrics(context.Background(), "default"); m.Confirmed != 1 || m.Refuted != 0 {
		t.Errorf("retest should not double-count: %+v", m)
	}
}

// testsOfRoutes are the verdicts of a red team in the order they came in, and the one that stands on
// each route after them.
func testsOfRoutes() (recs []Record, want map[string]Outcome) {
	day := 0
	on := func(pathID string, o Outcome, by string, more ...func(*Record)) {
		day++
		r := Record{Tenant: "acme", Source: "red team", PathID: pathID, Outcome: o, PredictedBy: by,
			TestedAt: time.Date(2026, 3, day, 9, 0, 0, 0, time.UTC)}
		for _, change := range more {
			change(&r)
		}
		recs = append(recs, r)
	}
	target := func(r *Record) { r.Scope = ScopeTarget }

	on("tested", Confirmed, PredictedByEngine)
	on("tested", Refuted, PredictedByEngine, func(r *Record) { r.Scope = ScopePath })
	// "The asset was reached" names a path only to say which asset. It says nothing about that
	// path, so it is not its verdict: the only test of the route may have failed.
	on("tested", Confirmed, PredictedByEngine, target)
	on("only-its-asset", Confirmed, PredictedByEngine, target)
	on("missed", Missed, "", func(r *Record) { r.Route = "vpn -> db" })
	// Walked, fixed, and tested again while it was closed. The fix is what the second test says
	// something about, so a route that is opened again is one that was walked.
	on("fixed", Confirmed, PredictedByEngine)
	on("fixed", Refuted, PredictedBySender)
	on("tested-while-closed", Refuted, PredictedBySender)
	// The first of these came in while the engine did not list the route. They are two verdicts,
	// one beside the other, and the newer one stands.
	on("listed-later", Confirmed, PredictedBySender)
	on("listed-later", Refuted, PredictedByEngine)
	return recs, map[string]Outcome{"tested": Refuted, "only-its-asset": "", "missed": "",
		"fixed": Confirmed, "tested-while-closed": "", "listed-later": Refuted}
}

// The verdict on a route is that of the latest test that says something about it. The page of a
// route asks for its own (Get) and the list for all of them (Current): both have to say the same.
func TestTheVerdictThatStandsOnARoute(t *testing.T) {
	ctx := context.Background()
	s, _ := New("")
	recs, want := testsOfRoutes()
	for _, r := range recs {
		if _, err := s.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := s.List(ctx, "acme")
	current := Current(list)
	for id, o := range want {
		if current[id].Outcome != o {
			t.Errorf("in the list, the verdict on %s is %q, want %q", id, current[id].Outcome, o)
		}
		if r, ok, _ := s.Get(ctx, "acme", id); r.Outcome != o || ok != (o != "") {
			t.Errorf("by itself, the verdict on %s is %q (%v), want %q", id, r.Outcome, ok, o)
		}
	}
}

// repeatedRuns is what a BAS tool that runs once a week reports in four weeks: six routes,
// one of which stops failing in the last week, an asset reached in every run, a route that the
// engine does not show in every report and another in the last one. The forecasts about a CVE
// are each of a window of its own.
func repeatedRuns() []Record {
	var runs []Record
	for week := range 4 {
		at := time.Date(2026, 1, 5+7*week, 9, 0, 0, 0, time.UTC)
		add := func(r Record) {
			r.Tenant, r.Source, r.TestedAt = "acme", "bas", at.Add(time.Duration(len(runs))*time.Second)
			runs = append(runs, r)
		}
		for route := range 6 {
			o := Refuted
			if route%2 == 1 && (route != 5 || week == 3) {
				o = Confirmed
			}
			add(Record{PathID: fmt.Sprintf("weekly-%d", route), Outcome: o, PredictedScore: 0.5 + float64(route)/20})
		}
		add(Record{PathID: "weekly-0", Outcome: Confirmed, Scope: ScopeTarget, PredictedCompromise: 0.8})
		add(Record{Outcome: Missed, Route: "okta -> admin"})
		if week == 3 {
			add(Record{Outcome: Missed, Route: "vpn -> db"})
		}
		add(Record{Outcome: Refuted, Scope: ScopeEdge, Route: "CVE-2026-0001", PredictedScore: 0.2})
	}
	return runs
}

// The file keeps the latest verdict on a route, PostgreSQL a row for each run. The figures
// must be the same, and count what was tested: six routes and one asset, whatever the number
// of runs.
func TestARepeatedTestCountsOnce(t *testing.T) {
	ctx := context.Background()
	file, _ := New("")
	var rows []Record // as PostgreSQL holds them
	for i, r := range repeatedRuns() {
		if _, err := file.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
		r.ID = fmt.Sprintf("vd-%02d", i)
		rows = append(rows, r)
	}
	sortRecords(rows)

	want := Metrics{Confirmed: 4, Refuted: 3, Missed: 2, Tested: 7, Precision: 4.0 / 7, Recall: 4.0 / 6, HasData: true}
	fileM, _ := file.Metrics(ctx, "acme")
	for name, m := range map[string]Metrics{"file": fileM, "one row for each run": metricsOf(rows)} {
		if m != want {
			t.Errorf("%s: metrics = %+v, want %+v", name, m, want)
		}
	}
	fileCal, _ := file.Calibration(ctx, "acme")
	for name, c := range map[string]Calibration{"file": fileCal, "one row for each run": calibrationOf(rows, true)} {
		if c.Target == nil || c.Edge == nil {
			t.Fatalf("%s: a track is missing: target %v, edge %v", name, c.Target, c.Edge)
		}
		if c.Samples != 6 || c.Target.Samples != 1 || c.Edge.Samples != 4 {
			t.Errorf("%s: graded %d routes, %d assets and %d forecasts, want 6, 1 and 4", name, c.Samples, c.Target.Samples, c.Edge.Samples)
		}
		if c.Brier != fileCal.Brier || c.ECE != fileCal.ECE {
			t.Errorf("%s: Brier %v and ECE %v, the file says %v and %v", name, c.Brier, c.ECE, fileCal.Brier, fileCal.ECE)
		}
	}
}

// A verdict on a route the engine does not list carries the score that its sender wrote. Sixty of
// them made an engine without a route "well-calibrated", and a mistyped id moved the precision.
// They are counted apart. With nothing else to grade, as after the self-test, they are graded, and
// the report says whose predictions it is about.
func TestVerdictsOnUnlistedRoutesAreCountedApart(t *testing.T) {
	priority, caught := 90.0, true
	tested := func(by string, n int, o Outcome, scope Scope) []Record {
		recs := make([]Record, n)
		for i := range recs {
			recs[i] = Record{PathID: fmt.Sprintf("%s-%s-%s-%d", by, scope, o, i), Outcome: o, Scope: scope, Source: "t",
				PredictedBy: by, PredictedScore: 0.9, PredictedCompromise: 0.9, PredictedPriority: &priority, Detected: &caught}
		}
		return recs
	}
	sent := slices.Concat(tested(PredictedBySender, 10, Confirmed, ScopePath), tested(PredictedBySender, 2, Refuted, ScopePath), tested(PredictedBySender, 5, Confirmed, ScopeTarget))
	missed := []Record{{Outcome: Missed, Source: "t", Route: "vpn -> db"}}
	forecasts := tested("", 3, Refuted, ScopeEdge) // as the KEV hold-out files them

	// Beside the engine's own: one of them recorded by an earlier release, which did not say.
	own := slices.Concat(tested(PredictedByEngine, 2, Confirmed, ScopePath), tested("", 1, Refuted, ScopePath))
	mixed := slices.Concat(own, sent, missed)
	want := metricsOf(slices.Concat(own, missed))
	want.Unlisted = len(sent)
	if m := metricsOf(mixed); m != want || m.Tested != 3 {
		t.Errorf("metrics = %+v, want %+v", m, want)
	}
	cal := calibrationOf(mixed, true)
	if cal.Samples != 3 || cal.Target != nil || cal.Detection.Tested != 2 || cal.PriorityDiscrimination.Positives != 2 || strings.Contains(cal.Diagnosis, notTheEngines) {
		t.Errorf("the calibration grades predictions that came with the verdicts: %d routes, target %v, detection %+v, order %+v, %q",
			cal.Samples, cal.Target, cal.Detection, cal.PriorityDiscrimination, cal.Diagnosis)
	}

	// A path that was walked, then fixed and tested again: the engine lists it no more, and the
	// second test does not take away the first.
	s, _ := New("")
	for _, r := range []Record{
		{PathID: "ap-fixed", Outcome: Confirmed, Source: "t", PredictedBy: PredictedByEngine, PredictedScore: 0.9},
		{PathID: "ap-fixed", Outcome: Refuted, Source: "t", PredictedBy: PredictedBySender},
	} {
		if _, err := s.Put(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if m, _ := s.Metrics(context.Background(), ""); m.Confirmed != 1 || m.Refuted != 0 || m.Unlisted != 1 {
		t.Errorf("a path tested again once it was fixed: %+v, want it proven, and one apart", m)
	}

	// With no other test, whatever was missed or forecast.
	alone := slices.Concat(sent, missed, forecasts)
	if m := metricsOf(alone); m.Tested != len(sent) || m.Unlisted != len(sent) || !m.UnlistedCounted {
		t.Errorf("the self-test's verdicts alone: %+v, want all %d counted, and said to be", m, len(sent))
	}
	if cal := calibrationOf(alone, true); cal.Samples != 12 || cal.Target.Samples != 5 || !strings.HasSuffix(cal.Diagnosis, notTheEngines) {
		t.Errorf("the self-test's report: %d and %d samples, diagnosis %q", cal.Samples, cal.Target.Samples, cal.Diagnosis)
	}

	// A forecast that came from outside is not graded among the engine's.
	outside := tested(PredictedBySender, 4, Confirmed, ScopeEdge)
	if cal := calibrationOf(slices.Concat(forecasts, outside), true); cal.Edge.Samples != 3 {
		t.Errorf("%d forecasts graded, want the engine's 3", cal.Edge.Samples)
	}
	if cal := calibrationOf(outside, true); cal.Edge.Samples != 4 {
		t.Errorf("%d forecasts graded, want the 4 there are", cal.Edge.Samples)
	}
}

// A report imported again found nothing new. Counting its missed route once more took recall
// down at every import, and nothing but recall.
func TestAMissedRouteCountsOnceForEachWhoFoundIt(t *testing.T) {
	ctx := context.Background()
	missed := func(source, route string) Record { return Record{Outcome: Missed, Source: source, Route: route} }
	for _, tc := range []struct {
		name string
		recs []Record
		want int
	}{
		{"the same report twice", []Record{missed("pacu", "s3 -> exports"), missed("pacu", "s3 -> exports")}, 1},
		{"two routes", []Record{missed("pacu", "s3 -> exports"), missed("pacu", "vpn -> db")}, 2},
		{"two testers", []Record{missed("pacu", "s3 -> exports"), missed("ana", "s3 -> exports")}, 2},
		{"nothing says which route", []Record{missed("pacu", ""), missed("pacu", "")}, 2},
	} {
		s, _ := New("")
		for _, r := range tc.recs {
			if _, err := s.Put(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		if m, _ := s.Metrics(ctx, "default"); m.Missed != tc.want {
			t.Errorf("%s: missed = %d, want %d", tc.name, m.Missed, tc.want)
		}
		if list, _ := s.List(ctx, "default"); len(list) != len(tc.recs) {
			t.Errorf("%s: the store holds %d, want each report", tc.name, len(list))
		}
	}
}

func TestPrecisionRecall(t *testing.T) {
	s, _ := New("")
	// 3 confirmed, 1 refuted ⇒ precision 0.75; 1 missed ⇒ recall 3/4 = 0.75.
	for _, id := range []string{"ap-1", "ap-2", "ap-3"} {
		_, _ = s.Put(context.Background(), Record{Outcome: Confirmed, Source: "caldera", PathID: id})
	}
	_, _ = s.Put(context.Background(), Record{Outcome: Refuted, Source: "caldera", PathID: "ap-4"})
	_, _ = s.Put(context.Background(), Record{Outcome: Partial, Source: "caldera", PathID: "ap-5"})
	_, _ = s.Put(context.Background(), Record{Outcome: Missed, Source: "redteam", Route: "okta → admin"})

	m, _ := s.Metrics(context.Background(), "default")
	if m.Confirmed != 3 || m.Refuted != 1 || m.Partial != 1 || m.Missed != 1 {
		t.Fatalf("counts wrong: %+v", m)
	}
	if m.Tested != 5 {
		t.Errorf("tested = %d, want 5", m.Tested)
	}
	if m.Precision < 0.749 || m.Precision > 0.751 {
		t.Errorf("precision = %v, want 0.75", m.Precision)
	}
	if m.Recall < 0.749 || m.Recall > 0.751 {
		t.Errorf("recall = %v, want 0.75", m.Recall)
	}
	if !m.HasData {
		t.Error("HasData should be true with verdicts present")
	}
}

func TestEmptyMetricsUndefined(t *testing.T) {
	s, _ := New("")
	if m, _ := s.Metrics(context.Background(), "default"); m.HasData {
		t.Error("no verdicts ⇒ precision/recall undefined (HasData false)")
	}
}

func TestPersistenceRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "validations.json")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.Put(context.Background(), Record{Outcome: Confirmed, Source: "redteam", PathID: "ap-9", Tenant: "globex", Evidence: "caldera run #42"})

	s2, _ := New(path)
	rec, ok, _ := s2.Get(context.Background(), "globex", "ap-9")
	if !ok || rec.Outcome != Confirmed || rec.Evidence != "caldera run #42" {
		t.Fatalf("verdict should survive reload: %+v ok=%v", rec, ok)
	}
}

func TestNilStoreIsNoop(t *testing.T) {
	var s *Store
	if l, _ := s.List(context.Background(), "default"); l != nil || s.Persistent() {
		t.Error("nil store should be empty/non-persistent")
	}
	if _, ok, _ := s.Get(context.Background(), "default", "ap-1"); ok {
		t.Error("nil store Get should be false")
	}
	if m, _ := s.Metrics(context.Background(), "default"); m.HasData {
		t.Error("nil store Metrics should be empty")
	}
}

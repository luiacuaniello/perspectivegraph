package validation

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// A systematic miscalibration - scores that run cold, in order - is what a monotone
// rescale repairs, and it repairs it out of sample: each outcome predicted by a map
// fitted without it.
func TestRecalibrateRepairsASystematicErrorOutOfSample(t *testing.T) {
	var samples []calSample
	for _, g := range []struct {
		p float64
		y float64
	}{{0.1, 0}, {0.2, 0}, {0.3, 1}, {0.4, 1}} {
		for i := 0; i < 3; i++ {
			samples = append(samples, calSample{p: g.p, y: g.y})
		}
	}
	raw := calibrationStats(samples).brier
	brierRecal, m := recalibrate(samples)
	if brierRecal >= raw {
		t.Errorf("recalibrated Brier %.4f should be < raw %.4f", brierRecal, raw)
	}
	// The map must be non-decreasing in the calibrated value.
	for i := 1; i < len(m); i++ {
		if m[i].Calibrated < m[i-1].Calibrated-1e-12 {
			t.Errorf("recalibration map not monotone at %d: %.3f < %.3f", i, m[i].Calibrated, m[i-1].Calibrated)
		}
	}
}

// On a handful of outcomes with no order to learn, a rescale fixes nothing - and the
// report must not say it does. In-sample, an isotonic fit on few points is perfect by
// construction: the Trust page read a recalibrated Brier of 0.000 on 14 outcomes.
func TestRecalibrateOnFewPointsPromisesNothingItCannotKeep(t *testing.T) {
	samples := []calSample{{p: 0.2, y: 0}, {p: 0.4, y: 1}, {p: 0.6, y: 0}, {p: 0.8, y: 1}}
	raw := calibrationStats(samples).brier
	if brierRecal, _ := recalibrate(samples); brierRecal < raw {
		t.Errorf("recalibrated Brier %.4f claims to beat raw %.4f on four alternating outcomes", brierRecal, raw)
	}
}

// Weights repeat, so scores do. Of ten routes at 0.72, half of them real, the published map
// said 0.72 → 0 and 0.72 → 1, or 0.72 → 0.5, by which had been tested first, and the recalibrated
// Brier was 0.50 or 0.31.
func TestTheReportDoesNotDependOnTheOrderOfTheTests(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	report := func(recs []Record) Calibration {
		t.Helper()
		cal := calibrationOf(recs, true)
		for i, pt := range cal.RecalibrationMap {
			if i > 0 && pt.Score-cal.RecalibrationMap[i-1].Score < sameScore {
				t.Fatalf("%d outcomes: the map gives the score %v twice: %v", len(recs), pt.Score, cal.RecalibrationMap)
			}
		}
		return cal
	}
	routes := func(n int, of func(i int) Record) []Record {
		recs := make([]Record, n)
		for i := range recs {
			recs[i] = of(i)
			recs[i].PathID, recs[i].Source = fmt.Sprintf("ap-%d", i), "t"
		}
		return recs
	}
	twins := routes(10, func(i int) Record { return Record{PredictedScore: 0.72, Outcome: []Outcome{Refuted, Confirmed}[i/5]} })
	if m := report(twins).RecalibrationMap; len(m) != 1 || math.Abs(m[0].Score-0.72) > 1e-9 || m[0].Calibrated != 0.5 {
		t.Errorf("ten routes at 0.72, five of them real: %v, want 0.72 → 0.5", m)
	}
	hops := []float64{0.9, 0.8, 0.7, 0.6}
	blocks, _ := fitIsotonic([]calSample{{p: 0.72, y: 0}, {p: 0.95, y: 1}})
	if p := hops[0] * hops[1]; p == 0.72 || predictIsotonic(blocks, p) != 0 {
		t.Errorf("a score of %v is predicted at %v, want the 0 of 0.72", p, predictIsotonic(blocks, p))
	}
	for range 50 {
		recs := routes(30, func(int) Record {
			score := 1.0
			for _, i := range rng.Perm(len(hops))[:2+rng.IntN(2)] { // the same product, in any order
				score *= hops[i]
			}
			return Record{PredictedScore: score, Outcome: []Outcome{Refuted, Partial, Confirmed}[rng.IntN(3)], Hops: 2 + rng.IntN(4),
				WeightBasis: []string{"kev", "epss", "heuristic"}[rng.IntN(3)], CorrelatedHops: rng.IntN(2) == 0}
		})
		want := report(recs)
		rng.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] })
		if got := report(recs); !reflect.DeepEqual(got, want) {
			t.Fatalf("the same tests in another order:\n%+v\nfirst\n%+v", got, want)
		}
	}
}

func TestRecalibrateCVNotFooledByNoise(t *testing.T) {
	// Outcomes are a hash bit of the index, uncorrelated with the predicted score:
	// there is no learnable signal, so an HONEST recalibrated Brier must stay near the
	// uncertainty (~0.25), not be talked down to ~0 by in-sample isotonic overfitting.
	var samples []calSample
	for i := 0; i < 200; i++ {
		h := uint64(i)
		h ^= h >> 33
		h *= 0xff51afd7ed558ccd
		h ^= h >> 33
		samples = append(samples, calSample{p: 0.05 + 0.9*float64(i)/199, y: float64(h & 1)})
	}
	brier, _ := recalibrate(samples)
	if brier < 0.2 {
		t.Errorf("CV recalibrated Brier = %.3f on pure noise; should stay near the uncertainty (~0.25), not overfit to ~0", brier)
	}
	// Deterministic: the report must not jitter between identical inputs.
	brier2, _ := recalibrate(samples)
	if brier != brier2 {
		t.Errorf("recalibrate not deterministic: %.6f vs %.6f", brier, brier2)
	}
}

// A correction per evidence basis is measured like the one for all: on outcomes it has not
// seen. Here each basis has one outcome, so without that outcome nothing is known of the basis,
// and the raw score stands.
func TestTheBasisCorrectionIsNotMeasuredOnItsOwnOutcomes(t *testing.T) {
	samples := []calSample{{p: 0.2, y: 0, basis: "kev"}, {p: 0.4, y: 1, basis: "epss"}, {p: 0.6, y: 0, basis: "cvss"}, {p: 0.8, y: 1, basis: "heuristic"}}
	raw := calibrationStats(samples).brier
	if byBasis, _, _ := recalibrateByBasis(samples); math.Abs(byBasis-raw) > 1e-12 {
		t.Errorf("a curve per basis reaches Brier %.4f on four outcomes, want the raw %.4f: nothing was learned about any of them", byBasis, raw)
	}
}

// These outcomes are drawn from the scores themselves and the bases by lot, so there is nothing
// to correct. By chance each basis still looks a little off, and the report named the basis as the
// cause in nine sets of ten with a dozen outcomes, and in two of three with thirty.
func TestABasisThatMeansNothingIsNotBlamed(t *testing.T) {
	const sets = 300
	bases := []string{"epss", "cvss", "heuristic"}
	for _, tc := range []struct{ outcomes, atMost int }{{8, 0}, {12, 0}, {20, 0}, {29, 0}, {30, sets / 10}, {50, sets / 20}} {
		rng := rand.New(rand.NewPCG(1, uint64(tc.outcomes)))
		blamed := 0
		for range sets {
			samples := make([]calSample, tc.outcomes)
			for i := range samples {
				samples[i] = calSample{p: 0.05 + 0.9*rng.Float64(), basis: bases[rng.IntN(len(bases))]}
				if rng.Float64() < samples[i].p {
					samples[i].y = 1
				}
			}
			if strings.HasPrefix(computeCalibration(samples, nil, true).Diagnosis, "per-basis") {
				blamed++
			}
		}
		if blamed > tc.atMost {
			t.Errorf("%d outcomes: a correction per basis is advised in %d of %d sets that need none, want at most %d", tc.outcomes, blamed, sets, tc.atMost)
		}
		t.Logf("%d outcomes: advised in %d of %d", tc.outcomes, blamed, sets)
	}
}

func TestCalibrationSegmentsAttributeCorrelatedError(t *testing.T) {
	var samples []calSample
	// Correlated-hop paths the model under-predicts (low score, all confirm).
	for i := 0; i < 8; i++ {
		samples = append(samples, calSample{p: 0.4, y: 1, correlated: true, hops: 3})
	}
	// Independent paths that are well-calibrated (predicted 0.5, half confirm).
	for i := 0; i < 8; i++ {
		y := 0.0
		if i%2 == 0 {
			y = 1
		}
		samples = append(samples, calSample{p: 0.5, y: y, correlated: false, hops: 2})
	}
	segs := calibrationSegments(samples)
	corr := segmentByName(segs, "correlated-hops")
	if corr == nil {
		t.Fatal("expected a correlated-hops segment")
	}
	if corr.Verdict != "underconfident" {
		t.Errorf("correlated segment verdict = %q, want underconfident (obs %.2f >> pred %.2f)", corr.Verdict, corr.ObservedRate, corr.MeanPredicted)
	}
}

func TestDetectionStats(t *testing.T) {
	yes, no := true, false
	recs := []Record{
		{Outcome: Confirmed, PredictedScore: 0.9, Detected: &yes},
		{Outcome: Confirmed, PredictedScore: 0.8, Detected: &no},
		{Outcome: Confirmed, PredictedScore: 0.3, Detected: &yes}, // low score
		{Outcome: Confirmed, PredictedScore: 0.7},                 // no detection report - excluded
		{Outcome: Refuted, PredictedScore: 0.9, Detected: &yes},   // not confirmed - excluded
	}
	ds := detectionStats(recs)
	if ds == nil || ds.Tested != 3 {
		t.Fatalf("tested = %v, want 3 confirmed verdicts with a detection report", ds)
	}
	if ds.Detected != 2 {
		t.Errorf("detected = %d, want 2", ds.Detected)
	}
	if ds.HighScoreTested != 2 { // 0.9 and 0.8 are >= 0.6
		t.Errorf("highScoreTested = %d, want 2", ds.HighScoreTested)
	}
	if math.Abs(ds.HighScoreDetectionRate-0.5) > 1e-9 { // 0.9 detected, 0.8 not
		t.Errorf("highScoreDetectionRate = %.3f, want 0.5", ds.HighScoreDetectionRate)
	}
}

func TestDiagnoseGate(t *testing.T) {
	// Bins with the observed rate spread away from the base rate ⇒ the score has
	// resolution (used by the non-low-resolution cases to clear that branch).
	resolvedBins := []ReliabilityBin{{Count: 50, ObservedRate: 0.1}, {Count: 50, ObservedRate: 0.9}}
	// Bins whose observed rates hug the base rate ⇒ no resolution.
	flatBins := []ReliabilityBin{{Count: 50, ObservedRate: 0.5}, {Count: 50, ObservedRate: 0.5}}

	cases := []struct {
		name string
		cal  Calibration
		want string
	}{
		{
			"detection fires regardless",
			Calibration{Verdict: "well-calibrated", ObservedRate: 0.5, Bins: resolvedBins, Detection: &DetectionStats{HighScoreTested: 10, HighScoreDetectionRate: 0.6}},
			"#7",
		},
		{
			"well calibrated",
			Calibration{Verdict: "well-calibrated", ObservedRate: 0.5, Bins: resolvedBins},
			"calibrated:",
		},
		{
			"recalibrate first",
			Calibration{Verdict: "overconfident", MeanPredicted: 0.6, ObservedRate: 0.4, Bins: resolvedBins},
			"recalibrate-first",
		},
		{
			"structural correlated",
			Calibration{
				Verdict: "underconfident", MeanPredicted: 0.5, ObservedRate: 0.6, Bins: resolvedBins,
				Segments: []CalibrationSegment{
					{Name: "correlated-hops", Samples: 12, Verdict: "underconfident", MeanPredicted: 0.5, ObservedRate: 0.9},
					{Name: "independent-hops", Samples: 12, Verdict: "well-calibrated", MeanPredicted: 0.5, ObservedRate: 0.5},
				},
			},
			"#6",
		},
		{
			"low resolution",
			Calibration{Verdict: "well-calibrated", ObservedRate: 0.5, Bins: flatBins},
			"low-resolution",
		},
	}
	for _, tc := range cases {
		got := diagnose(tc.cal)
		if !contains(got, tc.want) {
			t.Errorf("%s: diagnosis %q does not contain %q", tc.name, got, tc.want)
		}
	}
}

// "The ranking is sound" is a claim about order, and order has its own measure. The
// diagnosis used to infer it from calibration quantities alone, so a report whose Score
// order read "not shown to beat chance" could carry a diagnosis, right above it, saying
// the ranking was sound. Each verdict of the discrimination metric gets the claim it
// supports and no more.
func TestDiagnosisClaimsTheRankingOnlyWhenDiscriminationShowsIt(t *testing.T) {
	resolvedBins := []ReliabilityBin{{Count: 50, ObservedRate: 0.1}, {Count: 50, ObservedRate: 0.9}}
	flatBins := []ReliabilityBin{{Count: 50, ObservedRate: 0.5}, {Count: 50, ObservedRate: 0.5}}
	graded := func(bins []ReliabilityBin, verdict string, auc, lo, hi float64) Calibration {
		return Calibration{
			// Mis-scaled with resolution: exactly the dataset that used to read recalibrate-first.
			Verdict: "overconfident", MeanPredicted: 0.6, ObservedRate: 0.4, Bins: bins,
			Discrimination: Discrimination{Positives: 40, Negatives: 60, AUC: auc, AUCLow: lo, AUCHigh: hi, Verdict: verdict, HasData: true},
		}
	}
	ungraded := graded(resolvedBins, "insufficient-data", 0.9, 0.6, 1)
	ungraded.Discrimination.Positives = 4
	neverGraded := graded(resolvedBins, "", 0, 0, 0)
	neverGraded.Discrimination = Discrimination{}

	cases := []struct {
		name       string
		cal        Calibration
		wantPrefix string
		soundClaim bool
		mustSay    string
	}{
		{"order shown", graded(resolvedBins, "discriminates", 0.87, 0.82, 0.92), "recalibrate-first", true, "AUC 0.87 [0.82-0.92]"},
		{"order is a coin", graded(resolvedBins, "indistinguishable-from-chance", 0.51, 0.45, 0.57), "low-resolution", false, "cannot be told apart from chance"},
		{"order points the wrong way", graded(resolvedBins, "inverted", 0.30, 0.22, 0.38), "inverted-order", false, "AUC 0.30 [0.22-0.38]"},
		{"too few of a class", ungraded, "recalibrate-first", false, "not yet graded"},
		{"no discrimination at all", neverGraded, "recalibrate-first", false, "not yet graded"},
		// The resolution branch spoke about separation too ("barely separates real from
		// fake paths"); with an order that is shown, it must not deny it.
		{"flat bins but order shown", graded(flatBins, "discriminates", 0.62, 0.55, 0.69), "low-resolution", false, "beats chance"},
		{"flat bins, order not graded", graded(flatBins, "insufficient-data", 0.6, 0.3, 0.9), "low-resolution", false, "not yet graded"},
	}
	for _, tc := range cases {
		got := diagnose(tc.cal)
		if !strings.HasPrefix(got, tc.wantPrefix) {
			t.Errorf("%s: diagnosis %q, want it to start with %q", tc.name, got, tc.wantPrefix)
		}
		if contains(got, "ranking is sound") != tc.soundClaim {
			t.Errorf("%s: diagnosis %q - ranking-is-sound claim present = %v, want %v", tc.name, got, !tc.soundClaim, tc.soundClaim)
		}
		if !contains(got, tc.mustSay) {
			t.Errorf("%s: diagnosis %q does not say %q", tc.name, got, tc.mustSay)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestCalibrationEndToEndWithSegmentsAndDetection(t *testing.T) {
	s := newStore(t)
	yes := true
	// 10 correlated paths the model under-predicts (0.4 → all confirm), one carrying a
	// detection report, so segments + detection both populate through the public API.
	for i := 0; i < 10; i++ {
		det := (*bool)(nil)
		if i == 0 {
			det = &yes
		}
		if _, err := s.Put(context.Background(), Record{Tenant: "acme", PathID: pathID("c", i), Outcome: Confirmed, Source: "bas", PredictedScore: 0.4, CorrelatedHops: true, Hops: 6, Detected: det}); err != nil {
			t.Fatal(err)
		}
	}
	cal, _ := s.Calibration(context.Background(), "acme")
	if cal.Samples != 10 {
		t.Fatalf("samples = %d, want 10", cal.Samples)
	}
	if segmentByName(cal.Segments, "correlated-hops") == nil {
		t.Error("expected a correlated-hops segment in the end-to-end report")
	}
	if cal.Detection == nil || cal.Detection.Tested != 1 {
		t.Errorf("expected detection stats with 1 tested, got %v", cal.Detection)
	}
	if cal.Diagnosis == "" {
		t.Error("expected a non-empty diagnosis")
	}
}

// The verdict separates three things a mean gap alone runs together: a real offset
// (over/underconfident), agreement in every bin (well-calibrated), and agreement only on
// average - which is what an uninformative score or too few samples per bin can show, and
// which supports no claim about what any particular score means.
func TestVerdictNeedsTheBinsToAgreeNotOnlyTheMean(t *testing.T) {
	cases := []struct {
		name     string
		n        int
		gap, ece float64
		want     string
	}{
		{"below the floor", minCalibrationSamples - 1, 0, 0, "insufficient-data"},
		{"real upward offset", 50, 0.2, 0.2, "overconfident"},
		{"real downward offset", 50, -0.2, 0.2, "underconfident"},
		{"mean and bins agree", 50, 0.02, 0.05, "well-calibrated"},
		{"mean agrees, bins do not", 500, -0.006, 0.21, "calibrated-on-average"},
		{"exactly at both tolerances", 50, calibrationGapTolerance, calibrationGapTolerance, "well-calibrated"},
	}
	for _, c := range cases {
		if got := verdictFor(c.n, c.gap, c.ece); got != c.want {
			t.Errorf("%s: verdictFor(%d, %+.3f, %.3f) = %q, want %q", c.name, c.n, c.gap, c.ece, got, c.want)
		}
	}
}

// A segment that is calibrated only on average has |gap| <= tolerance by definition, and the
// structural check needs |gap| > reference + tolerance. It must never manufacture a #6.
func TestACalibratedOnAverageSegmentNeverTriggersStructural(t *testing.T) {
	cal := Calibration{
		MeanPredicted: 0.5, ObservedRate: 0.5,
		Segments: []CalibrationSegment{
			{Name: "correlated-hops", Samples: 200, Verdict: "calibrated-on-average", MeanPredicted: 0.58, ObservedRate: 0.5},
			{Name: "independent-hops", Samples: 200, Verdict: "well-calibrated", MeanPredicted: 0.5, ObservedRate: 0.5},
			{Name: "long-path", Samples: 200, Verdict: "calibrated-on-average", MeanPredicted: 0.42, ObservedRate: 0.5},
			{Name: "short-path", Samples: 200, Verdict: "well-calibrated", MeanPredicted: 0.5, ObservedRate: 0.5},
		},
	}
	if s := structuralSegment(cal); s != "" {
		t.Fatalf("a calibrated-on-average segment produced a structural diagnosis: %q", s)
	}
}

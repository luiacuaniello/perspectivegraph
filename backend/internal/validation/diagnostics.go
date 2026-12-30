package validation

// Calibration diagnostics - the instrument that turns "are we calibrated?" into
// "and therefore what should we build?". Three lenses on the same verdict dataset:
//
//   - Recalibration (isotonic): the Brier a monotone rescale can reach. If it is
//     good, you just apply the published map - no new model needed. If the residual
//     stays high, recalibration can't save you (the score lacks *resolution*).
//   - Segments: split calibration by path structure (correlated vs independent hops,
//     long vs short). Residual error that concentrates on correlated/long paths is
//     *structural* - the independence assumption - and points at a correlation-aware
//     model (#6).
//   - Detection: of reachable (confirmed) paths, how many were actually caught. A
//     high rate means the score over-predicts *undetected* compromise and the model
//     needs a detection axis (#7).
//
// diagnose() folds all three into one gate recommendation, and takes every claim it makes
// about the ORDER of paths from the discrimination metric (discrimination.go) - the three
// lenses above measure the numbers, not the ranking.

import (
	"cmp"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
)

const (
	// longPathHops is the hop count at/above which a path counts as "long" for the
	// length segment - where the product's independence error compounds most.
	longPathHops = 5
	// highScoreThreshold is the predicted score at/above which a confirmed path is a
	// "high-score reachable" path for the detection axis.
	highScoreThreshold = 0.6
	// detectionConcern: a high-score detection rate at/above this means defenses are
	// catching the very paths the score ranks as dangerous (#7 signal).
	detectionConcern = 0.4
	// lowResolutionSkill: resolution / uncertainty (the fraction of the base-rate
	// variance the score actually explains, like an R²). Below this the score barely
	// discriminates real from fake, and no rescale can help - a constant forecast is
	// perfectly calibrated yet useless. Resolution is measured from bins (not isotonic)
	// so it doesn't overfit in-sample.
	lowResolutionSkill = 0.1
)

// calSample is one scored verdict reduced to what the diagnostics need: predicted
// probability, observed outcome, and the path features used for segmentation.
type calSample struct {
	p, y       float64
	correlated bool
	hops       int
	basis      string // the path's weakest-evidence hop basis (kev|epss|...), for per-basis recalibration
}

// compareSamples orders samples by all that a fit reads of them.
func compareSamples(a, b calSample) int {
	return cmp.Or(cmp.Compare(a.p, b.p), cmp.Compare(a.y, b.y), cmp.Compare(a.basis, b.basis))
}

// CalibrationPoint is one step of the learned recalibration curve (raw model score
// → calibrated probability), so a consumer can recalibrate scores out-of-band.
type CalibrationPoint struct {
	Score      float64 `json:"score"`
	Calibrated float64 `json:"calibrated"`
}

// CalibrationSegment is the calibration over a subset of verdicts (e.g. correlated-hop
// paths), so a residual error can be attributed to a structural cause.
type CalibrationSegment struct {
	Name          string  `json:"name"`
	Samples       int     `json:"samples"`
	Brier         float64 `json:"brier"`
	ECE           float64 `json:"ece"`
	MeanPredicted float64 `json:"mean_predicted"`
	ObservedRate  float64 `json:"observed_rate"`
	Verdict       string  `json:"verdict"`
}

// DetectionStats summarizes how often reachable (confirmed) paths were caught or
// blocked - the evidence for the detection axis (#7).
type DetectionStats struct {
	Tested                 int     `json:"tested"`   // confirmed verdicts carrying a detection report
	Detected               int     `json:"detected"` // of those, how many were caught/blocked
	DetectionRate          float64 `json:"detection_rate"`
	HighScoreTested        int     `json:"high_score_tested"`
	HighScoreDetectionRate float64 `json:"high_score_detection_rate"`
	HasData                bool    `json:"has_data"`
}

// coreStats is the basic calibration of a set of samples, reused for the global
// report and every segment.
type coreStats struct {
	n        int
	brier    float64
	logLoss  float64
	meanPred float64
	obsRate  float64
	ece      float64
	verdict  string
}

// calibrationStats computes Brier, log loss, ECE, the means, and the verdict over a
// set of samples - the shared core behind the global report and the segments.
func calibrationStats(samples []calSample) coreStats {
	n := len(samples)
	if n == 0 {
		return coreStats{verdict: "insufficient-data"}
	}
	var sumBrier, sumLogLoss, sumPred, sumObs float64
	binPredSum := make([]float64, reliabilityBins)
	binObsSum := make([]float64, reliabilityBins)
	binCount := make([]int, reliabilityBins)
	for _, s := range samples {
		sumPred += s.p
		sumObs += s.y
		sumBrier += (s.p - s.y) * (s.p - s.y)
		sumLogLoss += crossEntropy(s.p, s.y)
		b := binOf(s.p)
		binPredSum[b] += s.p
		binObsSum[b] += s.y
		binCount[b]++
	}
	nn := float64(n)
	c := coreStats{n: n, brier: sumBrier / nn, logLoss: sumLogLoss / nn, meanPred: sumPred / nn, obsRate: sumObs / nn}
	for i := 0; i < reliabilityBins; i++ {
		if binCount[i] == 0 {
			continue
		}
		bc := float64(binCount[i])
		c.ece += (bc / nn) * math.Abs(binPredSum[i]/bc-binObsSum[i]/bc)
	}
	c.verdict = verdictFor(n, c.meanPred-c.obsRate, c.ece)
	return c
}

// verdictFor labels a calibration from its sample count, its predicted-minus-observed gap
// and its ECE, withholding a read below the sample floor.
//
// The mean gap alone cannot carry "well-calibrated". A score whose outcomes do not depend
// on it at all can still predict the base rate on average - the synthetic low-resolution
// scenario does exactly that, mean gap -0.006 with an ECE of 0.21 - and that label was
// then read as "when it says 70%, roughly 70% is what happens", which no bin of that data
// supports. So:
//
//   - a real mean offset is over- or underconfident, as before;
//   - "well-calibrated" additionally needs the bins to agree (ECE within the same tolerance);
//   - a mean that agrees over bins that do not is "calibrated-on-average" - which says only
//     what the average shows. It is also what too few samples per bin honestly produce:
//     ECE is noisy on small data, and a per-bin claim that the data cannot support is
//     withheld rather than asserted.
func verdictFor(n int, gap, ece float64) string {
	if n < minCalibrationSamples {
		return "insufficient-data"
	}
	switch {
	case gap > calibrationGapTolerance:
		return "overconfident"
	case gap < -calibrationGapTolerance:
		return "underconfident"
	case ece > calibrationGapTolerance:
		return "calibrated-on-average"
	default:
		return "well-calibrated"
	}
}

// reliabilityDiagram bins the samples into the fixed reliability buckets for display.
func reliabilityDiagram(samples []calSample) []ReliabilityBin {
	bins := emptyBins()
	predSum := make([]float64, reliabilityBins)
	obsSum := make([]float64, reliabilityBins)
	for _, s := range samples {
		b := binOf(s.p)
		predSum[b] += s.p
		obsSum[b] += s.y
		bins[b].Count++
	}
	for i := range bins {
		if bins[i].Count == 0 {
			continue
		}
		bc := float64(bins[i].Count)
		bins[i].MeanPredicted = predSum[i] / bc
		bins[i].ObservedRate = obsSum[i] / bc
	}
	return bins
}

const (
	// cvMinSamples: below this, k folds are too thin to cross-validate, and one outcome at a
	// time is left out instead (foldCount).
	cvMinSamples = 20
	cvFolds      = 5
)

// foldCount is into how many parts n outcomes are split, so that a correction is always
// measured on outcomes it was not fitted to.
func foldCount(n int) int {
	if n >= cvMinSamples {
		return cvFolds
	}
	return n // leave-one-out
}

// folds gives each of n samples its part out of k, the same one every time: the report is
// reproducible, and two corrections of the same samples are measured on the same split.
func folds(n, k int) []int {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	rng := rand.New(rand.NewPCG(0x5eed, 0x1234)) // #nosec G404 -- deterministic PRNG for reproducible diagnostics, not security-sensitive
	rng.Shuffle(n, func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
	fold := make([]int, n)
	for pos, i := range idx {
		fold[i] = pos % k
	}
	return fold
}

// isoBlock is one step of a fitted isotonic map: the block's upper score boundary and
// its fitted (monotone non-decreasing) probability.
type isoBlock struct {
	maxX, fitted float64
}

// sameScore is how close two scores are when they are one: the same hops multiplied in another
// order differ in the last digits.
const sameScore = 1e-9

// fitIsotonic runs pool-adjacent-violators over the samples (sorted by score) and
// returns the monotone step blocks (for prediction) and the publishable map points.
//
// The outcomes of one score are one block from the start. Taken one by one, they made two
// points of it, 0.72 → 0 and 0.72 → 1, whenever the refuted ones came first.
func fitIsotonic(samples []calSample) (blocks []isoBlock, pts []CalibrationPoint) {
	if len(samples) == 0 {
		return nil, nil
	}
	ss := append([]calSample(nil), samples...)
	sort.Slice(ss, func(i, j int) bool { return ss[i].p < ss[j].p })
	type b struct {
		sumY, sumP, maxP float64
		cnt              int
	}
	var bl []b
	for i, s := range ss {
		if n := len(bl); n > 0 && s.p-ss[i-1].p < sameScore {
			bl[n-1] = b{sumY: bl[n-1].sumY + s.y, sumP: bl[n-1].sumP + s.p, maxP: s.p, cnt: bl[n-1].cnt + 1}
		} else {
			bl = append(bl, b{sumY: s.y, sumP: s.p, maxP: s.p, cnt: 1})
		}
		if i+1 < len(ss) && ss[i+1].p-s.p < sameScore {
			continue // more outcomes of this score to come
		}
		for len(bl) >= 2 {
			a, c := bl[len(bl)-2], bl[len(bl)-1]
			if a.sumY/float64(a.cnt) <= c.sumY/float64(c.cnt) {
				break
			}
			bl = bl[:len(bl)-2]
			bl = append(bl, b{sumY: a.sumY + c.sumY, sumP: a.sumP + c.sumP, maxP: c.maxP, cnt: a.cnt + c.cnt})
		}
	}
	for _, x := range bl {
		f := x.sumY / float64(x.cnt)
		blocks = append(blocks, isoBlock{maxX: x.maxP, fitted: f})
		pts = append(pts, CalibrationPoint{Score: x.sumP / float64(x.cnt), Calibrated: f})
	}
	return blocks, pts
}

// predictIsotonic evaluates the step map at p (the first block whose upper boundary
// covers p, clamped to the ends).
func predictIsotonic(blocks []isoBlock, p float64) float64 {
	for _, b := range blocks {
		if p < b.maxX+sameScore {
			return b.fitted
		}
	}
	if len(blocks) > 0 {
		return blocks[len(blocks)-1].fitted
	}
	return p
}

// recalibrate returns the Brier a monotone (isotonic) rescale can reach and the map to
// apply (the full-data fit, for publishing). The Brier is always measured out of sample:
// k-fold when there are enough samples, leave-one-out below that.
//
// Below cvMinSamples it used to be the in-sample fit, and an isotonic fit on a dozen
// points is perfect by construction: the Trust page reported a recalibrated Brier of
// 0.000 on 14 outcomes - "a rescale fixes everything" - exactly when the data could say
// least. Leave-one-out predicts each outcome from a map fitted without it, which is the
// honest reading at any size.
func recalibrate(samples []calSample) (float64, []CalibrationPoint) {
	n := len(samples)
	if n == 0 {
		return 0, nil
	}
	_, pts := fitIsotonic(samples) // full-data map for publishing/applying
	return isotonicBrierCV(samples, foldCount(n)), pts
}

// isotonicBrierCV estimates the recalibrated Brier out-of-sample: a deterministic
// k-fold split (so the report is reproducible), fitting the isotonic map on the train
// folds and scoring the held-out one.
func isotonicBrierCV(samples []calSample, k int) float64 {
	fold := folds(len(samples), k)
	var sum float64
	cnt := 0
	for f := 0; f < k; f++ {
		var train []calSample
		for i := range samples {
			if fold[i] != f {
				train = append(train, samples[i])
			}
		}
		blocks, _ := fitIsotonic(train)
		for i := range samples {
			if fold[i] == f {
				d := predictIsotonic(blocks, samples[i].p) - samples[i].y
				sum += d * d
				cnt++
			}
		}
	}
	if cnt == 0 {
		return 0
	}
	return sum / float64(cnt)
}

// calibrationSegments splits the samples by path structure and calibrates each, so a
// residual error can be attributed. Empty segments are omitted.
func calibrationSegments(samples []calSample) []CalibrationSegment {
	defs := []struct {
		name string
		pred func(calSample) bool
	}{
		{"correlated-hops", func(s calSample) bool { return s.correlated }},
		{"independent-hops", func(s calSample) bool { return !s.correlated }},
		{"long-path", func(s calSample) bool { return s.hops >= longPathHops }},
		{"short-path", func(s calSample) bool { return s.hops > 0 && s.hops < longPathHops }},
	}
	var out []CalibrationSegment
	for _, d := range defs {
		var sub []calSample
		for _, s := range samples {
			if d.pred(s) {
				sub = append(sub, s)
			}
		}
		if len(sub) == 0 {
			continue
		}
		c := calibrationStats(sub)
		out = append(out, CalibrationSegment{
			Name: d.name, Samples: c.n, Brier: c.brier, ECE: c.ece,
			MeanPredicted: c.meanPred, ObservedRate: c.obsRate, Verdict: c.verdict,
		})
	}
	return out
}

// ── P1: per-basis recalibration ─────────────────────────────────────
//
// The global isotonic map is monotone in the raw score, so it cannot fix a bias
// that is *structured by evidence basis*: if EPSS-derived hops run hot and heuristic
// hops run cold at the SAME score, no single curve corrects both. We attack that by
// bucketing each verdict by the path's weakest-evidence basis (a path is only as
// trustworthy as its least-evidenced hop) and fitting a per-basis Platt correction
// logit(p_cal) = a + b·logit(p_raw), ridge-shrunk toward the identity (0,1) so a thin
// basis bucket stays near the raw score instead of overfitting. The gap between the Brier of
// one such curve for all outcomes and that of a curve per basis measures how much the
// miscalibration is provenance-structured - the P1 payoff, quantified.

const (
	// basisShrinkage is the ridge weight pulling each per-basis Platt fit toward the
	// identity. Fixed, so a thin bucket (few samples relative to it) barely moves off
	// the raw score while a well-populated one gets the full correction.
	basisShrinkage = 2.0
	// basisImprovementThreshold is how much (in Brier) a per-basis recalibration must
	// beat the global one before we call the miscalibration provenance-structured.
	basisImprovementThreshold = 0.02
	// minBasisSamples: with fewer outcomes than this, bases that mean nothing beat one curve
	// for all by chance, and more often than one time in twenty.
	minBasisSamples = 30
)

// BasisRecalibration is the learned per-basis Platt correction: apply
// p_cal = sigmoid(Intercept + Slope·logit(p_raw)) to a path whose weakest hop basis
// is Basis. Slope≈1 & Intercept≈0 ⇒ that basis is already calibrated.
type BasisRecalibration struct {
	Basis     string  `json:"basis"`
	Samples   int     `json:"samples"`
	Intercept float64 `json:"intercept"`
	Slope     float64 `json:"slope"`
}

func logitP(p float64) float64 {
	p = clamp(p, 1e-6, 1-1e-6)
	return math.Log(p / (1 - p))
}

func sigmoidP(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

// plattFit fits logit(p_cal) = a + b·logit(p_raw) by ridge-regularized logistic MLE
// (Newton/IRLS), shrinking (a,b) toward the identity (0,1) with weight lambda.
func plattFit(samples []calSample, lambda float64) (a, b float64) {
	a, b = 0, 1 // identity start
	for iter := 0; iter < 50; iter++ {
		var g0, g1, h00, h01, h11 float64
		for _, s := range samples {
			z := logitP(s.p)
			mu := sigmoidP(a + b*z)
			w := mu * (1 - mu)
			if w < 1e-9 {
				w = 1e-9
			}
			r := mu - s.y
			g0 += r
			g1 += r * z
			h00 += w
			h01 += w * z
			h11 += w * z * z
		}
		g0 += 2 * lambda * a       // ridge gradient toward (0,1)
		g1 += 2 * lambda * (b - 1) //
		h00 += 2 * lambda
		h11 += 2 * lambda
		det := h00*h11 - h01*h01
		if math.Abs(det) < 1e-12 {
			break
		}
		da := (h11*g0 - h01*g1) / det
		db := (h00*g1 - h01*g0) / det
		a -= da
		b -= db
		if math.Abs(da)+math.Abs(db) < 1e-9 {
			break
		}
	}
	return a, b
}

func basisOf(s calSample) string {
	if s.basis == "" {
		return "unknown"
	}
	return s.basis
}

// plattFits returns the Platt coefficients of each group of samples, keyed by group.
func plattFits(samples []calSample, group func(calSample) string) map[string][2]float64 {
	byGroup := map[string][]calSample{}
	for _, s := range samples {
		k := group(s)
		byGroup[k] = append(byGroup[k], s)
	}
	fits := make(map[string][2]float64, len(byGroup))
	for k, sub := range byGroup {
		a, b := plattFit(sub, basisShrinkage)
		fits[k] = [2]float64{a, b}
	}
	return fits
}

// recalibrateByBasis fits a per-basis Platt correction and returns the Brier that
// basis-conditioned map reaches, the Brier that one Platt curve for all outcomes reaches, and
// the publishable per-basis curves.
//
// Both figures are of the same fit, on the same outcomes, each predicted by a curve fitted
// without it: what is left between them is the basis. The per-basis one used to be measured on
// the outcomes it was fitted to when there were fewer than twenty, and compared with an
// isotonic map, which needs more outcomes to settle. Then a correction per basis looked better in
// nine of ten small datasets whose scores needed none.
func recalibrateByBasis(samples []calSample) (byBasis, oneCurve float64, curves []BasisRecalibration) {
	n := len(samples)
	if n == 0 {
		return 0, 0, nil
	}
	fits := plattFits(samples, basisOf)
	bases := make([]string, 0, len(fits))
	for k := range fits {
		bases = append(bases, k)
	}
	sort.Strings(bases)
	counts := map[string]int{}
	for _, s := range samples {
		counts[basisOf(s)]++
	}
	for _, k := range bases {
		curves = append(curves, BasisRecalibration{Basis: k, Samples: counts[k], Intercept: fits[k][0], Slope: fits[k][1]})
	}
	all := func(calSample) string { return "" }
	return plattBrierCV(samples, foldCount(n), basisOf), plattBrierCV(samples, foldCount(n), all), curves
}

// plattBrierCV cross-validates a Platt recalibration with a curve for each group: fit on the
// train folds, score the held-out fold with each sample's own group's fit (a group unseen in
// training falls back to the raw score).
func plattBrierCV(samples []calSample, k int, group func(calSample) string) float64 {
	fold := folds(len(samples), k)
	var sum float64
	cnt := 0
	for f := 0; f < k; f++ {
		var train []calSample
		for i := range samples {
			if fold[i] != f {
				train = append(train, samples[i])
			}
		}
		fits := plattFits(train, group)
		for i := range samples {
			if fold[i] != f {
				continue
			}
			s := samples[i]
			pred := s.p // group unseen in training ⇒ raw score
			if ab, ok := fits[group(s)]; ok {
				pred = sigmoidP(ab[0] + ab[1]*logitP(s.p))
			}
			d := pred - s.y
			sum += d * d
			cnt++
		}
	}
	if cnt == 0 {
		return 0
	}
	return sum / float64(cnt)
}

// basisSegments splits the samples by weakest-evidence basis and calibrates each, so a
// residual error can be attributed to a provenance class (e.g. EPSS vs heuristic).
func basisSegments(samples []calSample) []CalibrationSegment {
	byBasis := map[string][]calSample{}
	for _, s := range samples {
		byBasis[basisOf(s)] = append(byBasis[basisOf(s)], s)
	}
	bases := make([]string, 0, len(byBasis))
	for k := range byBasis {
		bases = append(bases, k)
	}
	sort.Strings(bases)
	var out []CalibrationSegment
	for _, k := range bases {
		c := calibrationStats(byBasis[k])
		out = append(out, CalibrationSegment{
			Name: "basis:" + k, Samples: c.n, Brier: c.brier, ECE: c.ece,
			MeanPredicted: c.meanPred, ObservedRate: c.obsRate, Verdict: c.verdict,
		})
	}
	return out
}

// detectionStats summarizes, over confirmed verdicts that carry a detection report,
// how often the (reachable) path was caught - overall and among high-score paths.
func detectionStats(records []Record) *DetectionStats {
	var tested, detected, hiTested, hiDetected int
	for _, r := range records {
		if r.Outcome != Confirmed || r.Detected == nil {
			continue
		}
		tested++
		if *r.Detected {
			detected++
		}
		if r.PredictedScore >= highScoreThreshold {
			hiTested++
			if *r.Detected {
				hiDetected++
			}
		}
	}
	if tested == 0 {
		return nil
	}
	ds := &DetectionStats{Tested: tested, Detected: detected, HighScoreTested: hiTested, HasData: true}
	ds.DetectionRate = float64(detected) / float64(tested)
	if hiTested > 0 {
		ds.HighScoreDetectionRate = float64(hiDetected) / float64(hiTested)
	}
	return ds
}

// segmentByName returns the named segment, or nil.
func segmentByName(segs []CalibrationSegment, name string) *CalibrationSegment {
	for i := range segs {
		if segs[i].Name == name {
			return &segs[i]
		}
	}
	return nil
}

// diagnose folds the calibration, its recalibration floor, the structural segments
// and the detection summary into a single gate recommendation - the one line that
// answers "and therefore what should we build?".
func diagnose(cal Calibration) string {
	// The detection axis can fire regardless of calibration quality: if reachable,
	// high-score paths are frequently caught, the score over-predicts *undetected*
	// compromise no matter how well it predicts reachability.
	if d := cal.Detection; d != nil && d.HighScoreTested >= minCalibrationSamples && d.HighScoreDetectionRate >= detectionConcern {
		return "detection-axis (#7): reachable high-score paths are frequently detected/blocked, so the score over-predicts undetected compromise - add a P(reach and not-detected) term."
	}
	// Provenance-structured (P1), checked before low-resolution: if a curve per basis
	// materially beats one curve for all, the evidence basis supplies the
	// separation the raw score lacks - the miscalibration is provenance-structured (EPSS
	// hot, heuristic cold), not irreducibly low-resolution, and the per-basis map fixes
	// it where a single global curve can't. It is also the cheapest fix, so it precedes
	// the structural (#6) branch.
	if cal.Samples >= minBasisSamples && len(cal.RecalibrationByBasis) >= 2 &&
		cal.brierOneCurve-cal.BrierRecalibratedByBasis > basisImprovementThreshold {
		return fmt.Sprintf("per-basis recalibration (P1): the score is miscalibrated differently by evidence basis (e.g. EPSS runs hot, heuristic runs cold), which a single global rescale can't fix (Brier %.3f with a curve per basis, %.3f with one for all, on outcomes neither was fitted to) - apply the per-basis map (recalibrationByBasis).",
			cal.BrierRecalibratedByBasis, cal.brierOneCurve)
	}
	// Every claim below about ORDER - "the ranking is sound", "barely separates real from
	// fake" - is read from the discrimination metric, not inferred from calibration
	// quantities. It used to be inferred, and nothing stopped the diagnosis from calling a
	// ranking sound right above a Score order that read "not shown to beat chance".
	//
	// An order shown to be a coin or backwards is settled before resolution and structure:
	// no rescale fixes it, and a correlation-aware model (#6) on top of it would be model
	// complexity built on evidence that orders nothing. It stays after detection and
	// per-basis, which have their own evidence: mixing bases that run hot and cold can
	// flatten a pooled order that the per-basis map restores.
	disc := cal.Discrimination
	switch disc.Verdict {
	case "inverted":
		return fmt.Sprintf("inverted-order: a refuted path outranks a confirmed one more often than the reverse (%s) - no rescale fixes an order that points the wrong way; check the verdicts were not recorded with confirmed and refuted swapped, then the per-edge evidence.", aucText(disc))
	case "indistinguishable-from-chance":
		return fmt.Sprintf("low-resolution: the score's order cannot be told apart from chance (%s), so a rescale can't help - revisit the per-edge evidence before adding model complexity.", aucText(disc))
	}
	ordered := disc.Verdict == "discriminates"

	// Resolution: the per-bin observed rates hug the base rate, so the score explains
	// little of the outcomes and no rescale can add what isn't there. What it says about
	// the order depends on whether the order was graded.
	if resolutionSkill(cal) < lowResolutionSkill {
		if ordered {
			return fmt.Sprintf("low-resolution: the order beats chance (%s) but the score explains little of the outcomes, and a rescale can't add what isn't there - revisit the per-edge evidence before adding model complexity.", aucText(disc))
		}
		return "low-resolution: the score's bins barely move away from the base rate, so a rescale can't help, and its order is not yet graded - revisit the per-edge evidence before adding model complexity."
	}
	// Structural (#6): a segment miscalibrated *more than the rest* needs its own curve,
	// which a single global rescale can't provide.
	if s := structuralSegment(cal); s != "" {
		return s
	}
	// Has resolution, no structural concentration ⇒ any remaining calibration error is a
	// monotone rescale away (apply recalibrationMap), unless it's already calibrated.
	if cal.Verdict == "well-calibrated" {
		return "calibrated: predicted scores match observed outcomes; no model change indicated - keep validating."
	}
	if ordered {
		return fmt.Sprintf("recalibrate-first: the ranking is sound (%s) but the scores are mis-scaled - apply the recalibrationMap before building any new model.", aucText(disc))
	}
	return fmt.Sprintf("recalibrate-first: the scores are mis-scaled and a monotone rescale is indicated, but the ranking itself is not yet graded (it needs at least %d confirmed and %d refuted verdicts) - apply the recalibrationMap, and keep validating before building any new model.", minDiscriminationPerClass, minDiscriminationPerClass)
}

// aucText is the measurement a ranking claim rests on, printed beside the claim so that a
// sound-but-weak order (AUC 0.58) cannot pass for a strong one.
func aucText(d Discrimination) string {
	return fmt.Sprintf("AUC %.2f [%.2f-%.2f]", d.AUC, d.AUCLow, d.AUCHigh)
}

// resolutionSkill is the Murphy resolution divided by the uncertainty (base-rate
// variance) - the fraction of the variance the score explains, like an R². Computed
// from the reliability bins so it doesn't overfit the way an in-sample isotonic fit
// would. Returns a large value when uncertainty is ~0 (a degenerate base rate) so the
// low-resolution branch doesn't fire spuriously.
func resolutionSkill(cal Calibration) float64 {
	u := cal.ObservedRate * (1 - cal.ObservedRate)
	if u < 0.02 {
		return 1
	}
	total := 0
	for _, b := range cal.Bins {
		total += b.Count
	}
	if total == 0 {
		return 1
	}
	var resolution float64
	for _, b := range cal.Bins {
		if b.Count == 0 {
			continue
		}
		d := b.ObservedRate - cal.ObservedRate
		resolution += (float64(b.Count) / float64(total)) * d * d
	}
	return resolution / u
}

// structuralSegment returns a #6 diagnosis when a structural segment (correlated or
// long paths) is miscalibrated noticeably more than its complement - a per-segment
// error a single global rescale can't fix.
func structuralSegment(cal Calibration) string {
	globalGap := math.Abs(cal.MeanPredicted - cal.ObservedRate)
	check := func(segName, refName, msg string) string {
		seg := segmentByName(cal.Segments, segName)
		if seg == nil || seg.Samples < minCalibrationSamples || seg.Verdict == "well-calibrated" || seg.Verdict == "insufficient-data" {
			return ""
		}
		ref := globalGap
		if r := segmentByName(cal.Segments, refName); r != nil && r.Samples >= minCalibrationSamples {
			ref = math.Abs(r.MeanPredicted - r.ObservedRate)
		}
		if math.Abs(seg.MeanPredicted-seg.ObservedRate) > ref+calibrationGapTolerance {
			return msg
		}
		return ""
	}
	if m := check("correlated-hops", "independent-hops",
		"structural (#6): error concentrates on correlated-hop paths, where the independence assumption breaks - consider a correlation-aware model (Bayesian Attack Graph)."); m != "" {
		return m
	}
	return check("long-path", "short-path",
		"structural (#6): error concentrates on long paths, where the product compounds its error - consider a correlation-aware model.")
}

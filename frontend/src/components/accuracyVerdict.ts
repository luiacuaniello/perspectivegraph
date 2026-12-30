import type { Calibration, Discrimination } from "../api/client";

// Below this many recorded outcomes a calibration verdict is a direction, not a finding.
//
// It is not a statistical threshold so much as an honesty one: at n=14 the 95% interval
// on an observed rate spans roughly 42%-90%, so an 11-point gap between predicted and
// observed sits comfortably inside the noise. The Accuracy page and the Today card both
// state the verdict, and both must say the same thing about it.
export const PROVISIONAL_BELOW = 30;

export function isProvisional(c?: Calibration | null): boolean {
  return !!c?.hasData && c.samples < PROVISIONAL_BELOW;
}

// orderSays is what the outcomes say about the order that the scores put routes in. The
// calibration's verdict does not say it: a score that orders nothing, or the wrong way round,
// matches the average as soon as its mean does.
export function orderSays(c?: Calibration | null): string {
  switch (c?.discrimination?.verdict) {
    case "discriminates":
      return "The order holds: as a rule, the routes that turned out real score higher than the refuted ones.";
    case "inverted":
      return "The order is the wrong way round: as a rule, the refuted routes score higher than the confirmed ones. Do not work down the list by score, and check first that confirmed and refuted were not swapped when the outcomes were recorded.";
    case "indistinguishable-from-chance":
      return "The order has not been shown to mean anything: chance alone could put the confirmed routes where they are.";
    default:
      return "The order of the routes has not been graded yet: that takes ten confirmed outcomes and ten refuted ones.";
  }
}

// edgeOrderSays is the same for the per-CVE forecasts, where the order is all that the graded event
// can speak of. There the outcomes are CVEs that CISA catalogued as exploited, and CVEs it did not.
export function edgeOrderSays(d?: Discrimination | null): string {
  const auc = d?.auc == null ? "" : ` (AUC ${d.auc.toFixed(2)}, 95% interval ${d.aucLow?.toFixed(2)}-${d.aucHigh?.toFixed(2)}; 0.50 is a coin)`;
  switch (d?.verdict) {
    case "discriminates":
      return `The order holds: CVEs scored higher were catalogued as exploited more often than those scored lower${auc}.`;
    case "inverted":
      return `The order is upside down: CVEs scored higher were catalogued as exploited less often than those scored lower${auc}.`;
    case "indistinguishable-from-chance":
      return `The order has not been shown to mean anything: chance alone could spread the exploited CVEs over the scores like this${auc}.`;
    default:
      return `Too early to tell whether CVEs scored higher get exploited more often: that takes ten that were catalogued as exploited and ten that were not${d ? `, and there are ${d.positives} and ${d.negatives}` : ""}.`;
  }
}

// meaningFor is the instruction the verdict implies, in the reader's terms: how to read a
// score today. It never names a statistic or an API field - those are in the details.
export function meaningFor(c?: Calibration): string {
  if (!c?.hasData) {
    return "read every score as an expert estimate: nothing has graded it yet. Record red-team or BAS outcomes against the routes and this page starts grading them.";
  }
  const gap = Math.round(Math.abs(c.meanPredicted - c.observedRate) * 100);
  if (isProvisional(c)) {
    const lean =
      c.verdict === "overconfident"
        ? " So far they lean high."
        : c.verdict === "underconfident"
          ? " So far they lean low."
          : c.verdict === "calibrated-on-average"
            ? " So far the average holds up, individual scores do not."
            : c.verdict === "well-calibrated"
              ? " So far they hold up."
              : "";
    return `adjust nothing yet, and do not read the scores as probabilities: ${c.samples} outcome${c.samples === 1 ? "" : "s"} cannot say how far a score is off.${lean} ${orderSays(c)}`;
  }
  switch (c.verdict) {
    case "well-calibrated":
      return `read the scores as probabilities: a route at 70% turns out real about 70% of the time. ${orderSays(c)}`;
    case "calibrated-on-average":
      return `do not read the scores as probabilities: the average is right, but individual scores are not. ${orderSays(c)}`;
    case "overconfident":
      return `read the probabilities as about ${gap} points too high. ${orderSays(c)}`;
    case "underconfident":
      return `read the probabilities as about ${gap} points too low: attackers get further than the scores say. ${orderSays(c)}`;
    default:
      return "adjust nothing yet: there are too few outcomes to say how far the scores are off.";
  }
}

// Wilson's 95% interval on an observed rate. A bin of three outcomes at 67% could be
// anywhere from about 21% to 94%, and a dot drawn without that says it is exactly 67%.
export function wilson(rate: number, n: number): [number, number] {
  if (n <= 0) return [0, 1];
  const z = 1.96;
  const z2 = z * z;
  const centre = (rate + z2 / (2 * n)) / (1 + z2 / n);
  const half = (z * Math.sqrt((rate * (1 - rate)) / n + z2 / (4 * n * n))) / (1 + z2 / n);
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}

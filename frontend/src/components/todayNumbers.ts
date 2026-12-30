import type { Fix, RiskSimulation } from "../api/client";
import { chance } from "./pathLanguage";
import type { Estate } from "./todayHeadline";

// shareRound turns fractions into whole percentages that add up to the rounded total.
//
// Rounded one by one, three fixes cutting 30.7%, 19.7% and 10.6% of the risk read "31%",
// "20%" and "11%" beside a sentence saying they cut 61% together - a sum anyone checks in
// their head, and the first number on the page that does not add up. The largest-remainder
// method hands the leftover points to the shares that lost the most in rounding, so the
// parts always sum to the whole the page prints.
export function shareRound(fractions: number[]): number[] {
  const exact = fractions.map((f) => f * 100);
  const floors = exact.map(Math.floor);
  const total = Math.round(exact.reduce((a, v) => a + v, 0));
  let left = total - floors.reduce((a, v) => a + v, 0);
  const order = exact
    .map((v, i) => ({ i, rem: v - Math.floor(v) }))
    .sort((a, b) => b.rem - a.rem || a.i - b.i);
  const out = floors.slice();
  for (const { i } of order) {
    if (left <= 0) break;
    out[i] += 1;
    left -= 1;
  }
  return out;
}

// The open routes the page is about: the reader's, or those through one application.
type Routes = Pick<Estate, "app" | "open" | "more">;

// onRoutes says how many of them the changes are on.
export function onRoutes(fixes: Fix[], { app, open, more }: Routes): string {
  const [whose, through] = app ? ["the", ` through ${app}`] : ["your", ""];
  if (open === 1) return `${whose} only open route${through}`;
  return `${fixes.reduce((n, f) => n + f.pathCount, 0)} of ${whose} ${open}${more ? " or more" : ""} open routes${through}`;
}

// planSays is what the changes on the page do to the open routes. What is left after them comes
// from a search of the graph (openAfter): each closes the routes it is on, and another route
// between the same two assets can take the place of one. Without that count - an older engine,
// or no time for it - the sentence says only what the changes are on.
export function planSays(fixes: Fix[], routes: Routes): string {
  const { open } = routes;
  const one = fixes.length === 1;
  const changes = one ? "The change below" : `The ${fixes.length} changes below`;
  const left = fixes[fixes.length - 1].openAfter;
  if (left == null) return `${changes} ${one ? "is" : "are"} on ${onRoutes(fixes, routes)}.`;
  if (left === 0) return `${changes} close${one ? "s" : ""} ${open === 1 ? "your only open route" : `all ${open} of your open routes`}.`;
  const leave = `${changes} leave${one ? "s" : ""}`;
  if (left >= open) return `${leave} as many routes open as there are now: others take the place of those they close.`;
  return `${leave} ${left} of your ${open} open routes.`;
}

// riskBandNote says how firm the overall compromise estimate is. It used to have a section
// of its own on the Accuracy page, away from any risk number; it now explains the risk
// figure on Today, beside the number it qualifies.
export function riskBandNote(risk: RiskSimulation): string {
  const pct = (v: number) => `${Math.round(v * 100)}%`;
  if (risk.anyCompromiseProbability >= 0.99) {
    // Pinned at the top, "between 100% and 100%" read like a bug. It is saturation.
    return `The chance that at least one sensitive asset falls is saturated at ${pct(
      risk.anyCompromiseProbability,
    )}: with this many open routes some asset falls in almost every simulated attack, so that number cannot tell bad from worse, and resampling the evidence cannot move it. Cut routes and it starts carrying information again; until then the per-asset figures are the ones that move.`;
  }
  const { sensitivityLow: low, sensitivityHigh: high } = risk;
  const falls = `The chance that at least one sensitive asset falls is ${chance(risk.anyCompromiseProbability)}`;
  if (low == null || high == null) return `${falls}.`;
  const width = high - low;
  const band = `${falls}; resampling every edge probability from its evidence puts it between ${pct(low)} and ${chance(high)}.`;
  return width < 0.05
    ? `${band} That band is narrow: moving each probability within what is known about it hardly moves the total. That happens with good evidence, and also when many routes add up.`
    : `${band} That band is wide: treat the number qualitatively until more of its edges are evidence-backed.`;
}

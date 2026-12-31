import type { AttackPath, SuppressionReason } from "../api/client";

// Three separate visual channels, one fact each.
//
// Before this, colour carried three different meanings at once: amber was a crown jewel
// AND a P2 band AND a policy warning; red was "actively exploited" AND a high score AND a
// runtime flag. Nothing could be read at a glance because no channel was reliable.
//
//   colour  → where the route is in its lifecycle (new / triaged / fixing / verified)
//   bar+num → how urgent it is (priority), never colour
//   icon    → what kind of asset it reaches
//
// Severity deliberately leaves the colour channel. It is a bar and a number, so the page
// still ranks correctly for someone who cannot separate a red from a green - and so that
// colour is free to say the thing colour is actually good at: state.

export type RouteStatus = "new" | "back" | "triaged" | "fixing" | "proven" | "partly" | "refuted" | "conflict";

export const STATUS_META: Record<RouteStatus, { label: string; className: string; hint: string; glyph?: string }> = {
  new: {
    label: "New",
    className: "text-status-new",
    hint: "No decision in force: not triaged yet, or an acceptance has lapsed or its ticket was closed.",
  },
  // As urgent as New, and not new: see decidedBefore.
  back: {
    label: "Back",
    className: "text-status-new",
    hint: "A decision on this route has expired, or its ticket was closed, and the route is open.",
  },
  triaged: {
    label: "Triaged",
    className: "text-status-triaged",
    hint: "A decision was recorded: accepted, false positive, mitigated or duplicate.",
  },
  fixing: {
    label: "Fixing",
    className: "text-status-fixing",
    hint: "A remediation ticket is open for this route.",
  },
  // Proven and Refuted were ONE state called "Verified", which was wrong in the way that
  // matters: it showed the same green pill whether a tester had confirmed the route was
  // exploitable or proven it was not. Those demand opposite actions - fix it, or suppress
  // it as a false positive - and the green read as "checked, fine" for both.
  //
  // Proven was the only filled pill on the board, and a solid block outweighed the name of
  // the asset beside it - the one thing the row is about. It keeps the strongest text and a
  // check mark instead of the dot, which is enough to find it without shouting.
  proven: {
    label: "Proven",
    className: "text-slate-800",
    hint: "A red-team or BAS run walked this route end to end. Not a model estimate - it was done.",
    glyph: "✓",
  },
  // As strong as Proven, without its check mark: nobody has walked this one to its end.
  partly: {
    label: "Partly walked",
    className: "text-slate-800",
    hint: "A red-team or BAS run got part of the way along this route, and not to its end. The route's detail says who, and what they noted.",
  },
  // Neutral, not green. Green reads as "defended", and a refuted route is not defended - a
  // tester failed to walk it, which is evidence against the engine's claim, no more.
  refuted: {
    label: "Refuted",
    className: "text-slate-500",
    hint: "A tester tried this route and it did not work. The engine was wrong; suppress it as a false positive.",
  },
  // A refuted route with a runtime alert on it, or to an asset open to anyone. The green
  // of Refuted would tell the reader to suppress the one route whose evidence says it is
  // live. Outlined rather than a new hue, like Proven: red stays reserved for runtime.
  conflict: {
    label: "Evidence conflicts",
    className: "border border-current text-slate-800 px-1.5 rounded",
    hint: "A tester could not walk this route, but a runtime alert fired on it or the asset is open to anyone. A failed test does not undo that - find out which is wrong before suppressing it.",
  },
};

// The engine already knows all of these - it opens tickets, records suppressions and
// stores validation verdicts. The UI simply never showed them as a state, so the same
// route looked identical whether it had been triaged an hour ago or never touched.
//
// The verdict outcome is read, not just its existence: "partial" goes before the ticket and
// the decision, as "confirmed" does, because a route an attacker got part way along works well
// enough to matter. It is not called proven: that says that somebody walked all of it.
export function routeStatus(path: AttackPath): RouteStatus {
  const outcome = path.validation?.outcome;
  if (outcome === "confirmed") return "proven";
  if (outcome === "partial") return "partly";
  if (outcome === "refuted") return path.runtimeConfirmed || path.directAccess ? "conflict" : "refuted";
  if (path.ticket) return "fixing";
  if (path.suppressed || path.suppression) return "triaged";
  return decidedBefore(path).length > 0 ? "back" : "new";
}

// What was decided on a route and holds no longer, the latest first. Without it, a route that
// comes back to the list reads as one that nobody has seen.
export function decidedBefore({ lapsedSuppression: lapsed, closedTicket: closed }: AttackPath): { text: string; note?: string | null }[] {
  const day = (at: string) => new Date(at).toLocaleDateString();
  const past: { at: string; text: string; note?: string | null }[] = [];
  if (lapsed?.expiresAt) {
    const why = lapsed.reason.replace("-", " ");
    past.push({ at: lapsed.expiresAt, text: `Suppression expired ${day(lapsed.expiresAt)} (${why}, ${lapsed.owner})`, note: lapsed.note });
  }
  if (closed?.closedAt) past.push({ at: closed.closedAt, text: `Ticket closed ${day(closed.closedAt)} (${closed.owner}), but the route is open` });
  return past.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
}

// The list's shape: one group per sensitive asset, in the engine's order, and the routes a
// tester disproved set apart.
//
// Grouped because the same asset keeps coming back: cluster-admin reached four ways read as
// four unrelated rows, when the question is "what do I stand to lose, and by how many
// routes". A group sits where its most urgent route sits - the order is still the engine's,
// read one asset at a time.
//
// Refuted routes leave the groups. They were already at the bottom (the engine drops them to
// P3), but mixed in with routes nobody has tested they looked like work still to do. A
// refuted route with a runtime alert on it is not here: that is a conflict, and it stays
// where the alert puts it.
export interface TargetGroup {
  key: string;
  target: AttackPath["nodes"][number] | undefined;
  routes: AttackPath[];
}

export function groupByTarget(paths: AttackPath[]): { groups: TargetGroup[]; refuted: AttackPath[] } {
  const groups: TargetGroup[] = [];
  const byKey = new Map<string, TargetGroup>();
  const refuted: AttackPath[] = [];
  for (const p of paths) {
    if (routeStatus(p) === "refuted") {
      refuted.push(p);
      continue;
    }
    const target = p.nodes[p.nodes.length - 1];
    const key = target?.id ?? p.id;
    let g = byKey.get(key);
    if (!g) {
      g = { key, target, routes: [] };
      byKey.set(key, g);
      groups.push(g);
    }
    g.routes.push(p);
  }
  return { groups, refuted };
}

// Why no step stands between an attacker and the asset of a direct-access path.
export const nothingBetween = (path: Pick<AttackPath, "entry">): string =>
  path.entry === "credential" ? "if its credentials leak" : "open to anyone";

// routeLabel names a route in one line: "entry → target", or, for a sensitive asset
// open to anyone - a direct-access path, the asset alone - the asset and why, since
// "customer-exports → customer-exports" reads as a route from itself.
export function routeLabel(path: AttackPath): string {
  const to = path.nodes[path.nodes.length - 1]?.name ?? "?";
  if (path.directAccess) return `${to} (${nothingBetween(path)})`;
  return `${path.nodes[0]?.name ?? "?"} → ${to}`;
}

// Why a path is suppressed, as the list and the page of the path offer it.
export const REASONS: { value: SuppressionReason; label: string; hint: string }[] = [
  { value: "accept-risk", label: "Accept risk", hint: "A human accepts this exposure, eyes open." },
  { value: "false-positive", label: "False positive", hint: "The path or correlation is not real." },
  { value: "mitigating-control", label: "Mitigating control", hint: "A control outside the graph already blocks it." },
  { value: "duplicate", label: "Duplicate", hint: "Tracked under another path or ticket." },
];

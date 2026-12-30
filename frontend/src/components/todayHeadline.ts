import { spelled, violationTotals, type AttackPath, type CrownJewelRisk, type RiskSimulation, type Violation } from "../api/client";
import { bareName } from "./pathLanguage";

// What Today says first, decided here for every state an estate can be in. The all-clear is the
// sentence people act on by doing nothing, so it is said only when the engine had something to
// look for, looked, and found nothing.

export interface Estate {
  // The application chosen in the menu: then the routes are the ones through it. The assets and
  // the violations stay everybody's, because the engine does not count them by application.
  app?: string;
  apps?: string[]; // the applications that the reader's access is limited to
  open: number; // the open routes
  more?: boolean; // and there can be more: the page has the first of an application's
  paths: AttackPath[]; // the first of them, as the page has them
  decided?: number; // the routes that somebody suppressed: found, and not open
  moreDecided?: boolean; // and there can be more of these
  suppressed?: AttackPath[]; // the first of them
  risk: RiskSimulation | null; // null, as the violations, when the engine could not read it
  violations: Violation[] | null;
  // How many assets a route can start from, and how many are sensitive. An older engine does
  // not say.
  entryPoints?: number;
  crownJewels?: number;
  staleSince?: string; // when the analysis read the graph, if the next one is overdue
}

// The name of an asset in the headline, which opens the route to it.
export interface RouteName {
  name: string;
  route: string;
}
export type Words = (string | RouteName)[];

export interface Headline {
  // found: something to act on. clear: looked, and nothing there. unknown: nothing was looked for.
  kind: "found" | "clear" | "unknown";
  title: Words;
  text?: string;
  help?: { label: string; href: string };
}

const MARKERS = "https://docs.a3thinker.it/manual/onboarding/#3-the-two-markers-that-make-paths-appear";

// The invariant that reports a sensitive asset the internet reaches directly. There is no route
// to such an asset, because there is no step to take, so nothing else on the page names it.
const EXPOSED_ITSELF = "no-internet-exposed-sensitive-asset";

const DAY = 86_400_000;

export function headline(e: Estate, now = Date.now()): Headline {
  const live = e.paths.filter((p) => p.runtimeConfirmed);
  return live.length > 0 ? { kind: "found", title: alertWords(live, now) } : standing(e, now);
}

// standing is the headline without the alerts: what can be reached.
export function standing(e: Estate, now = Date.now()): Headline {
  const { count, exposed, exposedNames } = reachableAssets(e);
  const { decided = 0, suppressed = [] } = e;
  const when = e.staleSince ? `as of ${clock(e.staleSince, now)}` : "today";
  const through = e.app ? ` through ${spelled(e.app)}` : "";
  const noRoute = `No route${through}`;
  // What a limited reader sees none of can be there for others.
  const limited = !!e.apps?.length;
  const seen = (sentence: string, what: string) => (limited ? sentence.replace(what, () => `${what} that you can see`) : sentence);
  // What did not arrive could have shown more.
  const partial = !e.risk || !e.violations;

  // The simulation takes no notice of a decision: it still reaches what the suppressed routes
  // lead to.
  const allDecided =
    e.open === 0 &&
    decided > 0 &&
    (e.more
      ? `The first ${decided} routes${through} are suppressed. There can be more.`
      : seen(`${noRoute} is open: ${decided === 1 ? "the only one found is suppressed" : `all ${decided}${e.moreDecided ? " or more" : ""} are suppressed`}.`, noRoute));
  if (allDecided && exposed === 0) {
    const targets = new Set(suppressed.flatMap((p) => p.nodes.slice(-1)).map((n) => n.id)).size;
    return {
      kind: "found",
      title: [allDecided],
      text: suppressed.length < decided ? undefined : `${decided === 1 ? "It leads" : "They lead"} to ${targets} sensitive asset${targets === 1 ? "" : "s"}.`,
    };
  }
  if (!allDecided && (e.open > 0 || count > exposed)) {
    return {
      kind: "found",
      title: [`${e.more || partial ? "At least " : ""}${assets(count)} reachable${through} ${when}.`],
      text:
        exposed === 0
          ? undefined
          : `${count === 1 ? "It is" : exposed === count ? "All of them are" : `${exposed} of them ${exposed === 1 ? "is" : "are"}`} exposed to the internet directly: ${exposedNames} (no route needed).`,
    };
  }
  if (exposed > 0) {
    return {
      kind: "found",
      title: [`${assets(exposed)} exposed to the internet: ${exposedNames} (no route needed).`],
      text: `Anyone on the internet can try to get in: only ${exposed === 1 ? "its own password or access rule protects it" : "their own passwords or access rules protect them"}.${allDecided ? ` ${allDecided}` : ""}`,
    };
  }

  if (!e.risk || !e.violations) {
    return {
      kind: "unknown",
      title: ["No answer: a part of the data did not arrive."],
      text: "The line at the top of the page says which part, and why. The page asks again every few seconds.",
    };
  }

  // The simulation lists every sensitive asset, at 0% when no attack reached it. It lists none
  // when there was nothing to reach or nowhere to start from, and before the first analysis.
  const looked = e.risk.crownJewels.length;
  if (looked > 0 && e.app) return { kind: "clear", title: [seen(`${noRoute} is open ${when}.`, noRoute)] };
  if (looked > 0) {
    return {
      kind: "clear",
      title: [seen(`Nothing sensitive is reachable ${when}.`, "Nothing sensitive")],
      text: `The engine looked for a route to ${looked === 1 ? "the one sensitive asset" : `each of the ${looked} sensitive assets`} ${limited ? "that you can see" : "it knows"}, and found none.`,
    };
  }
  if (e.crownJewels === 0) {
    return {
      kind: "unknown",
      title: [seen("No answer yet: no asset is marked sensitive.", "no asset")],
      text: "A route has to lead to something. Tag what an attacker would want, such as a customer database.",
      help: { label: "How to mark an asset sensitive", href: MARKERS },
    };
  }
  if (e.entryPoints === 0) {
    return {
      kind: "unknown",
      title: [seen("Nothing is exposed to the internet, as far as the engine knows.", "Nothing")],
      text: "A route has to start somewhere, so there is none to look for. If something is exposed, the source that shows it is not connected, or does not say so.",
      help: { label: "What makes an asset an entry point", href: MARKERS },
    };
  }
  if (e.crownJewels && e.entryPoints) {
    return {
      kind: "unknown",
      title: ["The analysis of your data has not finished yet."],
      text: "This page refreshes itself when it has.",
    };
  }
  return {
    kind: "unknown",
    title: ["No answer yet."],
    text: "The last analysis had no sensitive asset to look for, or nothing exposed to the internet to start from.",
    help: { label: "How to mark both", href: MARKERS },
  };
}

// alertWords says that a sensor saw something on these routes, and when: an alert counts for a
// day by default, and one from this morning asks for something else than one from a minute ago. Every asset
// the routes lead to is counted: naming only the first hid the customer database behind it.
export function alertWords(live: AttackPath[], now = Date.now()): Words {
  const names: RouteName[] = [];
  for (const p of live) {
    const to = target(p);
    if (to.name && !names.some((n) => n.name === to.name)) names.push(to);
  }
  const [first, second] = names;
  const { alerts, when } = fired(live, now);
  return [
    `${alerts} fired on ${live.length === 1 ? "a route" : `${live.length} routes`}`,
    ...(first ? [" into ", first] : []),
    ...(names.length === 2 ? [" and ", second] : names.length > 2 ? [` and ${names.length - 1} other assets`] : []),
    `${when}.`,
  ];
}

// decidedAlertWords says the same of routes that somebody suppressed. They are off the board, and
// the alert can be the very reason they were suppressed, so the sentence names each decision.
export function decidedAlertWords({ paths, suppressed = [] }: Pick<Estate, "paths" | "suppressed">, now = Date.now()): Words | null {
  const live = suppressed.filter((p) => p.runtimeConfirmed);
  if (live.length === 0) return null;
  const { alerts, when } = fired(live, now);
  const also = paths.some((p) => p.runtimeConfirmed) ? " also" : "";
  const shown = live.slice(0, live.length > 3 ? 2 : 3);
  return [
    `${alerts}${also} fired on ${live.length === 1 ? "a suppressed route" : `${live.length} suppressed routes`}${when}: `,
    ...shown.flatMap((p, i): Words => [
      i === 0 ? "" : i === live.length - 1 ? " and " : ", ",
      target(p),
      p.suppression ? ` (${p.suppression.reason.replace(/-/g, " ")}, ${p.suppression.owner})` : "",
    ]),
    live.length > shown.length ? ` and ${live.length - shown.length} more.` : ".",
  ];
}

// The asset a route leads to, without the "(AdministratorAccess)" that the engine adds.
const target = (p: AttackPath): RouteName => ({ name: bareName(p.nodes[p.nodes.length - 1]?.name ?? ""), route: p.id });

function fired(live: AttackPath[], now: number): { alerts: string; when: string } {
  const seen = new Map(live.flatMap((p) => p.nodes.filter((n) => n.runtimeAlert)).map((n) => [n.id, n.runtimeAlertAt]));
  const times = [...seen.values()].flatMap((at) => (at ? [Date.parse(at)] : [])); // an older engine does not say
  const many = seen.size > 1;
  return {
    alerts: many ? "Runtime alerts" : "A runtime alert",
    when: times.length > 0 ? `${many ? ", the latest" : ""} ${ago(Math.max(...times), now)}` : "",
  };
}

function ago(at: number, now: number): string {
  const minutes = Math.floor((now - at) / 60_000);
  if (minutes < 1) return "just now";
  const [n, unit] = minutes < 60 ? [minutes, "minute"] : minutes < 48 * 60 ? [Math.floor(minutes / 60), "hour"] : [Math.floor(minutes / 1440), "day"];
  return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}

// whoseTraffic says what is known of the alert's cause. An alert on a tested route is often the
// test itself, and guessing between that and an intruder is not something to leave to the person
// on call at 3am. It can be the test only when each of the routes was tested within a day; an
// older verdict is a fact to show, and explains nothing.
export function whoseTraffic(live: AttackPath[], now = Date.now()): { mayBeYours: boolean; text: string } {
  const one = live.length === 1;
  const tests = live.flatMap((p) => p.validation ?? []).sort((a, b) => (b.testedAt ?? "").localeCompare(a.testedAt ?? ""));
  if (tests.length === 0) {
    return { mayBeYours: false, text: `No test verdict is recorded against ${one ? "it" : "them"}. Nobody has claimed this traffic.` };
  }
  if (tests.length === live.length && tests.every((t) => t.testedAt && now - Date.parse(t.testedAt) < DAY)) {
    const who = [...new Set(tests.map((t) => t.source))].join(" and ");
    return { mayBeYours: true, text: `${one ? "It" : "Each"} was tested by ${who} in the last 24 hours, so this traffic may be your own test, not an intruder.` };
  }
  const [last] = tests;
  const which = one ? "It was" : tests.length === live.length ? "They were" : `${tests.length} of these ${live.length} routes ${tests.length === 1 ? "was" : "were"}`;
  const day = last.testedAt ? ` on ${date(last.testedAt, now)}` : "";
  return {
    mayBeYours: false,
    text: `${which} tested${tests.length > 1 ? ", the last time" : ""} by ${last.source}${day} (${last.outcome}). Nobody has claimed this traffic.`,
  };
}

// clock is a time of today, "09:12", or of another day, "27 December, 09:12".
export function clock(iso: string, now = Date.now()): string {
  const d = new Date(iso);
  const time = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  return d.toDateString() === new Date(now).toDateString() ? time : `${date(iso, now)}, ${time}`;
}

function date(iso: string, now: number): string {
  const d = new Date(iso);
  const year = d.getFullYear() === new Date(now).getFullYear() ? undefined : "numeric";
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year });
}

// reachableAssets counts the sensitive assets an attacker can get to: those that simulated
// attacks reached, those the open routes lead to - 2,000 attacks can all miss a route of 0.03% -
// and those the internet reaches directly. Of one application, only what the routes through it
// lead to.
export function reachableAssets(e: Pick<Estate, "app" | "paths" | "risk" | "violations">) {
  const targets = new Set(e.paths.flatMap((p) => p.nodes.slice(-1)).map((n) => n.id));
  const byRoute = (e.risk?.crownJewels ?? []).filter((j) => targets.has(j.id) || (!e.app && j.compromiseProbability > 0));
  const ids = new Set([...targets, ...byRoute.map((j) => j.id)]);
  const itself = e.app ? [] : (e.violations ?? []).filter((v) => v.invariantId === EXPOSED_ITSELF);
  const direct = itself.flatMap((v) => v.nodes.slice(-1));
  for (const n of direct) ids.add(n.id);
  const exposed = violationTotals(itself).get(EXPOSED_ITSELF) ?? 0;
  return {
    count: ids.size + exposed - direct.length,
    worst: byRoute[0] as CrownJewelRisk | undefined, // the engine lists the likeliest first
    exposed,
    exposedNames: named(direct.map((n) => n.name), exposed),
  };
}

const assets = (n: number) => `${n} sensitive asset${n === 1 ? " is" : "s are"}`;

// named lists up to three names, or two and how many more there are.
export function named(names: string[], total: number): string {
  const shown = names.slice(0, total > 3 ? 2 : 3);
  const last = total > shown.length ? `${total - shown.length} more` : shown.pop();
  return shown.length > 0 ? `${shown.join(", ")} and ${last}` : (last ?? "");
}

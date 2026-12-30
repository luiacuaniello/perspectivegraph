import { describe, expect, it } from "vitest";
import type { AttackPath, Node, RiskSimulation, Violation } from "../api/client";
import { alertWords, decidedAlertWords, headline, whoseTraffic, type Estate, type Words } from "./todayHeadline";

const node = (id: string, name = id) => ({ id, name, label: "Database" }) as Node;
const route = (to: string) => ({ id: `r-${to}`, nodes: [node("lb"), node(to)], steps: [] }) as unknown as AttackPath;
const jewels = (...probabilities: number[]) =>
  ({
    crownJewels: probabilities.map((p, i) => ({ id: `db-${i + 1}`, name: `db-${i + 1}`, label: "Database", compromiseProbability: p, ciLow: p, ciHigh: p })),
  }) as RiskSimulation;
const exposed = (name: string, total: number): Violation => ({
  invariantId: "no-internet-exposed-sensitive-asset",
  description: "",
  severity: "CRITICAL",
  nodes: [node(name)],
  total,
});

const estate = (over: Partial<Estate>): Estate => ({
  open: 0,
  paths: [],
  risk: jewels(0, 0),
  violations: [],
  entryPoints: 1,
  crownJewels: 2,
  ...over,
});
const plain = (words: Words) => words.map((w) => (typeof w === "string" ? w : w.name)).join("");
const says = (over: Partial<Estate>) => {
  const { kind, title, text } = headline(estate(over));
  return [kind, plain(title), text];
};

describe("the headline of Today", () => {
  it("gives the all-clear when the engine looked and found nothing", () => {
    expect(says({})).toEqual([
      "clear",
      "Nothing sensitive is reachable today.",
      "The engine looked for a route to each of the 2 sensitive assets it knows, and found none.",
    ]);
    expect(says({ risk: jewels(0), crownJewels: 1 })[2]).toBe(
      "The engine looked for a route to the one sensitive asset it knows, and found none.",
    );
  });

  // The engine answers from its last analysis for as long as the next one fails.
  it("says as of when, once the next analysis is overdue", () => {
    const now = new Date(2026, 11, 29, 14, 30).getTime();
    const since = (...at: [number, number, number, number, number]) => ({ staleSince: new Date(...at).toISOString() });
    const title = (over: Partial<Estate>) => plain(headline(estate(over), now).title);
    expect(title(since(2026, 11, 29, 9, 12))).toBe("Nothing sensitive is reachable as of 09:12.");
    expect(title({ ...since(2026, 11, 27, 9, 12), open: 1, paths: [route("db-1")] })).toBe(
      "1 sensitive asset is reachable as of 27 December, 09:12.",
    );
  });

  // Each of these printed the all-clear.
  it("gives none when there was nothing to look for, and says what is missing", () => {
    const nothing = { risk: jewels() };
    expect(says({ ...nothing, crownJewels: 0 }).slice(0, 2)).toEqual(["unknown", "No answer yet: no asset is marked sensitive."]);
    expect(says({ ...nothing, crownJewels: 0, entryPoints: 0 })[1]).toBe("No answer yet: no asset is marked sensitive.");
    expect(says({ ...nothing, entryPoints: 0 }).slice(0, 2)).toEqual([
      "unknown",
      "Nothing is exposed to the internet, as far as the engine knows.",
    ]);
    expect(says(nothing).slice(0, 2)).toEqual(["unknown", "The analysis of your data has not finished yet."]);
    // An engine that does not count the two.
    expect(says({ ...nothing, crownJewels: undefined, entryPoints: undefined })).toEqual([
      "unknown",
      "No answer yet.",
      "The last analysis had no sensitive asset to look for, or nothing exposed to the internet to start from.",
    ]);
  });

  // Without the simulation, or the policy invariants, nothing says that all is well.
  it("gives none when a part of the answer did not arrive, and counts what did", () => {
    for (const missing of [{ risk: null }, { violations: null }]) {
      expect(says(missing).slice(0, 2)).toEqual(["unknown", "No answer: a part of the data did not arrive."]);
      expect(says({ ...missing, open: 1, paths: [route("db-1")] }).slice(0, 2)).toEqual(["found", "At least 1 sensitive asset is reachable today."]);
    }
  });

  it("counts the assets that the routes lead to, however unlikely the route", () => {
    expect(says({ open: 1, paths: [route("db-2")] })[1]).toBe("1 sensitive asset is reachable today.");
    expect(says({ open: 3, paths: [route("db-1"), route("db-2"), route("db-2")], risk: jewels(0.4, 0) })).toEqual([
      "found",
      "2 sensitive assets are reachable today.",
      undefined,
    ]);
  });

  it("names a sensitive asset that is itself exposed, which has no route", () => {
    expect(says({ violations: [exposed("billing", 1)] })).toEqual([
      "found",
      "1 sensitive asset is exposed to the internet: billing (no route needed).",
      "Anyone on the internet can try to get in: only its own password or access rule protects it.",
    ]);
    const names = (total: number, ...listed: string[]) => says({ violations: listed.map((n) => exposed(n, total)) })[1];
    expect(names(2, "a", "b")).toBe("2 sensitive assets are exposed to the internet: a and b (no route needed).");
    expect(names(3, "a", "b", "c")).toMatch(/: a, b and c \(/);
    expect(names(70, "a", "b", "c")).toBe("70 sensitive assets are exposed to the internet: a, b and 68 more (no route needed).");

    // Beside routes: counted once, also when a route leads to it.
    const beside = { open: 1, paths: [route("db-1")], risk: jewels(0.4, 0) };
    expect(says({ ...beside, violations: [exposed("billing", 1)] })).toEqual([
      "found",
      "2 sensitive assets are reachable today.",
      "1 of them is exposed to the internet directly: billing (no route needed).",
    ]);
    expect(says({ ...beside, violations: [exposed("db-1", 1)] })).toEqual([
      "found",
      "1 sensitive asset is reachable today.",
      "It is exposed to the internet directly: db-1 (no route needed).",
    ]);
    // Routes that somebody suppressed say nothing about it.
    expect(says({ decided: 2, risk: jewels(0.4, 0), violations: [exposed("billing", 1)] }).slice(1)).toEqual([
      "1 sensitive asset is exposed to the internet: billing (no route needed).",
      "Anyone on the internet can try to get in: only its own password or access rule protects it. No route is open: all 2 are suppressed.",
    ]);
    // Another invariant is no exposure.
    expect(says({ violations: [{ ...exposed("img", 1), invariantId: "no-internet-to-unsigned-image" }] })[0]).toBe("clear");
  });
});

// "8 sensitive assets are reachable today" stood over the 4 routes of one application.
describe("of one application", () => {
  const pay = { app: "acme/pay", risk: jewels(0.9, 0.4, 0), violations: [exposed("billing", 1)] };

  it("counts what the routes through it lead to, and nothing else", () => {
    expect(says({ ...pay, open: 2, paths: [route("db-2"), route("db-2")] })).toEqual([
      "found",
      "1 sensitive asset is reachable through acme/pay today.",
      undefined,
    ]);
    // The page has the first hundred.
    expect(says({ ...pay, open: 98, more: true, paths: [route("db-1"), route("db-2")] })[1]).toBe(
      "At least 2 sensitive assets are reachable through acme/pay today.",
    );
  });

  it("says that no route goes through it, which is no all-clear for the rest", () => {
    expect(says(pay)).toEqual(["clear", "No route through acme/pay is open today.", undefined]);
    expect(says({ ...pay, decided: 2, suppressed: [route("db-1"), route("db-2")] })).toEqual([
      "found",
      "No route through acme/pay is open: all 2 are suppressed.",
      "They lead to 2 sensitive assets.",
    ]);
    expect(says({ ...pay, moreDecided: true, decided: 100, suppressed: [route("db-1")] })[1]).toBe(
      "No route through acme/pay is open: all 100 or more are suppressed.",
    );
    // An older engine gives both kinds in one list, so an open one can come after them.
    expect(says({ ...pay, more: true, decided: 100, suppressed: [route("db-1")] })[1]).toBe(
      "The first 100 routes through acme/pay are suppressed. There can be more.",
    );
    expect(says({ ...pay, risk: jewels(), crownJewels: 0 })[1]).toBe("No answer yet: no asset is marked sensitive.");
  });
});

// Nothing is said of what the reader may not see.
it("limits every 'nothing' to what the reader can see", () => {
  const apps = ["acme/pay"];
  const nothing = { apps, risk: jewels() };
  expect(says({ apps }).slice(1)).toEqual([
    "Nothing sensitive that you can see is reachable today.",
    "The engine looked for a route to each of the 2 sensitive assets that you can see, and found none.",
  ]);
  expect(says({ apps, decided: 2 })[1]).toBe("No route that you can see is open: all 2 are suppressed.");
  expect(says({ apps, app: "acme/pay" })[1]).toBe("No route through acme/pay that you can see is open today.");
  expect(says({ ...nothing, crownJewels: 0 })[1]).toBe("No answer yet: no asset that you can see is marked sensitive.");
  expect(says({ ...nothing, entryPoints: 0 })[1]).toBe("Nothing that you can see is exposed to the internet, as far as the engine knows.");
  expect(says({ apps: [] })[1]).toBe("Nothing sensitive is reachable today.");
});

describe("routes that somebody suppressed", () => {
  // The simulation ignores a decision, so this read as reachable assets without a route.
  it("are why no route is open", () => {
    const suppressed = [route("db-1"), route("db-2"), route("db-2")];
    expect(says({ decided: 3, suppressed, risk: jewels(0.4, 0.2) })).toEqual([
      "found",
      "No route is open: all 3 are suppressed.",
      "They lead to 2 sensitive assets.",
    ]);
    expect(says({ decided: 1, suppressed: [route("db-1")], risk: jewels(0.4) })).toEqual([
      "found",
      "No route is open: the only one found is suppressed.",
      "It leads to 1 sensitive asset.",
    ]);
    expect(says({ decided: 300, suppressed })[2]).toBeUndefined(); // the page has the first 100 routes only
    expect(says({ open: 1, paths: [route("db-1")], decided: 3, suppressed })[1]).toBe("1 sensitive asset is reachable today.");
  });

  it("are named when a runtime alert fires on them, with the decision", () => {
    const now = Date.parse("2026-12-29T14:30:00Z");
    const alerted = (to: string, reason: string, owner: string) => {
      const p = { ...route(to), runtimeConfirmed: true, suppressed: true, suppression: { reason, owner, createdAt: "" } } as AttackPath;
      p.nodes = [{ ...p.nodes[0], runtimeAlert: true, runtimeAlertAt: "2026-12-29T11:30:00Z" }, p.nodes[1]];
      return p;
    };
    const words = (suppressed: AttackPath[], paths: AttackPath[] = []) => {
      const w = decidedAlertWords({ paths, suppressed }, now);
      return w && plain(w);
    };
    const a = alerted("payments-admin", "false-positive", "ana");
    const b = alerted("customers", "accept-risk", "bob");
    expect(words([a, route("db")])).toBe("A runtime alert fired on a suppressed route 3 hours ago: payments-admin (false positive, ana).");
    expect(words([a, b], [{ ...route("db"), runtimeConfirmed: true }])).toBe(
      "A runtime alert also fired on 2 suppressed routes 3 hours ago: payments-admin (false positive, ana) and customers (accept risk, bob).",
    );
    expect(words([a, b, a])).toMatch(/: payments-admin \(false positive, ana\), customers \(accept risk, bob\) and payments-admin/);
    expect(words([a, b, a, b])).toMatch(/customers \(accept risk, bob\) and 2 more\.$/);
    expect(words([route("db")])).toBeNull();
  });
});

describe("an alert on a route", () => {
  const now = Date.parse("2026-12-29T14:30:00Z");
  // A route with an alert on its entry, that fired when `at` says.
  const live = (to: string, at?: string | null, alerted = "lb") =>
    ({
      id: `r-${to}`,
      runtimeConfirmed: true,
      nodes: [{ ...node(alerted), runtimeAlert: true, runtimeAlertAt: at }, node(to)],
      steps: [],
    }) as unknown as AttackPath;
  const alert = (...routes: AttackPath[]) => plain(alertWords(routes, now));

  // An alert counts for a day: "right now" was wrong for most of it.
  it("says when it fired, and into what the route leads", () => {
    expect(alert(live("payments-admin (AdministratorAccess)", "2026-12-29T11:29:00Z"))).toBe(
      "A runtime alert fired on a route into payments-admin 3 hours ago.",
    );
    expect(alert(live("db", "2026-12-29T14:29:30Z"))).toBe("A runtime alert fired on a route into db just now.");
    expect(alert(live("db", "2026-12-29T14:31:00Z"))).toMatch(/just now\.$/); // a clock that is ahead
    expect(alert(live("db", "2026-12-29T14:29:00Z"))).toMatch(/ 1 minute ago\.$/);
    expect(alert(live("db", "2026-12-27T14:31:00Z"))).toMatch(/ 47 hours ago\.$/);
    expect(alert(live("db", "2026-12-20T14:30:00Z"))).toMatch(/ 9 days ago\.$/);
  });

  it("counts every route and every asset, and the latest alert of several", () => {
    const at = "2026-12-29T11:30:00Z";
    expect(alert(live("a", at), live("b", at))).toBe("A runtime alert fired on 2 routes into a and b 3 hours ago.");
    expect(alert(live("a", at), live("b", "2026-12-29T14:00:00Z", "other"))).toBe(
      "Runtime alerts fired on 2 routes into a and b, the latest 30 minutes ago.",
    );
    expect(alert(live("a", at), live("b", at), live("c", at), { ...live("a", at), id: "r-a2" })).toMatch(
      /fired on 4 routes into a and 2 other assets 3 hours ago/,
    );
    expect(alertWords([live("a", at)], now)[2]).toEqual({ name: "a", route: "r-a" });
  });

  it("names no time when the engine gives none", () => {
    expect(alert(live("db", null))).toBe("A runtime alert fired on a route into db.");
    expect(alert(live("db"))).toBe("A runtime alert fired on a route into db.");
  });

  it("comes before everything else the page could say", () => {
    const { kind, title } = headline(estate({ open: 1, paths: [live("db-1", "2026-12-29T11:29:00Z")], risk: jewels(0.4, 0) }), now);
    expect([kind, plain(title)]).toEqual(["found", "A runtime alert fired on a route into db-1 3 hours ago."]);
  });

  // One verdict of last February, on one of three routes, read as "this traffic may be your own".
  it("calls it your own test only when every route was tested within a day", () => {
    const tested = (to: string, testedAt?: string, source = "caldera", outcome = "refuted") =>
      ({ ...live(to), validation: { outcome, source, testedAt } }) as AttackPath;
    const today = "2026-12-29T09:00:00Z";
    expect(whoseTraffic([tested("a", today), tested("b", today, "ana")], now)).toEqual({
      mayBeYours: true,
      text: "Each was tested by caldera and ana in the last 24 hours, so this traffic may be your own test, not an intruder.",
    });
    const nobody = (...routes: AttackPath[]) => {
      const { mayBeYours, text } = whoseTraffic(routes, now);
      expect(mayBeYours).toBe(false);
      return text;
    };
    expect(nobody(tested("a", today), live("b"))).toBe(
      "1 of these 2 routes was tested by caldera on 29 December (refuted). Nobody has claimed this traffic.",
    );
    expect(nobody(tested("a", "2026-12-28T14:00:00Z"), tested("b", today, "ana", "confirmed"))).toBe(
      "They were tested, the last time by ana on 29 December (confirmed). Nobody has claimed this traffic.",
    );
    expect(nobody(tested("a", "2025-02-01T12:00:00Z"))).toBe(
      "It was tested by caldera on 1 February 2025 (refuted). Nobody has claimed this traffic.",
    );
    expect(nobody(tested("a"))).toBe("It was tested by caldera (refuted). Nobody has claimed this traffic.");
    expect(nobody(live("a"), live("b"))).toBe("No test verdict is recorded against them. Nobody has claimed this traffic.");
  });
});

import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import TodayView from "./TodayView";
import type { AttackPath, Calibration, Dashboard, Fix, RiskSimulation, Violation } from "../api/client";
import { asset } from "../test/asset";

// Today exists to answer "what do I do now". These tests pin the decisions that
// make it that, rather than another inventory: fixes lead, the headline numbers
// are ones that MOVE as work lands, and a runtime-confirmed route interrupts.

const posture: Dashboard["posture"] = {
  criticalPaths: 14,
  activePaths: 14,
  suppressedPaths: 0,
  runtimeConfirmed: 2,
  kevOnPaths: 0,
  policyViolations: 12,
  nodes: 44,
  edges: 40,
};

const risk: RiskSimulation = {
  iterations: 2000,
  anyCompromiseProbability: 1,
  anyCiLow: 1,
  anyCiHigh: 1,
  sensitivityLow: 1,
  sensitivityHigh: 1,
  expectedCompromised: 5.6,
  crownJewels: [
    { id: "a", name: "account-admin", label: "IAM_Role", compromiseProbability: 0.97, ciLow: 0.9, ciHigh: 1 },
    { id: "b", name: "customer-db", label: "Database", compromiseProbability: 0.81, ciLow: 0.7, ciHigh: 0.9 },
    { id: "c", name: "cold-storage", label: "Bucket", compromiseProbability: 0, ciLow: 0, ciHigh: 0 },
  ],
};

const fix = (title: string, coveragePct: number, pathCount: number): Fix => ({
  title,
  kind: "terraform",
  filename: "f.tf",
  content: "",
  rationale: "",
  pathCount,
  riskCovered: coveragePct,
  coveragePct,
});

const path = (id: string, runtimeConfirmed = false): AttackPath => ({
  id,
  score: 0.55,
  runtimeConfirmed,
  nodes: [
    asset({ id: "n1", label: "LoadBalancer", name: "edge-alb" }),
    asset({ id: "a", label: "IAM_Role", name: "account-admin" }),
  ],
  steps: [],
  remediations: [],
  detections: [],
});

function renderToday(over: Partial<Parameters<typeof TodayView>[0]> = {}) {
  return render(
    <TodayView
      posture={posture}
      risk={risk}
      paths={[path("p1"), path("p2")]}
      plan={[fix("Scope down IAM role web-admin", 0.31, 4), fix("Deny ingress", 0.2, 4), fix("Segment tier", 0.11, 2)]}
      violations={[]}
      onOpenPath={vi.fn()}
      onSeeAllPaths={vi.fn()}
      onOpenAccuracy={vi.fn()}
      {...over}
    />,
  );
}

describe("TodayView", () => {
  it("leads with the fixes, naming how much risk they remove", () => {
    renderToday();
    expect(screen.getByText("Do these 3 things")).toBeInTheDocument();
    expect(screen.getByText("Scope down IAM role web-admin")).toBeInTheDocument();
    // 31 + 20 + 11 = 62% of risk, across 10 of 14 routes. The briefing states it as a
    // sentence rather than a KPI tile, but it is the same arithmetic - the point of the
    // redesign was to stop THREE numbers competing, not to stop reporting them.
    // The sentence interleaves <span>s around the numbers, so match on the briefing's
    // full text rather than on a single text node.
    const briefing = screen.getByRole("heading", { level: 1 }).parentElement;
    expect(briefing?.textContent).toMatch(/The 3 changes below are on 10 of your 14 open routes\. The routes they cut have 62% of reachable risk\./);
    expect(screen.getByText(/They are on 10 of your 14 open routes, with/)).toBeInTheDocument();
  });

  // It said "5 more cover the rest" over a plan that left a route out, and "Do these one thing".
  it("says how much of the plan is not shown, and how many routes no fix is for", () => {
    const four = [fix("A", 0.3, 4), fix("B", 0.2, 4), fix("C", 0.2, 3), fix("D", 0.1, 2)];
    const { unmount } = renderToday({ plan: four });
    expect(screen.getByText("Do these 3 things").nextElementSibling).toHaveTextContent(/^1 more in the plan; 1 route has no generated fix$/);
    unmount();
    const { unmount: gone } = renderToday({ plan: [...four, fix("E", 0.1, 1)] });
    expect(screen.getByText("Do these 3 things").nextElementSibling).toHaveTextContent(/^2 more in the plan$/);
    gone();

    renderToday({ plan: [fix("A", 1, 1)], paths: [path("p1")], posture: { ...posture, activePaths: 1 } });
    expect(screen.getByText("Do this one thing")).toBeInTheDocument();
    expect(screen.getByText(/It is on your only open route, with/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 }).parentElement).toHaveTextContent(
      "The change below is on your only open route. Worst reachable:",
    );
  });

  it("counts every violation, listed or not", () => {
    const violation = (invariantId: string, total?: number) => ({ invariantId, description: "", severity: "HIGH", nodes: [], total });
    const count = () => screen.getByText("Policy invariants broken").nextElementSibling?.textContent;
    const secret = violation("no-internet-to-secret", 1);
    const { unmount } = renderToday({
      violations: [secret, violation("no-internet-to-unsigned-image", 3000), violation("no-internet-to-unsigned-image", 3000)],
    });
    expect(count()).toBe("3001");
    unmount();
    // An engine older than total lists them all.
    renderToday({ violations: [violation("no-internet-to-secret"), violation("no-internet-to-secret")] });
    expect(count()).toBe("2");
  });

  it("counts only the sensitive assets actually reachable", () => {
    // Three crown jewels exist but one is unreachable, so the briefing says 2. This is
    // the number that ticks down as routes are cut - unlike a compromise percentage
    // pinned at 100, which can never show progress.
    renderToday();
    expect(screen.getByText(/2 sensitive assets are reachable/)).toBeInTheDocument();
    expect(screen.getByText(/Worst reachable: account-admin at 97%/)).toBeInTheDocument();
  });

  // 2,000 simulated attacks can all miss a route that is open.
  it("prints no open route as impossible", () => {
    const unlikely = { ...risk, crownJewels: [{ ...risk.crownJewels[0], compromiseProbability: 0, ciLow: 0, ciHigh: 0.002 }] };
    renderToday({ risk: unlikely, paths: [{ ...path("p1"), score: 0.003 }], posture: { ...posture, activePaths: 1 } });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 sensitive asset is reachable today.");
    expect(screen.getByText(/Worst reachable: account-admin at under 1%/)).toBeInTheDocument();
    expect(screen.getByTitle("Exploit score")).toHaveTextContent("under 1%"); // an older engine gives no priority
  });

  it("leads to the manual when there was nothing to look for, and offers nothing to do", () => {
    renderToday({
      posture: { ...posture, activePaths: 0, entryPoints: 3, crownJewels: 0 },
      risk: { ...risk, crownJewels: [] },
      paths: [],
      plan: [],
    });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("No answer yet: no asset is marked sensitive.");
    expect(screen.getByRole("link", { name: "How to mark an asset sensitive" }).getAttribute("href")).toMatch(/onboarding\/#3-/);
    expect(screen.queryByText(/routes? (is|are) open/)).toBeNull();
    expect(screen.getAllByRole("heading")).toHaveLength(1);
  });

  it("names what breaks the worst invariants, and lists them all", () => {
    const violation = (invariantId: string, severity: string, name: string, total = 1) =>
      ({ invariantId, severity, description: `about ${invariantId}`, nodes: [{ id: name, name, label: "Database" }], total }) as unknown as Violation;
    const exposed = "no-internet-exposed-sensitive-asset";
    renderToday({
      violations: [
        violation("no-public-data-store", "HIGH", "exports"),
        violation(exposed, "CRITICAL", "billing", 5),
        violation(exposed, "CRITICAL", "customers", 5),
        violation("no-internet-to-secret", "CRITICAL", "billing"),
      ],
    });
    const card = screen.getByText("Policy invariants broken").parentElement!;
    expect(card).toHaveTextContent(/^Policy invariants broken7Critical: billing, customers and 3 more/);
    expect(within(card).getByText("about no-public-data-store")).toBeInTheDocument();
    expect(within(card).getByText("The first 2 are listed. The API has them all.")).toBeInTheDocument();
  });

  it("interrupts for a runtime alert, and opens the route it is on", () => {
    const onOpenPath = vi.fn();
    const to = (id: string, name: string): AttackPath => {
      const p = path(id, true);
      p.nodes = [{ ...p.nodes[0], runtimeAlert: true }, { ...p.nodes[1], id: `t-${id}`, name }] as AttackPath["nodes"];
      return p;
    };
    // The headline IS the interruption: there is no banner above it.
    renderToday({ paths: [to("p1", "payments-admin (AdministratorAccess)"), to("p2", "customers-db"), path("p3")], onOpenPath });
    const head = screen.getByRole("heading", { level: 1 });
    expect(head).toHaveTextContent("A runtime alert fired on 2 routes into payments-admin and customers-db.");
    fireEvent.click(within(head).getByRole("button", { name: "customers-db" }));
    expect(onOpenPath).toHaveBeenCalledWith("p2");
    expect(screen.getByText(/No test verdict is recorded against them/)).toHaveClass("text-flag");
    // The rows below say which routes, to a reader who hears them too.
    expect(screen.getAllByRole("img", { name: "runtime alert on this route" }).map((mark) => mark.closest("li")!.textContent)).toEqual([
      expect.stringContaining("payments-admin"),
      expect.stringContaining("customers-db"),
    ]);
  });

  // "99 of 100 were caught by detection - so a route like this one is likely to run unseen".
  it("gives how often detection caught a test, and draws no conclusion from it", () => {
    const detection = { tested: 100, detected: 99, detectionRate: 0.99, highScoreTested: 0, highScoreDetectionRate: 0 };
    const onOpenAccuracy = vi.fn();
    renderToday({ paths: [path("p1", true)], calibration: { detection } as Calibration, onOpenAccuracy });
    const line = screen.getByText(/Of the routes tested end to end/);
    expect(line).toHaveTextContent(/^Of the routes tested end to end, 99 of 100 were caught by detection\.$/);
    fireEvent.click(within(line).getByRole("button", { name: "99 of 100" }));
    expect(onOpenAccuracy).toHaveBeenCalled();
  });

  it("names a suppressed route that a runtime alert fired on, and opens it", () => {
    const onOpenPath = vi.fn();
    const suppressed = [{ ...path("p9", true), suppressed: true, suppression: { reason: "accept-risk", owner: "ana", createdAt: "" } }] as AttackPath[];
    renderToday({ paths: [], suppressed, posture: { ...posture, activePaths: 0, suppressedPaths: 1 }, plan: [], onOpenPath });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("No route is open: the only one found is suppressed.");
    expect(screen.getByText(/fired on a suppressed route/)).toHaveTextContent(/account-admin \(accept risk, ana\)\.$/);
    fireEvent.click(screen.getByRole("button", { name: "account-admin" }));
    expect(onOpenPath).toHaveBeenCalledWith("p9");
  });

  it("stays quiet when nothing is runtime-confirmed", () => {
    renderToday();
    expect(screen.queryByText(/runtime alert/i)).not.toBeInTheDocument();
  });

  // With acme/pay chosen: "The change below closes 2 of your 14 open routes - 100% of reachable
  // risk. Worst reachable: account-admin", an asset that none of its routes leads to.
  it("sets one application's figures beside its own, and names the whole environment's", () => {
    const to = (id: string, name: string) => {
      const p = path(id);
      p.nodes[1] = { ...p.nodes[1], id: "b", name };
      return p;
    };
    const violation = { invariantId: "no-public-data-store", severity: "HIGH", description: "", nodes: [], total: 1 } as unknown as Violation;
    const detection = { tested: 4, detected: 1, detectionRate: 0.25, highScoreTested: 0, highScoreDetectionRate: 0 };
    const over = {
      app: "acme/pay",
      paths: [to("p1", "customer-db"), to("p2", "customer-db")],
      suppressed: [to("p3", "customer-db")],
      plan: [fix("Deny ingress", 1, 2)],
      violations: [violation],
      calibration: { detection } as Calibration,
    };
    const { unmount } = renderToday(over);
    const briefing = screen.getByRole("heading", { level: 1 }).parentElement!;
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 sensitive asset is reachable through acme/pay today.");
    expect(briefing).toHaveTextContent(
      /Whole environment: 2 sensitive assets are reachable today\. A runtime alert fired on 2 other open routes\. Worst reachable: account-admin at 97%\./,
    );
    expect(briefing).toHaveTextContent(
      /The change below is on 2 of the 2 open routes through acme\/pay\. The routes it cuts have 100% of its reachable risk\.$/,
    );
    expect(screen.getByText(/^It is on/)).toHaveTextContent("It is on 2 of the 2 open routes through acme/pay, with 100% of its reachable risk.");
    expect(screen.getByRole("button", { name: "inspect all (2) →" })).toBeInTheDocument();
    const labels = ["How accurate are the scores?", "What detection caught", "Policy invariants broken"];
    for (const label of labels) expect(screen.getByText(`${label} · whole environment`)).toBeInTheDocument();
    unmount();

    // As many arrived as were asked for, so there can be more.
    const { unmount: gone } = renderToday({ ...over, paths: Array.from({ length: 99 }, (_, i) => to(`p${i + 10}`, "customer-db")), capped: { open: true, decided: false } });
    expect(screen.getByText(/^It is on/)).toHaveTextContent("2 of the 99 or more open routes through acme/pay");
    expect(screen.getByRole("button", { name: "inspect all (99 or more) →" })).toBeInTheDocument();
    expect(screen.queryByText(/no generated fix/)).toBeNull();
    gone();

    // The access is limited too: the whole is what this reader sees of it.
    const { unmount: closed } = renderToday({ ...over, apps: ["acme/pay", "acme/web"] });
    expect(screen.getByText("All that you can see:")).toBeInTheDocument();
    expect(screen.getByText("Policy invariants broken · all that you can see")).toBeInTheDocument();
    expect(screen.getByText("What detection caught · whole environment")).toBeInTheDocument();
    closed();

    // The engine's counts did not arrive: the routes of one application say nothing of the rest.
    renderToday({ ...over, posture: null, paths: [], suppressed: [], risk: { ...risk, crownJewels: risk.crownJewels.map((j) => ({ ...j, compromiseProbability: 0 })) } });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("No route through acme/pay is open today.");
    expect(screen.queryByText("Whole environment:")).toBeNull();
  });

  it("tells a reader whose access is limited what the page is about", () => {
    renderToday({ apps: ["acme/pay"], coverage: [{ source: "trivy", firstSeen: "", events: 1, nodes: 1, edges: 1 }] });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("2 sensitive assets are reachable today.");
    expect(screen.getByText("The whole environment is built from 1 source, all reporting.")).toBeInTheDocument();
    expect(screen.getByText(/^Your access is limited to acme\/pay\. This page is about the part of the environment that belongs to it/)).toBeInTheDocument();
    expect(screen.getByText("How accurate are the scores? · whole environment")).toBeInTheDocument();
    expect(screen.queryByText(/Whole environment:/)).toBeNull();
  });

  it("says when a route starts from credentials that are only supposed to have leaked", () => {
    renderToday({ paths: [{ ...path("p1"), entry: "credential" }, path("p2")] });
    const [first, second] = screen.getAllByText(/^from/);
    expect(first).toHaveTextContent("from edge-alb, if its credentials leak");
    expect(second).toHaveTextContent(/^from edge-alb$/);
  });

  it("surfaces the accuracy verdict instead of hiding it in diagnostics", () => {
    renderToday({
      calibration: {
        samples: 977,
        brier: 0.029,
        logLoss: 0,
        ece: 0.132,
        meanPredicted: 0.14,
        observedRate: 0.02,
        recommendedScale: 0.14,
        verdict: "overconfident",
        hasData: true,
        bins: [],
        brierRecalibrated: 0.002,
        diagnosis: "recalibrate-first",
        persistent: false,
      },
    });
    expect(screen.getByText("How accurate are the scores?")).toBeInTheDocument();
    expect(screen.getByText("overconfident")).toBeInTheDocument();
    expect(screen.getByText(/977 tested routes/)).toBeInTheDocument();
  });

  it("states a verdict on too few outcomes as a lean, as the Trust page does", () => {
    renderToday({
      calibration: {
        samples: 14, brier: 0.12, logLoss: 0, ece: 0.25, meanPredicted: 0.6, observedRate: 0.71,
        verdict: "underconfident", hasData: true, bins: [], persistent: false,
      },
    });
    expect(screen.getByText("Not enough outcomes yet")).toBeInTheDocument();
    expect(screen.getByText(/leaning underconfident · 14 of 30 tested routes/)).toBeInTheDocument();
  });

  // Under 8 outcomes the backend gives no verdict, only "insufficient-data", and the card
  // read "leaning insufficient data": a lean toward nothing.
  it("states no lean before the backend has a verdict", () => {
    renderToday({
      calibration: {
        samples: 7, brier: 0.2, logLoss: 0, ece: 0.3, meanPredicted: 0.6, observedRate: 0.43,
        verdict: "insufficient-data", hasData: true, bins: [], persistent: false,
      },
    });
    expect(screen.getByText("Not enough outcomes yet")).toBeInTheDocument();
    expect(screen.getByText("7 of 30 tested routes · see how →")).toBeInTheDocument();
    expect(screen.queryByText(/leaning/)).toBeNull();
  });

  // Its hover text said "The ranking holds" whatever the outcomes said of it, on a single one too.
  it("says of the order what its own grade says", () => {
    const graded = { positives: 12, negatives: 12, aucLow: 0, aucHigh: 0.1, hasData: true };
    const provisional = {
      samples: 24, brier: 0.4, logLoss: 0, ece: 0.5, meanPredicted: 0.5, observedRate: 0.5,
      verdict: "calibrated-on-average", hasData: true, bins: [], persistent: false,
    };
    const { unmount } = renderToday({ calibration: { ...provisional, discrimination: { ...graded, auc: 0, verdict: "inverted" } } });
    expect(screen.getByRole("button", { name: "(provisional)" }).title).toMatch(/order is the wrong way round.*Do not work down the list by score/);
    unmount();
    renderToday({ calibration: { ...provisional, samples: 1 } });
    expect(screen.getByRole("button", { name: "(provisional)" }).title).toMatch(/measured on 1 recorded outcome: .*order of the routes has not been graded yet/);
  });

  it("gives no verdict on outcomes that came with their own predictions", () => {
    renderToday({
      calibration: {
        samples: 500, brier: 0.1, logLoss: 0, ece: 0.02, meanPredicted: 0.5, observedRate: 0.5,
        verdict: "well-calibrated", hasData: true, bins: [], persistent: false,
      },
      validation: { confirmed: 250, refuted: 250, partial: 0, missed: 0, tested: 500, unlisted: 500, unlistedCounted: true },
    });
    expect(screen.getByText("not measured")).toBeInTheDocument();
    expect(screen.getByText("no outcomes recorded on routes this engine lists · see how →")).toBeInTheDocument();
  });

  it("does not say that there is nothing to fix when no fix was generated", () => {
    const { unmount } = renderToday({ plan: [] });
    expect(screen.getByText("No fix was generated")).toBeInTheDocument();
    expect(screen.getByText(/14 routes are open and no fix was generated for them/)).toBeInTheDocument();
    unmount();
    renderToday({ plan: [], posture: { ...posture, activePaths: 1 } });
    expect(screen.getByText(/1 route is open and no fix was generated for it/)).toBeInTheDocument();
  });
});

// Coverage is what stops an empty board from reading as good news. These pin the two
// states that matter; the quiet one is the whole reason the feature exists.
const sources = (stale: boolean) => [
  { source: "trivy", firstSeen: "", lastSeen: "", events: 1, nodes: 5, edges: 4, stale, silentFor: stale ? "3d" : "" },
  { source: "falco", firstSeen: "", lastSeen: "", events: 1, nodes: 1, edges: 0, stale: false, silentFor: "" },
];

describe("TodayView numbers", () => {
  it("prints fix shares that add up to the total beside them", () => {
    // Rounded one by one, 30.7 + 19.7 + 10.6 read 31 + 20 + 11 = 62 beside a total of 61.
    renderToday({ plan: [fix("A", 0.307, 4), fix("B", 0.197, 4), fix("C", 0.106, 2)] });
    expect(screen.getByText(/They are on 10 of/)).toHaveTextContent("with 61% of reachable risk");
    const list = screen.getByText("A").closest("ol")!;
    const shares = within(list).getAllByText(/^\d+%$/).map((e) => Number(e.textContent!.replace("%", "")));
    expect(shares.reduce((a, v) => a + v, 0)).toBe(61);
  });

  // The trend counts a route whatever somebody decided on it; the open routes do not count a
  // suppressed one, and count the next one behind a refuted one.
  it("says which way the number moved, and that no decision moves it", () => {
    const history = (...counts: number[]) => ({
      trend: counts.map((criticalPaths, i) => ({ at: `2026-09-0${i + 1}T00:00:00Z`, criticalPaths, riskPct: 50 })),
      openPaths: 0, resolvedPaths: 0, persistent: true,
    });
    for (const activePaths of [12, 14, 15]) {
      const { unmount } = renderToday({ posture: { ...posture, activePaths }, history: history(9, 14, 14) });
      expect(screen.queryByText(/in the previous analysis/)).toBeNull();
      unmount();
    }
    const says = (...over: Parameters<typeof renderToday>) => {
      const { unmount } = renderToday(...over);
      const said = screen.queryByText(/in the previous analysis/)?.textContent?.match(/ There (.*)/)?.[1];
      unmount();
      return said;
    };
    expect(says({ history: history(14) })).toBeUndefined();
    expect(says({ history: history(14, 12) })).toBe("are 2 routes fewer than in the previous analysis.");
    expect(says({ history: history(11, 12) })).toBe("is 1 route more than in the previous analysis.");
    // The trend is the whole environment's.
    expect(says({ history: history(14, 12), app: "acme/pay" })).toBeUndefined();
    expect(says({ history: history(14, 12), apps: ["acme/pay"] })).toBeUndefined();
  });

  it("reports what detection caught as a fact about the estate", () => {
    renderToday({
      calibration: {
        samples: 8, brier: 0.3, logLoss: 0, ece: 0.3, meanPredicted: 0.58, observedRate: 0.5,
        verdict: "calibrated-on-average", hasData: true, bins: [],
        detection: { tested: 4, detected: 1, detectionRate: 0.25, highScoreTested: 0, highScoreDetectionRate: 0 },
      },
    });
    expect(screen.getByText("What detection caught")).toBeInTheDocument();
    expect(screen.getByText("1 of 4")).toBeInTheDocument();
    expect(screen.getByText("3 walked unseen")).toBeInTheDocument();
  });
});

// The engine looked, and found nothing.
const empty = {
  posture: { ...posture, activePaths: 0, criticalPaths: 0, runtimeConfirmed: 0 },
  risk: { ...risk, crownJewels: risk.crownJewels.slice(2) },
  paths: [],
  plan: [],
};

describe("ingest coverage", () => {
  it("says in one line that every source is reporting, and names them on hover", () => {
    // A chip per source, each saying "current", was a row the eye learned to skip - and
    // then skipped the day one of them said "silent".
    renderToday({ coverage: sources(false) });
    const line = screen.getByText("Built from 2 sources, all reporting.");
    expect(line).toHaveAttribute("title", "trivy, falco");
    expect(screen.queryByText("current")).not.toBeInTheDocument();
  });

  it("names a source that has gone silent", () => {
    renderToday({ coverage: sources(true) });
    expect(screen.getByText("trivy")).toBeInTheDocument();
    expect(screen.getByText(/silent 3d/)).toBeInTheDocument();
  });

  // A connector that fails from its first run is not silent for a day, and has read nothing.
  it("does not count a connector whose last run failed as reporting", () => {
    renderToday({
      ...empty,
      coverage: [{ source: "aws", firstSeen: "", lastSeen: null, events: 0, nodes: 0, edges: 0, stale: false, silentFor: "", failing: true, lastError: "no credentials" }],
    });
    expect(screen.queryByText(/all reporting/)).not.toBeInTheDocument();
    expect(screen.getByText(/some sources are not reporting/i)).toBeInTheDocument();
    expect(screen.getByText("last run failed")).toHaveAttribute("title", "no credentials");
  });

  // The case the feature exists for: nothing found AND a source has gone quiet. A green
  // board over a region no collector reached is not good news, and saying so is the only
  // defence against a false negative, which is otherwise invisible.
  it("warns when an empty board rests on a source that stopped reporting", () => {
    const { unmount } = renderToday({ ...empty, coverage: sources(true) });
    expect(screen.getByText(/some sources are not reporting/i)).toBeInTheDocument();
    expect(screen.getByText(/cannot show you a route it never sent/i)).toBeInTheDocument();
    unmount();
    // "Nothing found" is not so when an asset is exposed itself, or every route is suppressed.
    renderToday({ ...empty, posture: { ...empty.posture, suppressedPaths: 2 }, coverage: sources(true) });
    expect(screen.queryByText(/some sources are not reporting/i)).toBeNull();
  });

  // With routes on the board the strip stays informational: the warning is about a
  // silence that could be hiding something, not about silence as such.
  it("does not cry wolf while routes are on the board", () => {
    renderToday({ coverage: sources(true) });
    expect(screen.queryByText(/not reporting/i)).not.toBeInTheDocument();
  });

  it("renders nothing when no source has ever reported", () => {
    renderToday({ coverage: [] });
    expect(screen.queryByText(/Built from/)).not.toBeInTheDocument();
  });
});

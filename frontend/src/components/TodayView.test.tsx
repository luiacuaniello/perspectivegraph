import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import TodayView from "./TodayView";
import type { AttackPath, Dashboard, Fix, RiskSimulation } from "../api/client";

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
    { id: "n1", label: "LoadBalancer", name: "edge-alb", properties: {} },
    { id: "n2", label: "IAM_Role", name: "payments-admin", properties: {} },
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
    expect(briefing?.textContent).toMatch(/close 10 of your 14 open routes/);
    expect(briefing?.textContent).toMatch(/62% of reachable risk/);
    expect(screen.getByText(/across 10 of your 14 routes/)).toBeInTheDocument();
  });

  it("counts only the sensitive assets actually reachable", () => {
    // Three crown jewels exist but one is unreachable, so the briefing says 2. This is
    // the number that ticks down as routes are cut - unlike a compromise percentage
    // pinned at 100, which can never show progress.
    renderToday();
    expect(screen.getByText(/2 sensitive assets are reachable/)).toBeInTheDocument();
    expect(screen.getByText(/Worst reachable: account-admin at 97%/)).toBeInTheDocument();
  });

  it("interrupts for routes that are being exercised right now", () => {
    renderToday({ paths: [path("p1", true), path("p2", true), path("p3")] });
    // The headline IS the interruption now: no separate red banner above it.
    expect(screen.getByRole("heading", { name: /2 routes are being walked/ })).toBeInTheDocument();
  });

  it("names the asset being walked into, without its access qualifier", () => {
    // The engine appends "(AdministratorAccess)" to the node name. A headline names the
    // thing; the qualifier is detail and belongs in the path view.
    const qualified = path("p1", true);
    qualified.nodes = [
      qualified.nodes[0],
      { ...qualified.nodes[1], name: "payments-admin (AdministratorAccess)" },
    ];
    renderToday({ paths: [qualified] });
    const head = screen.getByRole("heading", { name: /being walked/ });
    expect(head.textContent).toContain("payments-admin");
    expect(head.textContent).not.toContain("AdministratorAccess");
  });

  it("names every asset being walked into, not just the first", () => {
    // It said "2 routes are being walked into payments-admin" when the second route led
    // to a customer database.
    const to = (id: string, name: string): AttackPath => {
      const p = path(id, true);
      p.nodes = [p.nodes[0], { ...p.nodes[1], id: `t-${id}`, name }];
      return p;
    };
    const { unmount } = renderToday({ paths: [to("p1", "payments-admin"), to("p2", "customers-db (PII)")] });
    expect(screen.getByRole("heading", { name: /being walked/ }).textContent).toMatch(
      /2 routes are being walked into payments-admin and customers-db right now/,
    );
    unmount();

    renderToday({
      paths: [to("p1", "payments-admin"), to("p2", "customers-db"), to("p3", "exports-bucket"), to("p4", "payments-admin")],
    });
    expect(screen.getByRole("heading", { name: /being walked/ }).textContent).toMatch(
      /4 routes are being walked into payments-admin and 2 other assets right now/,
    );
  });

  it("stays quiet when nothing is runtime-confirmed", () => {
    renderToday();
    expect(screen.queryByText(/being walked/)).not.toBeInTheDocument();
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

  it("degrades honestly when no remediation was generated", () => {
    renderToday({ plan: [] });
    expect(screen.getByText("Nothing to fix")).toBeInTheDocument();
    expect(screen.getByText(/No remediation was generated/)).toBeInTheDocument();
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
    expect(screen.getByText(/They cut/)).toHaveTextContent("They cut 61% of");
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
      expect(screen.queryByText(/than the last analysis/)).toBeNull();
      unmount();
    }
    const first = renderToday({ history: history(14) });
    expect(screen.queryByText(/than the last analysis/)).toBeNull();
    first.unmount();
    renderToday({ history: history(14, 12) });
    expect(screen.getByText(/2 fewer than the last analysis/)).toBeInTheDocument();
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
      coverage: [{ source: "aws", firstSeen: "", lastSeen: null, events: 0, nodes: 0, edges: 0, stale: false, silentFor: "", failing: true, lastError: "no credentials" }],
      posture: { ...posture, activePaths: 0, criticalPaths: 0 },
    });
    expect(screen.queryByText(/all reporting/)).not.toBeInTheDocument();
    expect(screen.getByText(/some sources are not reporting/i)).toBeInTheDocument();
    expect(screen.getByText("last run failed")).toHaveAttribute("title", "no credentials");
  });

  // The case the feature exists for: nothing found AND a source has gone quiet. A green
  // board over a region no collector reached is not good news, and saying so is the only
  // defence against a false negative, which is otherwise invisible.
  it("warns when an empty board rests on a source that stopped reporting", () => {
    renderToday({
      coverage: sources(true),
      posture: { ...posture, activePaths: 0, criticalPaths: 0 },
      paths: [],
      plan: [],
    });
    expect(screen.getByText(/some sources are not reporting/i)).toBeInTheDocument();
    expect(screen.getByText(/cannot show you a route it never sent/i)).toBeInTheDocument();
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

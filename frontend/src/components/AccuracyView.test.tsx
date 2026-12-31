import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AccuracyView from "./AccuracyView";
import type { AttackPath, Calibration, Discrimination, ValidationMetrics, VerdictRecord } from "../api/client";
import { fetchLabRuns, fetchValidations } from "../api/client";
import { asset } from "../test/asset";

vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  fetchValidations: vi.fn(),
  fetchLabRuns: vi.fn(),
}));

// The sentence at the top of Accuracy is the one a non-statistician reads and repeats. Each
// of these pins a claim it must only make when the evidence underneath supports it.

function calibration(over: Partial<Calibration>): Calibration {
  return {
    samples: 500,
    brier: 0.2,
    logLoss: 0.6,
    ece: 0.04,
    meanPredicted: 0.5,
    observedRate: 0.5,
    verdict: "well-calibrated",
    hasData: true,
    bins: [],
    ...over,
  };
}

const PER_BIN_CLAIM = /roughly 70% is what happens/;
const discriminates: Discrimination = {
  positives: 150, negatives: 350, auc: 0.87, aucLow: 0.84, aucHigh: 0.91, verdict: "discriminates", hasData: true,
};

beforeEach(() => {
  vi.mocked(fetchLabRuns).mockResolvedValue([]);
  vi.mocked(fetchValidations).mockResolvedValue({ validations: [], metrics: {} as ValidationMetrics, calibration: calibration({}), persistent: true });
});

describe("AccuracyView verdict sentence", () => {
  it("makes the per-score-range claim for a score calibrated in every range", () => {
    render(<AccuracyView calibration={calibration({ verdict: "well-calibrated" })} />);
    expect(screen.getByText(PER_BIN_CLAIM)).toBeInTheDocument();
  });

  // The regression: an uninformative score matched the base rate on average and this page
  // told the reader that 70% means 70%.
  it("does not claim 70% means 70% when only the average agrees", () => {
    render(<AccuracyView calibration={calibration({ verdict: "calibrated-on-average", ece: 0.21 })} />);
    expect(screen.queryByText(PER_BIN_CLAIM)).toBeNull();
    expect(screen.getByText(/only the average agrees/)).toBeInTheDocument();
  });

  // Without its own branch the verdict fell through to "too few to judge" - false at 500.
  it("does not call 500 outcomes too few to judge", () => {
    render(<AccuracyView calibration={calibration({ verdict: "calibrated-on-average", ece: 0.21 })} />);
    expect(screen.queryByText(/too few to judge/)).toBeNull();
  });

  // "The order holds" is a claim about order, which calibration does not measure. With every
  // refuted route above every confirmed one the page said "use the scores to rank routes".
  it("says of the order what its own grade says, whatever the verdict on the scores", () => {
    const grades: [Discrimination | undefined, RegExp][] = [
      [discriminates, /The order holds/],
      [{ ...discriminates, auc: 0, aucLow: 0, aucHigh: 0.1, verdict: "inverted" }, /wrong way round.*Do not work down the list by score/],
      [{ ...discriminates, auc: 0.5, aucLow: 0.4, aucHigh: 0.6, verdict: "indistinguishable-from-chance" }, /has not been shown to mean anything/],
      [{ ...discriminates, positives: 3, verdict: "insufficient-data" }, /has not been graded yet/],
      [undefined, /has not been graded yet/], // an engine that does not say
    ];
    for (const verdict of ["well-calibrated", "calibrated-on-average", "overconfident", "underconfident"]) {
      for (const samples of [500, 12]) {
        for (const [discrimination, says] of grades) {
          const { container, unmount } = render(<AccuracyView calibration={calibration({ verdict, samples, discrimination })} />);
          const page = container.querySelector("section")!.textContent!; // the details are closed
          expect(page).toMatch(says);
          for (const [, other] of grades) if (String(other) !== String(says)) expect(page).not.toMatch(other);
          expect(page).not.toMatch(/rank routes|look at first|ranking as sound/);
          unmount();
        }
      }
    }
  });
});

// The section said that it tells whether CVEs scored higher get exploited more often, showed no
// figure for it, and read the same with every exploited CVE at the bottom of the order.
describe("AccuracyView per-CVE forecasts", () => {
  it("says what the forecasts show about the order", () => {
    for (const [discrimination, says] of [
      [discriminates, /order holds.*AUC 0\.87, 95% interval 0\.84-0\.91/],
      [{ ...discriminates, auc: 0.12, aucLow: 0.05, aucHigh: 0.2, verdict: "inverted" }, /order is upside down.*less often.*AUC 0\.12/],
      [{ ...discriminates, auc: 0.55, aucLow: 0.4, aucHigh: 0.7, verdict: "indistinguishable-from-chance" }, /has not been shown to mean anything.*AUC 0\.55/],
      [{ ...discriminates, positives: 3, negatives: 57, verdict: "insufficient-data" }, /Too early to tell.*there are 3 and 57\.$/],
      [undefined, /Too early to tell.*ten that were not\.$/],
    ] as [Discrimination | undefined, RegExp][]) {
      const { unmount } = render(
        <AccuracyView calibration={calibration({ samples: 0, hasData: false, edge: calibration({ samples: 60, discrimination }) })} />,
      );
      const lead = screen.getByText(/^Per-CVE forecasts/).closest("section")!.querySelector("p")!;
      expect(lead.textContent).toMatch(says);
      unmount();
    }
  });
});

describe("AccuracyView headline", () => {
  // Fourteen outcomes used to headline "Underconfident" in 26px. Below the floor the
  // headline is the sample size; the direction sits beside the count that qualifies it.
  it("does not headline a verdict on too few outcomes", () => {
    render(<AccuracyView calibration={calibration({ samples: 14, verdict: "underconfident" })} />);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("Not enough outcomes yet");
    expect(screen.getByText(/14 of the 30 outcomes a verdict needs · leaning underconfident/)).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: /Outcomes recorded/ })).toHaveAttribute("aria-valuenow", "14");
    // The spread comes from the count and the rate: it said ±25 points at every count.
    expect(screen.getByText(/14 of the 30 outcomes/)).toHaveAttribute(
      "title",
      "At 14 outcomes the 95% interval on the observed rate is roughly ±23 points, so treat the direction as a hypothesis and keep recording.",
    );
  });

  // Under 8 outcomes the backend gives no verdict, only "insufficient-data", and the count
  // went on "· leaning insufficient data": a lean toward nothing. Its hover text still told
  // the reader to treat that direction as a hypothesis.
  it("states no lean before the backend has a verdict", () => {
    render(<AccuracyView calibration={calibration({ samples: 7, verdict: "insufficient-data" })} />);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("Not enough outcomes yet");
    expect(screen.getByText("7 of the 30 outcomes a verdict needs")).toHaveAttribute(
      "title",
      "At 7 outcomes the 95% interval on the observed rate is roughly ±30 points, so keep recording.",
    );
    expect(screen.queryByText(/leaning/)).toBeNull();
  });

  it("headlines the verdict once there are enough", () => {
    render(<AccuracyView calibration={calibration({ samples: 500, verdict: "overconfident" })} />);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("Overconfident");
  });
});

describe("AccuracyView reading guide", () => {
  it("says what the verdict means for how to read a score", () => {
    const { unmount } = render(
      <AccuracyView calibration={calibration({ verdict: "overconfident", meanPredicted: 0.7, observedRate: 0.5 })} />,
    );
    expect(screen.getByText(/about 20 points too high/)).toBeInTheDocument();
    unmount();

    // Provisional: no adjustment, whatever the lean.
    render(<AccuracyView calibration={calibration({ samples: 8, verdict: "overconfident", meanPredicted: 0.7, observedRate: 0.5 })} />);
    expect(screen.getByText(/adjust nothing yet/)).toBeInTheDocument();
    expect(screen.queryByText(/points too high/)).toBeNull();
  });

  it("prints the diagnosis once, inside the details, which start closed", () => {
    // It was printed twice, word for word, and under the headline it named an API field.
    const { container } = render(
      <AccuracyView calibration={calibration({ diagnosis: "recalibrate-first: apply the recalibrationMap" })} />,
    );
    // The exact sentence: the diagnosis tip also lists the diagnosis names in the abstract.
    const matches = screen.getAllByText("recalibrate-first: apply the recalibrationMap");
    expect(matches).toHaveLength(1);
    const details = container.querySelector("details")!;
    expect(details).not.toHaveAttribute("open");
    expect(details).toContainElement(matches[0]);
  });
});

describe("AccuracyView evidence register", () => {
  const route: AttackPath = {
    id: "ap-1",
    score: 0.55,
    runtimeConfirmed: false,
    nodes: [
      asset({ id: "lb", label: "LoadBalancer", name: "edge-alb" }),
      asset({ id: "role", label: "IAM_Role", name: "payments-admin" }),
    ],
    steps: [],
    remediations: [],
    detections: [],
  };
  const validation: ValidationMetrics = {
    confirmed: 1, refuted: 0, partial: 0, missed: 1, tested: 1, precision: 1, recall: 0.5,
  } as ValidationMetrics;

  it("lists the outcomes the verdict rests on, naming the route each was recorded on", async () => {
    vi.mocked(fetchValidations).mockResolvedValue({
      validations: [
        { id: "v1", outcome: "confirmed", source: "caldera-bas", path_id: "ap-1", tested_at: "2026-09-01T10:00:00Z" },
        { id: "v2", outcome: "missed", source: "red-team", route: "Okta → SaaS → data export", tested_at: "2026-09-02T10:00:00Z" },
      ] as never,
      metrics: validation,
      calibration: calibration({}),
      persistent: true,
    });
    const onOpenPath = vi.fn();
    render(<AccuracyView calibration={calibration({})} validation={validation} paths={[route]} onOpenPath={onOpenPath} />);
    const register = (await screen.findByText("Recorded outcomes, newest first")).parentElement!;
    const rows = within(register).getAllByRole("listitem");
    // Newest first: the missed route, then the proven one.
    expect(rows[0]).toHaveTextContent("Missed");
    expect(rows[0]).toHaveTextContent("Okta → SaaS → data export");
    expect(rows[1]).toHaveTextContent("Proven");
    within(rows[1]).getByRole("button", { name: "edge-alb → payments-admin" }).click();
    expect(onOpenPath).toHaveBeenCalledWith("ap-1");
  });

  // One route walked part of the way read "Proven 0, Refuted 0, Missed 0", under one outcome of 30.
  it("has a figure for every outcome it lists", () => {
    render(
      <AccuracyView calibration={calibration({})} validation={{ ...validation, confirmed: 1, partial: 2, refuted: 3, missed: 4, tested: 6 }} paths={[route]} />,
    );
    const figure = (label: string) => Number(screen.getByText(label).previousElementSibling!.textContent);
    expect(["Proven", "Partly walked", "Refuted", "Missed"].map(figure)).toEqual([1, 2, 3, 4]);
  });

  // "Proven edge-alb → payments-admin" for a test that reached the asset another way named a
  // route that nobody walked. And the list has to agree with the figures above it.
  it("names the asset for an outcome on the asset, and lists only what the figures count", async () => {
    vi.mocked(fetchValidations).mockResolvedValue({
      validations: [
        { id: "v4", outcome: "confirmed", source: "bas", path_id: "ap-1", scope: "target", tested_at: "2026-09-04T10:00:00Z" },
        { id: "v3", outcome: "refuted", source: "bas", path_id: "ap-1", tested_at: "2026-09-03T10:00:00Z" },
        { id: "v2", outcome: "confirmed", source: "bas", path_id: "ap-1", tested_at: "2026-09-02T10:00:00Z", replaced: true },
        { id: "v1", outcome: "refuted", source: "kev-holdout", route: "CVE-2026-0001", scope: "edge", tested_at: "2026-09-01T10:00:00Z" },
      ] as never,
      metrics: validation,
      calibration: calibration({}),
      persistent: true,
    });
    render(<AccuracyView calibration={calibration({})} validation={validation} paths={[route]} onOpenPath={vi.fn()} />);
    const register = (await screen.findByText("Recorded outcomes, newest first")).parentElement!;
    const rows = within(register).getAllByRole("listitem").map((row) => row.textContent);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatch(/^Asset reachedpayments-admin, by any route/);
    expect(rows[1]).toMatch(/^Refutededge-alb → payments-admin/);
  });

  const outcome = (over: Partial<VerdictRecord>): VerdictRecord => ({ id: "vd-1", outcome: "confirmed", source: "weekly-bas", path_id: "ap-1", ...over });
  const recorded = (...validations: VerdictRecord[]) =>
    vi.mocked(fetchValidations).mockResolvedValue({ validations, metrics: validation, calibration: calibration({}), persistent: true });

  // The weekly run refuted the route it had proven. That is one tested route as before, so the list was
  // not read again, and "Refuted 1" stood over "Proven".
  it("is read again with every load of the dashboard, whatever the figures do", async () => {
    const page = (asOf: number, over: Partial<ValidationMetrics>) => (
      <AccuracyView calibration={calibration({})} validation={{ ...validation, missed: 0, ...over }} paths={[route]} asOf={asOf} />
    );
    const day = (n: number) => `2026-12-${n}T10:00:00Z`;
    const rows = () => screen.queryAllByRole("listitem").map((row) => row.textContent);
    const line = (word: string, n: number) => `${word}edge-alb → payments-adminweekly-bas · ${new Date(day(n)).toLocaleDateString()}`;

    recorded(outcome({ tested_at: day(13) }));
    const { rerender } = render(page(1, {}));
    await waitFor(() => expect(rows()).toEqual([line("Proven", 13)]));
    recorded(outcome({ outcome: "refuted", tested_at: day(20) }));
    rerender(page(2, { confirmed: 0, refuted: 1 }));
    await waitFor(() => expect(rows()).toEqual([line("Refuted", 20)]));
    recorded(outcome({ outcome: "refuted", tested_at: day(27) })); // only the day is another
    rerender(page(3, { confirmed: 0, refuted: 1 }));
    await waitFor(() => expect(rows()).toEqual([line("Refuted", 27)]));
    recorded(outcome({ outcome: "refuted", tested_at: day(27) }), outcome({ id: "vd-2", path_id: "ap-tpyo", predicted_by: "sender" }));
    rerender(page(4, { confirmed: 0, refuted: 1, unlisted: 1 })); // on a route that the engine does not list
    await waitFor(() => expect(rows()).toHaveLength(2));
  });

  // Today's card said "whole environment", and the page it opens did not. A reader limited to some
  // applications saw 6 outcomes counted over a list of 3, and no word about it.
  it("says whose the figures are, and which outcomes a limited reader has", async () => {
    const page = (over: Partial<Parameters<typeof AccuracyView>[0]> = {}) => (
      <AccuracyView calibration={calibration({ edge: calibration({ samples: 60 }) })} validation={validation} paths={[route]} asOf={1} {...over} />
    );
    recorded(outcome({}));
    const { rerender } = render(page());
    expect(await screen.findByText("Recorded outcomes, newest first")).toBeInTheDocument();
    expect(screen.queryByText(/whole environment/)).toBeNull();

    const headings = ["Are the engine's scores right?", "The evidence: red-team and BAS outcomes", "Per-CVE forecasts, graded after the fact"];
    rerender(page({ app: "acme/pay" })); // chosen in the menu: the list is the whole environment's too
    for (const h of headings) expect(screen.getByText(`${h} · whole environment`)).toBeInTheDocument();
    expect(screen.queryByText(/Your access is limited/)).toBeNull();

    rerender(page({ apps: ["acme/pay"] }));
    for (const h of headings) expect(screen.getByText(`${h} · whole environment`)).toBeInTheDocument();
    expect(screen.getByText(/^The figures are the whole environment's\./)).toHaveTextContent(
      "Your access is limited, so the list has only the outcomes on the routes that you can see now. A missed route is never among them.",
    );

    recorded(); // no tested route is theirs
    rerender(page({ apps: ["acme/pay"], asOf: 2 }));
    expect(await screen.findByText(/none of the outcomes is on a route that you can see now\.$/)).toBeInTheDocument();
    expect(screen.queryByText("Recorded outcomes, newest first")).toBeNull();
  });
});

// A route is fixed, which is the purpose, or ranks below the hundred the dashboard holds: the
// evidence behind the precision turned into a list of ids that nobody could check.
describe("AccuracyView outcomes on routes that are not listed", () => {
  const evidence: ValidationMetrics = { confirmed: 2, refuted: 0, partial: 0, missed: 0, tested: 2, precision: 1, recall: 1 };
  const recorded = (validations: Awaited<ReturnType<typeof fetchValidations>>["validations"]) =>
    vi.mocked(fetchValidations).mockResolvedValue({ validations, metrics: evidence, calibration: calibration({}), persistent: true });

  it("names a route that is no longer open from the names kept with the outcome", async () => {
    recorded([
      { id: "a", path_id: "ap-closed", outcome: "confirmed", source: "caldera", predicted_by: "engine", route_names: ["edge-alb", "web", "payments-db"] },
      { id: "b", path_id: "ap-closed", scope: "target", outcome: "refuted", source: "caldera", predicted_by: "engine", route_names: ["edge-alb", "web", "payments-db"] },
      { id: "c", path_id: "ap-older", outcome: "confirmed", source: "an earlier release" },
      { id: "d", path_id: "ap-open", outcome: "confirmed", source: "caldera", predicted_by: "engine", route_names: ["customer-exports"] },
    ]);
    render(<AccuracyView calibration={calibration({})} validation={evidence} paths={[]} onOpenPath={() => {}} />);
    const rows = (await screen.findByText("Recorded outcomes, newest first")).parentElement!;
    expect(within(rows).getByText("edge-alb → payments-db")).toHaveAttribute("title", "edge-alb → web → payments-db");
    expect(within(rows).getByText("payments-db, by any route")).toBeInTheDocument();
    expect(within(rows).getByText("ap-older")).toBeInTheDocument();
    expect(within(rows).getByText("customer-exports")).toBeInTheDocument(); // open to anyone: a route of one node
  });

  it("says which outcomes no figure counts", async () => {
    recorded([
      { id: "a", path_id: "ap-1", outcome: "confirmed", source: "caldera", predicted_by: "engine", route_names: ["alb", "db"] },
      { id: "b", path_id: "ap-tpyo", outcome: "confirmed", source: "ana", predicted_by: "sender" },
    ]);
    render(<AccuracyView calibration={calibration({})} validation={{ ...evidence, unlisted: 1, unlistedCounted: false }} paths={[]} />);
    expect(screen.getByText(/Not counted: 1 outcome with nothing to compare it with\./)).toBeInTheDocument();
    const typo = (await screen.findByText("ap-tpyo")).closest("li")!;
    expect(typo).toHaveTextContent("not counted · ana");
    expect(screen.getByText("alb → db").closest("li")).not.toHaveTextContent("not counted");
  });

  // Sixty invented ids with invented scores, and the page said the scores can be read as
  // probabilities - on an engine without one route.
  it("does not pass a self-test off as a verdict on the engine", async () => {
    recorded([{ id: "a", path_id: "gv-1", outcome: "confirmed", source: "genverdicts/calibrated", predicted_by: "sender" }]);
    render(<AccuracyView calibration={calibration({})} validation={{ ...evidence, unlisted: 2, unlistedCounted: true }} paths={[]} />);
    expect(screen.getByText("Outcomes on routes this engine does not list")).toBeInTheDocument();
    expect(screen.getByText(/This says nothing about your engine's scores/)).toBeInTheDocument();
    expect(screen.queryByText(PER_BIN_CLAIM)).toBeNull();
    expect(screen.queryByText(/What this means for you/)).toBeNull();
    expect((await screen.findByText("gv-1")).closest("li")).not.toHaveTextContent("not counted");
  });
});

describe("AccuracyView before the first outcome", () => {
  const noData = calibration({ hasData: false, samples: 0, verdict: "insufficient-data" });
  function route(id: string, score: number, low: number, high: number, basis = "heuristic"): AttackPath {
    return {
      id,
      score,
      scoreCiLow: low,
      scoreCiHigh: high,
      runtimeConfirmed: false,
      nodes: [
        asset({ id: "a", label: "LoadBalancer", name: `${id}-entry` }),
        asset({ id: "b", label: "IAM_Role", name: `${id}-target` }),
      ],
      steps: [{ edgeType: "EXPOSES", from: "a", to: "b", probability: score, weightBasis: basis }],
      remediations: [],
      detections: [],
    };
  }
  const paths = [
    route("ap-a", 0.9, 0.7, 0.99),
    route("ap-b", 0.85, 0.6, 0.99, "runtime"),
    route("ap-c", 0.5, 0.3, 0.8),
    route("ap-d", 0.3, 0.2, 0.5),
  ];

  // The page had a headline and nothing under it. What exists before any outcome is the
  // prediction side of every calibration point, so that is what it shows - and no more.
  it("shows every open route's prediction and interval, and draws no observed side", () => {
    render(<AccuracyView calibration={noData} paths={paths} onOpenPath={vi.fn()} />);
    expect(screen.getByText("The predictions waiting for an outcome")).toBeInTheDocument();
    expect(screen.getByText(/4 routes, predicted from 30% to 90%/)).toBeInTheDocument();
    expect(screen.getByText(/3 rest on estimates alone; 1 has evidence/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "ap-a-entry → ap-a-target" })).toBeInTheDocument();
    expect(screen.getByText(/90% interval 70% to 99%/)).toBeInTheDocument();
    // No reliability diagram and no verdict: nothing has been observed.
    expect(screen.queryByRole("img", { name: /Reliability diagram/ })).toBeNull();
    expect(screen.queryByText("Calibration details")).toBeNull();
  });

  // The route's own page says "under 1%". At 0% nobody could take it, and there would be nothing to test.
  it("gives an open route a chance, however small", () => {
    const unlikely = route("ap-e", 0.003, 0.001, 0.02);
    const { rerender } = render(<AccuracyView calibration={noData} paths={[paths[2], unlikely]} />);
    expect(screen.getByText(/2 routes, predicted from under 1% to 50%/)).toBeInTheDocument();
    expect(screen.getByText("ap-e-entry → ap-e-target").closest("li")).toHaveTextContent(/under 1%, 90% interval 0% to 2%$/);
    rerender(<AccuracyView calibration={noData} paths={[unlikely]} />);
    expect(screen.getByText(/One route, predicted at under 1%\./)).toBeInTheDocument();
  });

  it("marks one route per score band to test first, the widest interval in each", () => {
    render(<AccuracyView calibration={noData} paths={paths} onOpenPath={vi.fn()} />);
    const picked = screen.getAllByText("test first").map((chip) => chip.closest("li")!.textContent);
    // Top band: ap-a (0.29 wide) loses to ap-b (0.39 wide); ap-c and ap-d are alone in theirs.
    expect(picked).toHaveLength(3);
    expect(picked.some((t) => t!.includes("ap-b-entry"))).toBe(true);
    expect(picked.some((t) => t!.includes("ap-a-entry"))).toBe(false);
  });

  // The dashboard holds the first hundred routes of the list. "100 routes, predicted between 53%
  // and 94%" stood for 3908 that went down to 0.3%, and most of the hundred could be suppressed.
  it("says which routes it looked at when there are more", () => {
    const list = Array.from({ length: 100 }, (_, i) => ({ ...paths[0], id: `ap-${i}`, suppressed: i < 40 }));
    const section = () => screen.getByText("The predictions waiting for an outcome").closest("section")!;

    const { rerender } = render(<AccuracyView calibration={noData} paths={list} openRoutes={3908} />);
    expect(section()).toHaveTextContent(/Of 3908 open routes, the first 60 of the list, predicted from/);
    expect(section()).toHaveTextContent(/Routes further down the list were not looked at/);

    rerender(<AccuracyView calibration={noData} paths={list} />); // one application: how many it has is not known
    expect(section()).toHaveTextContent(/The first 60 open routes of the list, predicted from/);

    rerender(<AccuracyView calibration={noData} paths={list} openRoutes={60} />);
    expect(section()).toHaveTextContent(/60 routes, predicted from/);
    expect(section()).not.toHaveTextContent(/of the list/);

    const off = list.map((p) => ({ ...p, suppressed: true }));
    rerender(<AccuracyView calibration={noData} paths={off} openRoutes={545} />);
    expect(screen.getByText(/first 100 routes of the list are all suppressed.* 545 open ones after them/)).toBeInTheDocument();
    rerender(<AccuracyView calibration={noData} paths={off.slice(0, 3)} openRoutes={0} />);
    expect(screen.queryByText(/of the list/)).toBeNull();
  });

  it("opens the route a row names", () => {
    const onOpenPath = vi.fn();
    render(<AccuracyView calibration={noData} paths={paths} onOpenPath={onOpenPath} />);
    screen.getByRole("button", { name: "ap-c-entry → ap-c-target" }).click();
    expect(onOpenPath).toHaveBeenCalledWith("ap-c");
  });

  it("gives way to the measured page once outcomes exist", () => {
    render(<AccuracyView calibration={calibration({ samples: 40 })} paths={paths} />);
    expect(screen.queryByText("The predictions waiting for an outcome")).toBeNull();
  });
});

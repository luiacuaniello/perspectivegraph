import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import { AppsContext } from "./auth/apps";

// The pages over an engine that answers: what they say of an estate, from the queries they send.

const node = (id: string, label = "Database") => ({ id, name: id, label });
const route = (id: string, over: Record<string, unknown> = {}) => ({
  id,
  score: 0.4,
  priority: 40,
  nodes: [node("edge-alb", "LoadBalancer"), node(`${id}-db`)],
  steps: [],
  remediations: [],
  detections: [],
  ...over,
});
type Data = Record<string, unknown>;
let dashboard: Data;
let ofApp: Data | Promise<Data>; // the dashboard of one application
let openAfter: Promise<Data>;
let status: Data;
let errors: { message: string; path: (string | number)[] }[] | undefined; // of the dashboard's answer and the status
let asked: string[];

function estate(over: Data = {}): Data {
  return {
    posture: { criticalPaths: 0, activePaths: 0, suppressedPaths: 0, runtimeConfirmed: 0, kevOnPaths: 0, policyViolations: 0, nodes: 9, edges: 8, entryPoints: 1, crownJewels: 1 },
    riskSimulation: { iterations: 2000, anyCompromiseProbability: 0, anyCiLow: 0, anyCiHigh: 0, sensitivityLow: 0, sensitivityHigh: 0, expectedCompromised: 0, crownJewels: [] },
    searchEnabled: false,
    aiEnabled: false,
    applications: [],
    attackPaths: [],
    remediationPlan: [],
    invariantViolations: [],
    validation: { precision: 0, recall: 0, confirmed: 0, refuted: 0, partial: 0, missed: 0, tested: 0 },
    calibration: { samples: 0, brier: 0, logLoss: 0, ece: 0, meanPredicted: 0, observedRate: 0, verdict: "insufficient-data", hasData: false, bins: [], persistent: true },
    ingestCoverage: [],
    calibrationTrend: [],
    ...over,
  };
}

// The engine: what it answers to each query of the page.
function answer(query: string): Data | Promise<Data> {
  asked.push(query);
  if (query.includes("query Dashboard")) return query.includes("app:") ? ofApp : dashboard;
  if (query.includes("query OpenAfter")) return openAfter;
  if (query.includes("query Status")) return { status };
  if (query.includes("query Engine")) return { engine: { version: "v1.45.0" } };
  return {};
}

const choose = (app: string) =>
  act(async () => {
    fireEvent.change(screen.getByLabelText("Scope the dashboard to one application"), { target: { value: app } });
    await vi.advanceTimersByTimeAsync(0);
  });

async function open(hash: string, apps: string[] = []) {
  window.location.hash = hash;
  render(
    <AppsContext.Provider value={apps}>
      <App />
    </AppsContext.Provider>,
  );
  await act(() => vi.advanceTimersByTimeAsync(0));
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
    const { query } = JSON.parse(init.body as string);
    const data = await answer(query);
    return new Response(JSON.stringify({ data, errors: /query (Dashboard|Status)/.test(query) ? errors : undefined }), { status: 200 });
  });
  asked = [];
  errors = undefined;
  openAfter = Promise.reject(new Error("an older engine"));
  openAfter.catch(() => {});
  dashboard = estate();
  status = { fingerprint: "1", version: "1", passes: 1, analyzedAt: new Date().toISOString(), prunedNodes: 0, prunedEdges: 0 };
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

// It advised to seed the demo data on an estate that is connected.
it("says on Attack paths why there is no route", async () => {
  dashboard = estate({ posture: { nodes: 9, activePaths: 0, entryPoints: 1, crownJewels: 0 } });
  await open("#paths");
  expect(screen.getByText("No route is open.")).toBeInTheDocument();
  expect(screen.getByText("No answer yet: no asset is marked sensitive.")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "How to mark an asset sensitive" })).toBeInTheDocument();
  expect(screen.queryByText(/make seed/)).toBeNull();
});

it("says that every route is suppressed when that is why the list is empty", async () => {
  dashboard = estate({ posture: { nodes: 9, activePaths: 0, suppressedPaths: 2 }, attackPaths: [route("r1", { suppressed: true }), route("r2", { suppressed: true })] });
  await open("#paths");
  expect(screen.getByText(/^All 2 routes are suppressed\./)).toBeInTheDocument();
  expect(screen.getByLabelText("Show suppressed (2)")).toBeInTheDocument();
});

// The dot stayed green over an analysis that had failed for hours.
it("says since when the board is old, once the engine says that it is", async () => {
  status = { ...status, analyzedAt: new Date(Date.now() - 5 * 3_600_000).toISOString() };
  dashboard = estate({ riskSimulation: { crownJewels: [{ id: "db", name: "db", label: "Database", compromiseProbability: 0, ciLow: 0, ciHigh: 0 }] } });
  await open("#today");
  expect(screen.queryByText(/has not finished an analysis/)).toBeNull(); // old and in order: nothing changed since
  status = { ...status, stale: true };
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(screen.getByText(/The engine has not finished an analysis since .*\d\d:\d\d\. What changed after that is not on this page/)).toBeInTheDocument();
  expect(screen.getByTitle("analyzed 5h ago · the next analysis is overdue")).toBeInTheDocument();
  // Attack paths gave its all-clear for today.
  const { textContent: clear } = screen.getByText(/^Nothing sensitive is reachable as of .*\d\d:\d\d\.$/);
  fireEvent.click(screen.getAllByRole("button", { name: /^Attack paths/ })[0]);
  expect(screen.getByText(clear!)).toBeInTheDocument();
});

// The tick on Attack paths put the suppressed routes among the open ones here.
it("tells the suppressed routes from the open ones on Today, whatever the list shows", async () => {
  dashboard = estate({
    posture: { nodes: 9, activePaths: 1, suppressedPaths: 1, entryPoints: 1, crownJewels: 2 },
    attackPaths: [
      route("r1", { runtimeConfirmed: true, suppressed: true, suppression: { reason: "duplicate", owner: "ana", createdAt: "" } }),
      route("r2"),
    ],
  });
  await open("#paths");
  fireEvent.click(screen.getByLabelText("Show suppressed (1)"));
  fireEvent.click(screen.getAllByRole("button", { name: "Today" })[0]);
  expect(screen.getByText("1 sensitive asset is reachable today.")).toBeInTheDocument();
  expect(screen.getByText(/fired on a suppressed route/)).toHaveTextContent("r1-db (duplicate, ana)");
});

const change = (title: string, pathCount: number) => ({ title, kind: "iam", filename: "", content: "", rationale: "", pathCount, riskCovered: 1, coveragePct: 1 });

// "The 3 changes below close 10 of your 12 open routes" counted the routes that the changes are
// on. Others take their place, and a search of the graph says how many.
it("says what the plan leaves open once the engine has counted it, and does not wait for that", async () => {
  dashboard = estate({
    posture: { nodes: 9, activePaths: 2, entryPoints: 1, crownJewels: 2 },
    attackPaths: [route("r1"), route("r2")],
    remediationPlan: [change("Scope down web-admin", 2)],
  });
  let count: (d: Data) => void = () => {};
  openAfter = new Promise((resolve) => (count = resolve));
  await open("#today");
  expect(screen.getByText(/The change below is on 2 of your 2 open routes\./)).toBeInTheDocument();
  await act(async () => {
    count({ remediationPlan: [{ title: "Scope down web-admin", openAfter: 1 }] });
    await vi.advanceTimersByTimeAsync(0);
  });
  expect(screen.getByText(/The change below leaves 1 of your 2 open routes\./)).toBeInTheDocument();
});

it("spells out an application's name, and asks for it as it is", async () => {
  const [raw, spelt] = ["acme/\u202Eyap", "acme/⟨U+202E⟩yap"];
  dashboard = estate({ applications: [raw] });
  ofApp = { ...dashboard, attackPaths: [route("r1")] };
  await open("#today");
  await choose(raw);
  expect(screen.getByRole("option", { name: spelt })).toHaveValue(raw);
  expect(screen.getAllByRole("heading", { level: 1 })[1]).toHaveTextContent(`1 sensitive asset is reachable through ${spelt} today.`);
  expect(asked.some((q) => q.includes(`app: ${JSON.stringify(raw)}`))).toBe(true);
});

it("counts the routes through the application that is chosen, once they are there", async () => {
  dashboard = estate({
    applications: ["acme/pay"],
    posture: { nodes: 9, activePaths: 3, entryPoints: 1, crownJewels: 3 },
    attackPaths: [route("r1"), route("r2"), route("r3")],
  });
  let arrive: (d: Data) => void = () => {};
  ofApp = new Promise((resolve) => (arrive = resolve));
  await open("#today");
  await choose("acme/pay");
  const head = () => screen.getAllByRole("heading", { level: 1 })[1];
  expect(head()).toHaveTextContent("3 sensitive assets are reachable today."); // still everybody's routes
  await act(async () => {
    arrive({ ...dashboard, attackPaths: [route("r2")], remediationPlan: [change("Scope down web-admin", 1)] });
    await vi.advanceTimersByTimeAsync(0);
  });
  expect(head()).toHaveTextContent("1 sensitive asset is reachable through acme/pay today.");
  expect(screen.getByRole("button", { name: "Attack paths, 1" })).toBeInTheDocument();
  expect(asked.some((q) => q.includes("OpenAfter"))).toBe(false); // that count is everybody's

  // The page has the first hundred, and cannot count the rest. An older engine puts the
  // suppressed ones among them.
  const routes = (n: number, suppressed: number, id = "r") => Array.from({ length: n }, (_, i) => route(`${id}${i}`, { suppressed: i < suppressed }));
  const next = async (paths: unknown[], suppressedRoutes?: unknown[]) => {
    ofApp = { ...dashboard, attackPaths: paths, suppressedRoutes };
    status = { ...status, fingerprint: `${status.fingerprint}+` };
    await act(() => vi.advanceTimersByTimeAsync(5000));
  };
  await next(routes(100, 0), routes(3, 3, "s"));
  expect(head()).toHaveTextContent("At least 100 sensitive assets are reachable through acme/pay today.");
  expect(screen.getByRole("button", { name: "Attack paths, 100+" })).toBeInTheDocument();
  await next(routes(100, 3), routes(100, 3));
  expect(head()).toHaveTextContent("At least 97 sensitive assets are reachable through acme/pay today.");
  expect(screen.getByRole("button", { name: "Attack paths, 97+" })).toBeInTheDocument();
  // Fewer than it asked for are all there are, however many others are suppressed.
  await next(routes(98, 0), routes(3, 3, "s"));
  expect(head()).toHaveTextContent("98 sensitive assets are reachable through acme/pay today.");
  expect(head()).not.toHaveTextContent("At least");
  await next([], routes(100, 100));
  expect(head()).toHaveTextContent("No route through acme/pay is open: all 100 or more are suppressed.");
  fireEvent.click(screen.getByRole("button", { name: /^Attack paths/ }));
  expect(screen.getByLabelText("Show suppressed (100 or more)")).toBeInTheDocument();
});

// It said "No data yet" and "make seed" to them, on an engine full of data.
it("does not advise the sample data to a reader whose applications the engine does not have", async () => {
  dashboard = estate({ posture: { nodes: 0, activePaths: 0 } });
  await open("#today", ["acme/typo"]);
  expect(screen.getByText(/Nothing in the engine belongs to acme\/typo, the application your access is limited to\./)).toBeInTheDocument();
  expect(screen.queryByText("make seed")).toBeNull();
  cleanup();
  await open("#today");
  expect(screen.getByText("make seed")).toBeInTheDocument();
});

// The figures of Accuracy are everybody's, over a page about one part.
it("says on Accuracy that the figures are the whole environment's, to a reader who sees or chose a part of it", async () => {
  dashboard = ofApp = estate({ applications: ["acme/pay"] });
  const asks = () => screen.getByText(/^Are the engine's scores right\?/).textContent;
  await open("#accuracy");
  expect(asks()).toBe("Are the engine's scores right?");
  await choose("acme/pay");
  expect(asks()).toBe("Are the engine's scores right? · whole environment");
  cleanup();
  await open("#accuracy", ["acme/pay"]);
  expect(asks()).toBe("Are the engine's scores right? · whole environment");
});

// One store in trouble left "calibration: connection refused" on an empty page.
it("shows what arrived when the engine could not read all of it, and asks again", async () => {
  dashboard = estate({
    posture: null,
    remediationPlan: null,
    applications: null,
    calibration: null,
    riskSimulation: { crownJewels: [{ id: "r1-db", name: "r1-db", label: "Database", compromiseProbability: 0.4, ciLow: 0.4, ciHigh: 0.4 }] },
    attackPaths: [route("r1")],
  });
  errors = ["posture", "remediationPlan", "applications", "calibration"].map((part) => ({ message: "connection refused", path: [part] }));
  await open("#today");
  expect(screen.getByText("Missing here: the counts, the plan, the applications, how accurate the scores are. The engine says: connection refused")).toBeInTheDocument();
  expect(screen.getByText("1 sensitive asset is reachable today.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Attack paths, 1" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "The plan is missing" })).toBeInTheDocument();
  expect(screen.queryByText(/no fix was generated|no outcomes recorded/i)).toBeNull();
  fireEvent.click(screen.getAllByRole("button", { name: "Accuracy" })[0]);
  expect(screen.getByText(/The recorded outcomes did not arrive/)).toBeInTheDocument();
  expect(screen.queryByText(/No outcomes have been recorded yet/)).toBeNull();

  // The analysis is the same one, and what was missing is there.
  errors = undefined;
  dashboard = estate({ posture: { nodes: 9, activePaths: 1, entryPoints: 1, crownJewels: 1 }, attackPaths: [route("r1")] });
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(screen.queryByText(/Missing here/)).toBeNull();
  const loads = () => asked.filter((q) => q.includes("query Dashboard")).length;
  const before = loads();
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(loads()).toBe(before);
});

// The page took the status for lost with the store, and showed no route or the ones from before.
it("shows the routes while the test results cannot be read, and has these again after that", async () => {
  const all = estate({
    posture: { nodes: 9, activePaths: 1, entryPoints: 1, crownJewels: 1 },
    attackPaths: [route("r1", { validation: { outcome: "confirmed", source: "bas", testedAt: "" } })],
  });
  const missing = "Missing here: how accurate the scores are, the test results of the routes. The engine says: read the verdicts: connection refused";
  dashboard = all;
  status = { ...status, fingerprint: "1:5f" };
  await open("#paths");
  expect(screen.getAllByText(/Proven/)).not.toHaveLength(0);

  status = { ...status, fingerprint: "1:unread" };
  dashboard = { ...all, validation: null, calibration: null, attackPaths: [route("r1", { validation: null }), route("r2")] };
  errors = [["validation"], ["calibration"], ["attackPaths", 0, "validation"]].map((path) => ({ message: "read the verdicts: connection refused", path }));
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(screen.getByText(missing)).toBeInTheDocument();
  expect(screen.getAllByText(/r2-db/)).not.toHaveLength(0); // new since then
  expect(screen.queryByText(/Proven/)).toBeNull();

  // The marker is again the one that stood for all of it before.
  status = { ...status, fingerprint: "1:5f" };
  dashboard = all;
  errors = undefined;
  await act(() => vi.advanceTimersByTimeAsync(5000));
  expect(screen.queryByText(missing)).toBeNull();
  expect(screen.getAllByText(/Proven/)).not.toHaveLength(0);
});

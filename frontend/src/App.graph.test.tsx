import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import { fetchDashboard, fetchGraph, fetchHistory, fetchStatus, type Dashboard, type GraphData, type Status } from "./api/client";

// A route's graph is asked for on its own, when somebody opens it. What went wrong with it
// has to stay where the graph would be: the page's banner is about the page's own data, and
// goes at the next poll, which left an empty canvas that reads as "nothing around this route".
vi.mock("./api/client", async (original) => ({
  ...(await original<typeof import("./api/client")>()),
  fetchDashboard: vi.fn(),
  fetchGraph: vi.fn(),
  fetchHistory: vi.fn(),
  fetchStatus: vi.fn(),
}));
vi.mock("./components/AttackPathList", () => ({ default: () => null }));
vi.mock("./components/AttackPathDetail", () => ({
  default: ({ onShowInGraph }: { onShowInGraph: () => void }) => <button onClick={onShowInGraph}>Show in graph</button>,
}));
vi.mock("./components/GraphCanvas", () => ({
  default: ({ nodes }: { nodes: unknown[] }) => <p>canvas of {nodes.length}</p>,
}));

const nodes = ["lb", "db"].map((id) => ({ id, label: "Node", name: id, properties: {} }));
const route = (id: string, over: typeof nodes) => ({
  id,
  score: 0.5,
  nodes: over,
  steps: [{ from: over[0].id, to: over[1].id, edgeType: "EXPOSES", probability: 1 }],
  remediations: [],
  detections: [],
});
const dashboard = {
  posture: { nodes: 2 },
  attackPaths: [route("r1", nodes), route("r2", [...nodes].reverse())],
  applications: [],
} as unknown as Dashboard;
const failure = /graph around this route could not be loaded: backend unreachable: Failed to fetch/;
const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

beforeEach(async () => {
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
  vi.mocked(fetchStatus).mockResolvedValue({ fingerprint: "g1" } as Status);
  vi.mocked(fetchHistory).mockRejectedValue(new Error("not under test"));
  vi.mocked(fetchDashboard).mockResolvedValue(dashboard);
  vi.mocked(fetchGraph).mockReset().mockRejectedValueOnce(new TypeError("Failed to fetch"));
  vi.mocked(fetchGraph).mockResolvedValue({ nodes, edges: [] } as unknown as GraphData);
  window.location.hash = "#paths/r1";
  render(<App />);
  await wait(0);
  fireEvent.click(screen.getByRole("button", { name: "Show in graph" }));
  await wait(0);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

it("says why a route's graph is not there, for as long as it is not", async () => {
  expect(screen.getByRole("alert")).toHaveTextContent(failure);
  await wait(60000);
  expect(screen.getByRole("alert")).toHaveTextContent(failure);
  expect(screen.queryByText(/canvas of|Loading the graph/)).not.toBeInTheDocument();
});

it("does not put one route's failure on another", async () => {
  act(() => {
    window.location.hash = "#paths/r2";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  await wait(0);
  expect(screen.getByText("canvas of 2")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("asks for it again when it is opened again", async () => {
  fireEvent.click(screen.getByRole("button", { name: "Back to detail" }));
  fireEvent.click(screen.getByRole("button", { name: "Show in graph" }));
  await wait(0);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByText("canvas of 2")).toBeInTheDocument();
  expect(fetchGraph).toHaveBeenCalledTimes(2);
});

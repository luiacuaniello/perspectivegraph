import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import { ApiError, fetchDashboard, fetchHistory, fetchStatus, type Dashboard, type Status } from "./api/client";

// The page polls a cheap fingerprint and loads everything only when it moves. That leaves
// two ways to be stuck on a still graph: a banner nothing clears, and a load that failed
// with nothing left to ask for another.
vi.mock("./api/client", async (original) => ({
  ...(await original<typeof import("./api/client")>()),
  fetchDashboard: vi.fn(),
  fetchHistory: vi.fn(),
  fetchStatus: vi.fn(),
}));

const status = { fingerprint: "g1", analyzedAt: "2026-12-27T10:00:00Z" } as Status;
const empty = { posture: { nodes: 0 }, attackPaths: [], applications: [] } as unknown as Dashboard;
const banner = /Failed to fetch/;
const tick = () => act(() => vi.advanceTimersByTimeAsync(5000));

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(fetchHistory).mockRejectedValue(new Error("not under test"));
  vi.mocked(fetchStatus).mockResolvedValue(status);
  vi.mocked(fetchDashboard).mockReset().mockResolvedValue(empty);
});
afterEach(() => vi.useRealTimers());

const open = async () => {
  render(<App />);
  await act(() => vi.advanceTimersByTimeAsync(0));
};

it("loads once while nothing moves, and again when something does", async () => {
  await open();
  await tick();
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(1);
  vi.mocked(fetchStatus).mockResolvedValue({ ...status, fingerprint: "g2" });
  await tick();
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(2);
});

it("takes the banner down when the backend answers again", async () => {
  await open();
  vi.mocked(fetchStatus).mockRejectedValueOnce(new TypeError("Failed to fetch"));
  await tick();
  expect(screen.getByText(banner)).toBeInTheDocument();
  await tick();
  expect(screen.queryByText(banner)).not.toBeInTheDocument();
});

it("says what stopped it: no answer, or the engine's own words", async () => {
  await open();
  vi.mocked(fetchStatus).mockRejectedValueOnce(new TypeError("Failed to fetch"));
  await tick();
  expect(screen.getByText("backend unreachable: Failed to fetch")).toBeInTheDocument();
  vi.mocked(fetchStatus).mockRejectedValueOnce(new ApiError("the keys could not be fetched", 503, "unverified_credential"));
  await tick();
  expect(screen.getByText("the keys could not be fetched")).toBeInTheDocument();
});

it("asks again for a load that failed, until it has the data", async () => {
  vi.mocked(fetchDashboard).mockRejectedValueOnce(new TypeError("Failed to fetch"));
  await open();
  expect(screen.getByText(banner)).toBeInTheDocument();
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(2);
  expect(screen.queryByText(banner)).not.toBeInTheDocument();
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(2);
});

it("never has two loads under way", async () => {
  let answer: (d: Dashboard) => void = () => {};
  vi.mocked(fetchDashboard).mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
  await open();
  await tick();
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(1);
  await act(async () => answer(empty));
  await tick();
  expect(fetchDashboard).toHaveBeenCalledTimes(1);
});

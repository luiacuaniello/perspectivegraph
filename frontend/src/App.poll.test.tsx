import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import {
  ApiError,
  closeTicket,
  fetchDashboard,
  fetchHistory,
  fetchLabRuns,
  fetchStatus,
  fetchTickets,
  fetchValidations,
  type Dashboard,
  type Status,
  type Ticket,
} from "./api/client";

// The page polls a cheap fingerprint and loads everything only when it moves. That leaves
// two ways to be stuck on a still graph: a banner nothing clears, and a load that failed
// with nothing left to ask for another.
vi.mock("./api/client", async (original) => ({
  ...(await original<typeof import("./api/client")>()),
  closeTicket: vi.fn(),
  fetchDashboard: vi.fn(),
  fetchHistory: vi.fn(),
  fetchLabRuns: vi.fn(),
  fetchStatus: vi.fn(),
  fetchTickets: vi.fn(),
  fetchValidations: vi.fn(),
}));
vi.mock("./components/TodayView", () => ({ default: () => null }));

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
afterEach(() => {
  vi.useRealTimers();
  window.location.hash = "";
});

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

it("has the open tickets on Today, and reads them again when something moves", async () => {
  const board = (...routes: string[]) => ({
    tickets: routes.map((route) => ({ id: route, pathId: route, route, owner: "ana", status: "open" as const })),
    persistent: true,
    dispatches: false,
  });
  vi.mocked(fetchDashboard).mockImplementation(async () => ({ ...empty, posture: { nodes: 2 }, attackPaths: [] }) as unknown as Dashboard);
  vi.mocked(fetchTickets).mockResolvedValue(board("lb → db"));
  await open();
  expect(screen.getByText("lb → db")).toBeInTheDocument();
  vi.mocked(fetchTickets).mockResolvedValue(board("lb → role"));
  vi.mocked(fetchStatus).mockResolvedValue({ ...status, fingerprint: "g2" });
  await tick();
  expect(screen.getByText("lb → role")).toBeInTheDocument();
  expect(screen.queryByText("lb → db")).not.toBeInTheDocument();
});

// The route's own page and the list say who has it.
it("asks for the routes again once a ticket is closed on Today", async () => {
  vi.mocked(fetchDashboard).mockResolvedValue({ ...empty, posture: { nodes: 2 } } as unknown as Dashboard);
  vi.mocked(fetchTickets).mockResolvedValue({ tickets: [{ id: "tk-1", pathId: "ap-1", route: "lb → db", owner: "ana", status: "open" }], persistent: true, dispatches: false });
  vi.mocked(closeTicket).mockResolvedValue({} as Ticket);
  await open();
  expect(fetchDashboard).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: /^Close the ticket/ }));
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(closeTicket).toHaveBeenCalledWith("tk-1");
  expect(fetchDashboard).toHaveBeenCalledTimes(2);
});

it("reads the outcomes on Accuracy again with every load, and not in between", async () => {
  vi.mocked(fetchDashboard).mockImplementation(async () => ({ ...empty, posture: { nodes: 2 }, attackPaths: [], validation: { tested: 1, missed: 0 } }) as unknown as Dashboard);
  vi.mocked(fetchValidations).mockReset().mockResolvedValue({ validations: [] } as unknown as Awaited<ReturnType<typeof fetchValidations>>);
  vi.mocked(fetchLabRuns).mockResolvedValue([]);
  window.location.hash = "#accuracy";
  await open();
  await tick();
  expect(fetchValidations).toHaveBeenCalledTimes(1);
  vi.mocked(fetchStatus).mockResolvedValue({ ...status, fingerprint: "g2" });
  await tick();
  expect(fetchValidations).toHaveBeenCalledTimes(2);
});

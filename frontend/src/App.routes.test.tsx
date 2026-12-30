import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import {
  ApiError,
  createSuppression,
  fetchDashboard,
  fetchHistory,
  fetchPath,
  fetchStatus,
  type AttackPath,
  type Dashboard,
  type Status,
} from "./api/client";
import { asset } from "./test/asset";

// Which route the page shows, and what the list says it leaves out. A decision is recorded
// against the route on screen, so that must not change under the reader's hands; and a list
// that ends without a word reads as all there is.
vi.mock("./api/client", async (original) => ({
  ...(await original<typeof import("./api/client")>()),
  createSuppression: vi.fn(),
  fetchDashboard: vi.fn(),
  fetchHistory: vi.fn(),
  fetchPath: vi.fn(),
  fetchStatus: vi.fn(),
}));

const route = (id: string, over: Partial<AttackPath> = {}): AttackPath => ({
  id,
  score: 0.5,
  runtimeConfirmed: false,
  nodes: [
    asset({ id: `${id}-lb`, label: "LoadBalancer", name: `${id}-lb` }),
    asset({ id: `${id}-db`, label: "DataStore", name: `${id}-db` }),
  ],
  steps: [{ edgeType: "EXPOSES", from: `${id}-lb`, to: `${id}-db`, probability: 0.5 }],
  remediations: [],
  detections: [],
  ...over,
});
const off = (id: string) => route(id, { suppressed: true });

// open and suppressed are what the engine counts, those that were not loaded included.
const board = (attackPaths: AttackPath[], open = attackPaths.length, suppressed = 0, over: Partial<Dashboard> = {}) =>
  ({ posture: { nodes: 9, activePaths: open, suppressedPaths: suppressed }, applications: ["acme/pay"], attackPaths, ...over }) as unknown as Dashboard;

// Each answer is a new object, as a real one is.
const answers = (data: Dashboard) => vi.mocked(fetchDashboard).mockImplementation(async () => ({ ...data }));
const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
// The engine has analysed again: the next poll sees another fingerprint and loads.
let pass = 1;
const analysed = async (next: Dashboard) => {
  answers(next);
  vi.mocked(fetchStatus).mockResolvedValue({ fingerprint: `g${++pass}` } as Status);
  await wait(5000);
};
const open = async (hash: string, data: Dashboard) => {
  answers(data);
  window.location.hash = hash;
  render(<App />);
  await wait(0);
};
const shown = () => screen.queryByRole("heading", { level: 2 })?.textContent;
const rows = () => Array.from(document.querySelectorAll<HTMLElement>("[data-route-id]"), (b) => b.dataset.routeId);

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal("localStorage", { getItem: () => null, setItem() {}, removeItem() {} });
  vi.mocked(fetchStatus).mockResolvedValue({ fingerprint: "g1" } as Status);
  vi.mocked(fetchHistory).mockRejectedValue(new Error("not under test"));
  vi.mocked(fetchDashboard).mockReset();
  vi.mocked(fetchPath).mockReset();
  vi.mocked(createSuppression).mockReset().mockResolvedValue({} as never);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

describe("the route on screen", () => {
  it("stays, with the form on it, when a new analysis ranks another one first", async () => {
    await open("#paths", board([route("quiet"), route("other")]));
    expect(shown()).toBe("quiet-lb→quiet-db");
    fireEvent.click(screen.getByRole("button", { name: /Suppress \/ triage/ }));
    fireEvent.change(screen.getByLabelText("Owner (accountable)"), { target: { value: "ana" } });

    await analysed(board([route("live", { runtimeConfirmed: true }), route("quiet"), route("other")]));
    expect(rows()[0]).toBe("live");
    expect(shown()).toBe("quiet-lb→quiet-db");
    fireEvent.click(screen.getByRole("button", { name: "Suppress path" }));
    await wait(0);
    expect(createSuppression).toHaveBeenCalledWith(expect.objectContaining({ pathId: "quiet", owner: "ana" }));
  });

  it("gives way to a message, not to the next route, when it is gone", async () => {
    await open("#paths", board([route("quiet"), route("other")]));
    vi.mocked(fetchPath).mockResolvedValue(null);
    await analysed(board([route("other")]));
    expect(screen.getByText(/This route is not listed any more/)).toBeInTheDocument();
    expect(shown()).toBeUndefined();
    fireEvent.click(screen.getByRole("button", { name: "Show the first route" }));
    expect(shown()).toBe("other-lb→other-db");
  });

  it("is the first one that the list shows, not one that is suppressed", async () => {
    await open("#paths", board([off("decided"), route("quiet")], 1, 1));
    expect(rows()).toEqual(["quiet"]);
    expect(shown()).toBe("quiet-lb→quiet-db");
  });

  it("is of the application chosen, once its routes are there", async () => {
    await open("#paths", board([route("estate")]));
    let answer: (d: Dashboard) => void = () => {};
    vi.mocked(fetchDashboard).mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    fireEvent.change(screen.getByLabelText("Scope the dashboard to one application"), { target: { value: "acme/pay" } });
    await wait(0);
    expect(shown()).toBeUndefined();
    await act(async () => answer(board([route("pay")])));
    expect(shown()).toBe("pay-lb→pay-db");
    expect(fetchPath).not.toHaveBeenCalled();
  });
});

describe("a link to a route that was not loaded", () => {
  it("asks for the route, and shows it as it is now after each analysis", async () => {
    vi.mocked(fetchPath).mockResolvedValue(route("far", { priority: 20 }));
    await open("#paths/far", board([route("near")], 692));
    expect(fetchPath).toHaveBeenCalledWith("far");
    expect(shown()).toBe("far-lb→far-db");
    expect(screen.getByText(/not in the list shown: it ranks below the routes loaded\./)).toBeInTheDocument();

    vi.mocked(fetchPath).mockResolvedValue(route("far", { priority: 21 }));
    await analysed(board([route("near")], 692));
    expect(screen.getByText("21")).toBeInTheDocument();
  });

  it("says that it is not listed only when the engine says so", async () => {
    vi.mocked(fetchPath).mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await open("#paths/far", board([route("near")], 692));
    expect(screen.queryByText(/not listed any more/)).not.toBeInTheDocument();
    expect(screen.getByText(/could not be loaded: backend unreachable: Failed to fetch/)).toBeInTheDocument();

    vi.mocked(fetchPath).mockResolvedValue(null);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await wait(0);
    expect(screen.getByText(/This route is not listed any more/)).toBeInTheDocument();
    expect(shown()).toBeUndefined();
  });
});

describe("the end of the list", () => {
  it("says how many routes there are, and loads more of them", async () => {
    await open("#paths", board([route("a"), route("b")], 692));
    expect(screen.getByText("Listed: the 2 most urgent of 692 open routes.")).toBeInTheDocument();
    expect(screen.getAllByText("1 route or more")).toHaveLength(2); // one for each asset
    answers(board([route("a"), route("b"), route("c")], 3));
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    expect(screen.getByRole("button", { name: "Loading…" })).toBeDisabled();
    await wait(0);
    expect(fetchDashboard).toHaveBeenLastCalledWith(undefined, 200);
    expect(rows()).toEqual(["a", "b", "c"]);
    expect(screen.queryByText(/Listed:|or more/)).not.toBeInTheDocument();
  });

  // The page asked for the longer list with every poll, the engine's heaviest query, and the button
  // stayed on "Loading…" until the reader loaded the page anew.
  it("goes back to the routes it has when more of them do not come, says why, and can be asked again", async () => {
    const few = board([route("a"), route("b")], 692);
    await open("#paths", few);
    const asked = (limit: number) => vi.mocked(fetchDashboard).mock.calls.filter((c) => c[1] === limit).length;
    vi.mocked(fetchDashboard).mockImplementation(async (_, limit) => {
      if (limit !== 100) throw new ApiError("GraphQL HTTP 504", 504);
      return { ...few };
    });
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    await wait(0);
    expect(screen.getByRole("alert")).toHaveTextContent("The next routes could not be loaded: backend unreachable: GraphQL HTTP 504");
    expect(screen.getByRole("button", { name: "Show 100 more" })).toBeEnabled();
    await wait(60_000);
    expect([asked(100), asked(200)]).toEqual([2, 1]);
    expect(rows()).toEqual(["a", "b"]);
    expect(screen.getByRole("alert")).toBeInTheDocument();

    answers(board([route("a"), route("b"), route("c")], 3));
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    await wait(0);
    expect(rows()).toEqual(["a", "b", "c"]);
  });

  it("says at the top, not under the list, that the routes it has could not be read again", async () => {
    await open("#paths", board([route("a"), route("b")], 692));
    vi.mocked(fetchDashboard).mockRejectedValue(new ApiError("GraphQL HTTP 504", 504));
    vi.mocked(fetchStatus).mockResolvedValue({ fingerprint: `g${++pass}` } as Status);
    await wait(5000);
    expect(screen.getByText("backend unreachable: GraphQL HTTP 504")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(rows()).toEqual(["a", "b"]);
  });

  // The list of before stays, with its button, until the routes of the application chosen are there.
  it("goes back to the first hundred of an application chosen just before", async () => {
    await open("#paths", board([route("a"), route("b")], 692));
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    await wait(0);
    vi.mocked(fetchDashboard).mockImplementation(async (_, limit) => {
      if (limit !== 100) throw new ApiError("GraphQL HTTP 504", 504);
      return board([route("pay")], 692, 0, { pathsCut: true });
    });
    fireEvent.change(screen.getByLabelText("Scope the dashboard to one application"), { target: { value: "acme/pay" } });
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    await wait(0);
    expect(fetchDashboard).toHaveBeenCalledWith("acme/pay", 300);
    await wait(5000);
    expect(fetchDashboard).toHaveBeenLastCalledWith("acme/pay", 100);
    expect(rows()).toEqual(["pay"]);
    expect(screen.getByRole("alert")).toHaveTextContent("The next routes could not be loaded: backend unreachable: GraphQL HTTP 504");
    expect(screen.getByRole("button", { name: "Show 100 more" })).toBeEnabled();
  });

  it("starts again at the first hundred for another application", async () => {
    await open("#paths", board([route("a"), route("b")], 692, 0, { pathsCut: true }));
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    await wait(0);
    expect(fetchDashboard).toHaveBeenLastCalledWith(undefined, 200);
    vi.mocked(fetchDashboard).mockRejectedValueOnce(new ApiError("GraphQL HTTP 504", 504));
    fireEvent.click(screen.getByRole("button", { name: "Show 100 more" }));
    await wait(0);
    expect(screen.getByRole("alert")).toHaveTextContent("The next routes could not be loaded");
    expect(fetchDashboard).toHaveBeenLastCalledWith(undefined, 200);
    fireEvent.change(screen.getByLabelText("Scope the dashboard to one application"), { target: { value: "acme/pay" } });
    await wait(0);
    expect(fetchDashboard).toHaveBeenLastCalledWith("acme/pay", 100);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("does not count for one application, and says so", async () => {
    await open("#paths", board([route("a")], 692));
    answers(board([route("a")], 692, 5, { pathsCut: true }));
    fireEvent.change(screen.getByLabelText("Scope the dashboard to one application"), { target: { value: "acme/pay" } });
    await wait(0);
    expect(screen.getByText("Listed: the 1 most urgent open routes. There may be more.")).toBeInTheDocument();
  });

  it("says where the open routes are when it shows none", async () => {
    await open("#paths", board([off("a"), off("b")], 0, 2));
    expect(screen.getByText('All 2 routes are suppressed. Tick "Show suppressed" to see them.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Show suppressed (2)" }));
    expect(rows()).toEqual(["a", "b"]);
    await analysed(board([off("a"), off("b")], 0, 130));
    expect(screen.getByText("Listed: 2 of 130 suppressed routes.")).toBeInTheDocument();
  });

  it("does not call routes suppressed that an older engine sent with them", async () => {
    await open("#paths", board([off("a"), off("b")], 592, 2));
    expect(screen.getByText(/^The first routes are all suppressed\. Open ones come after them\.$/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show 100 more" })).toBeInTheDocument();
  });

  it("does not send a team with no open route to the demo", async () => {
    await open("#paths", board([]));
    expect(screen.getByText("No route is open.")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("make seed");
  });
});

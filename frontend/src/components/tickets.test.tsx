import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import AttackPathDetail from "./AttackPathDetail";
import OpenTickets from "./OpenTickets";
import RouteActions from "./RouteActions";
import { createTicket, type AttackPath, type Ticket } from "../api/client";
import { ReadOnlyContext } from "../auth/readOnly";
import { asset } from "../test/asset";

vi.mock("../api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/client")>()),
  createTicket: vi.fn(),
}));

const ticket = (over: Partial<Ticket>): Ticket => ({ id: "tk-1", owner: "ana", status: "open", ...over });
const route = (tk?: Ticket): AttackPath => ({
  id: "ap-1",
  score: 0.5,
  runtimeConfirmed: false,
  nodes: [
    asset({ id: "lb", label: "LoadBalancer", name: "edge-lb" }),
    asset({ id: "role", label: "IAM_Role", name: "admin-role" }),
  ],
  steps: [{ edgeType: "EXPOSES", from: "lb", to: "role", probability: 0.5 }],
  remediations: [],
  detections: [],
  ticket: tk,
});

beforeEach(() => {
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => undefined, removeItem: () => undefined });
  vi.mocked(createTicket).mockReset();
});
afterEach(() => vi.unstubAllGlobals());

// A route has one open ticket. Assigning a second time gave back the first one, and the form
// closed as after a success: whoever pressed it believed that the new name had the route.
describe("assigning a route from its row", () => {
  const assignTo = (name: string, button: string | RegExp) => {
    fireEvent.click(screen.getByRole("button", { name: button }));
    fireEvent.change(screen.getByLabelText("Ticket owner"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
  };

  it("names the owner on the button, and says who has it when somebody else is named", async () => {
    vi.mocked(createTicket).mockResolvedValue(ticket({ owner: "ana" }));
    const changed = vi.fn();
    render(<RouteActions path={route(ticket({ owner: "ana" }))} onChanged={changed} />);
    expect(screen.queryByRole("button", { name: "Assign" })).not.toBeInTheDocument();

    assignTo("bruno", "Ticketed · ana");
    expect(await screen.findByText(/^already ticketed to ana - close that ticket on the route's page/)).toBeInTheDocument();
    expect(screen.getByLabelText("Ticket owner")).toHaveValue("bruno");
    // Somebody else's ticket can be news to the list too.
    expect(changed).toHaveBeenCalled();
  });

  it("closes the form when the ticket is the one that was asked for", async () => {
    let answer: (tk: Ticket) => void = () => undefined;
    vi.mocked(createTicket).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    render(<RouteActions path={route()} onChanged={() => {}} />);
    assignTo("bruno", "Assign");
    fireEvent.keyDown(screen.getByLabelText("Ticket owner"), { key: "Enter" }); // while the first is on its way
    answer(ticket({ owner: "bruno" }));
    await waitFor(() => expect(screen.queryByLabelText("Ticket owner")).not.toBeInTheDocument());
    expect(createTicket).toHaveBeenCalledTimes(1);
  });
});

// A ticket that the tracker refused looked like one it took, in green, and nothing sent it again.
describe("a ticket on its route's page", () => {
  it("is opened by its form, with the Enter key too, and not by Cancel", async () => {
    vi.mocked(createTicket).mockResolvedValue(ticket({}));
    const changed = vi.fn();
    render(<AttackPathDetail path={route()} onTriaged={changed} />);
    const named = (name: string) => {
      fireEvent.click(screen.getByRole("button", { name: "Create ticket" }));
      fireEvent.change(screen.getByRole("textbox", { name: "Ticket owner" }), { target: { value: name } });
    };
    named("bruno");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(createTicket).not.toHaveBeenCalled();
    named("ana");
    // What a browser does on Enter in a form's field: it presses the form's submit button.
    const owner = screen.getByRole<HTMLInputElement>("textbox", { name: "Ticket owner" });
    fireEvent.click(owner.form!.querySelector('[type="submit"]')!);
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(1));
    expect(createTicket).toHaveBeenCalledWith({ pathId: "ap-1", owner: "ana", route: "edge-lb → admin-role" });
  });

  it("says that the tracker does not have it, and sends it again under the same owner", async () => {
    vi.mocked(createTicket).mockResolvedValue(ticket({}));
    const changed = vi.fn();
    render(
      <AttackPathDetail path={route(ticket({ sendError: "it answered 503 Service Unavailable" }))} onTriaged={changed} />,
    );
    expect(screen.getByText("Not sent to the tracker: it answered 503 Service Unavailable")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Send again" }));
    await waitFor(() => expect(changed).toHaveBeenCalled());
    expect(createTicket).toHaveBeenCalledWith({ pathId: "ap-1", owner: "ana", route: "edge-lb → admin-role" });
  });

  it("links to the tracker's page, and has nothing to send where there is nothing to say", () => {
    render(<AttackPathDetail path={route(ticket({ externalUrl: "https://tracker.example/issues/7" }))} />);
    expect(screen.getByRole("link", { name: "open ↗" })).toHaveAttribute("href", "https://tracker.example/issues/7");
    expect(screen.queryByText(/Not sent/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send again" })).not.toBeInTheDocument();
  });
});

// A route leaves the attack paths when its fix works, and its page with it: the ticket stayed
// open, on no page, and only a request by hand could close it.
describe("the open tickets on Today", () => {
  const ago = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();
  // As GET /tickets writes them: newest first, with the closed ones.
  const row = (n: number, over: Record<string, string> = {}) => ({
    id: `tk-${n}`,
    path_id: `ap-${n}`,
    route: `lb-${n} → db`,
    owner: "ana",
    status: "open",
    created_at: ago(72),
    ...over,
  });
  let tickets: Record<string, string>[];
  let refusal: string | null;
  const asked: string[] = [];
  const show = (over: Partial<Parameters<typeof OpenTickets>[0]> = {}) => (
    <OpenTickets asOf={1} app="" onOpenPath={() => {}} onChanged={() => {}} {...over} />
  );
  const routes = () => screen.getAllByRole("listitem").map((li) => /lb-\d/.exec(li.textContent ?? "")?.[0]);

  beforeEach(() => {
    refusal = null;
    asked.length = 0;
    vi.stubGlobal("fetch", async (path: string, init?: RequestInit) => {
      asked.push(`${init?.method ?? "GET"} ${path}`);
      if (refusal) return new Response(JSON.stringify({ error: refusal }), { status: 500 });
      return new Response(JSON.stringify(init?.method === "POST" ? row(1) : { tickets, persistent: true, dispatches: false }));
    });
  });

  it("puts those whose route is gone first, says so, and closes one on request only", async () => {
    tickets = [
      row(1, { route_state: "open" }),
      row(2, { route_state: "unlisted", send_error: "it did not answer" }),
      row(3, { status: "closed" }),
      row(4, { route_state: "resolved", route_resolved_at: ago(5), external_url: "https://tracker.example/issues/7" }),
    ];
    const opened = vi.fn();
    const changed = vi.fn();
    render(show({ onOpenPath: opened, onChanged: changed }));
    expect(await screen.findByText("Route resolved 5h ago")).toBeInTheDocument();
    expect(routes()).toEqual(["lb-4", "lb-2", "lb-1"]);
    expect(screen.getByText("Route not listed now")).toBeInTheDocument();
    expect(screen.getByText("Not sent to the tracker: it did not answer")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "open ↗" })).toHaveAttribute("href", "https://tracker.example/issues/7");
    expect(screen.getAllByText("ana · opened 3.0d ago")).toHaveLength(3);
    expect(asked).toEqual(["GET /tickets"]);

    // The page of a route that is gone would show another route.
    expect(screen.queryByRole("button", { name: "lb-4 → db" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "lb-1 → db" }));
    expect(opened).toHaveBeenCalledWith("ap-1");

    fireEvent.click(screen.getByRole("button", { name: "Close the ticket of ana on lb-4 → db" }));
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(1));
    expect(asked).toEqual(["GET /tickets", "POST /tickets/tk-4/close"]);
    expect(routes()).toEqual(["lb-2", "lb-1"]);
  });

  it("keeps a ticket that the engine did not close, and says why", async () => {
    tickets = [row(1)];
    const changed = vi.fn();
    render(show({ onChanged: changed }));
    const close = await screen.findByRole("button", { name: /^Close the ticket/ });
    refusal = "could not close ticket: nothing has changed";
    fireEvent.click(close);
    expect(await screen.findByRole("alert")).toHaveTextContent(refusal);
    expect(routes()).toEqual(["lb-1"]);
    expect(changed).not.toHaveBeenCalled();
  });

  it("does not take a list it cannot read for an empty one, and reads it again with the data", async () => {
    refusal = "ticket store unreachable";
    const { rerender } = render(show());
    expect(await screen.findByRole("alert")).toHaveTextContent("The open tickets cannot be read");
    refusal = null;
    tickets = [row(1)]; // an older engine: nothing about the route
    rerender(show({ asOf: 2 }));
    expect(await screen.findByRole("button", { name: "lb-1 → db" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(/^Route/)).not.toBeInTheDocument();
    tickets = [row(1, { status: "closed" })];
    rerender(show({ asOf: 3 }));
    await waitFor(() => expect(screen.queryByText("Open tickets")).not.toBeInTheDocument());
  });

  it("shows five until asked for all, whose application they are, and what a viewer cannot do", async () => {
    tickets = [1, 2, 3, 4, 5, 6, 7].map((n) => row(n));
    render(<ReadOnlyContext.Provider value="read-only here">{show({ app: "acme/web" })}</ReadOnlyContext.Provider>);
    fireEvent.click(await screen.findByRole("button", { name: "show all (7)" }));
    expect(routes()).toHaveLength(7);
    fireEvent.click(screen.getByRole("button", { name: "show fewer" }));
    expect(routes()).toHaveLength(5);
    expect(screen.getByText("of all applications")).toBeInTheDocument();
    for (const b of screen.getAllByRole("button", { name: /^Close the ticket/ })) expect(b).toBeDisabled();
  });
});

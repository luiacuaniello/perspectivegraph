import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BottomBar, TopBar } from "./Navigation";

// Two bars carry the same sections: tabs across the top on a desktop, a tab bar at the
// bottom on a phone. CSS decides which one shows, so both are always in the DOM here -
// which is exactly why each is checked on its own.

describe("TopBar", () => {
  it("marks the current section and counts the open routes", () => {
    render(<TopBar view="paths" onNavigate={() => {}} pathCount={14} live analyzedAt={null} />);
    const nav = screen.getByRole("navigation", { name: "Sections" });
    const current = within(nav).getByRole("button", { current: "page" });
    expect(current).toHaveTextContent("Attack paths");
    expect(current).toHaveTextContent("14");
    // Below lg the tab shows a short label; its name stays the full one, with the count.
    expect(current).toHaveAccessibleName("Attack paths, 14");
    expect(within(nav).getByRole("button", { name: "Today" })).not.toHaveAttribute("aria-current");
  });

  it("navigates when a tab is chosen", () => {
    const onNavigate = vi.fn();
    render(<TopBar view="today" onNavigate={onNavigate} pathCount={0} live />);
    fireEvent.click(within(screen.getByRole("navigation", { name: "Sections" })).getByRole("button", { name: "Accuracy" }));
    expect(onNavigate).toHaveBeenCalledWith("accuracy");
  });

  it("offers the assistant only when the backend has AI configured", () => {
    const { rerender } = render(<TopBar view="today" onNavigate={() => {}} pathCount={0} live />);
    expect(screen.queryByRole("button", { name: "AI assistant" })).not.toBeInTheDocument();
    rerender(<TopBar view="today" onNavigate={() => {}} pathCount={0} live aiEnabled />);
    expect(screen.getByRole("button", { name: "AI assistant" })).toBeInTheDocument();
  });

  it("says when the backend cannot be reached", () => {
    render(<TopBar view="today" onNavigate={() => {}} pathCount={0} live={false} />);
    expect(screen.getByRole("status")).toHaveTextContent("backend unreachable");
  });

  // A screen reader speaks each change of a status: with the age of the data in it, that was
  // every five seconds.
  it("does not announce the time that passes", () => {
    const at = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString();
    const bar = (seconds: number) => <TopBar view="today" onNavigate={() => {}} pathCount={0} live analyzedAt={at(seconds)} />;
    const { rerender } = render(bar(10));
    const said = screen.getByRole("status").textContent;
    expect(document.body.textContent).toMatch(/1\ds ago/);
    rerender(bar(40));
    expect(document.body.textContent).toMatch(/4\ds ago/);
    expect(screen.getByRole("status").textContent).toBe(said);
  });

  // The dot stayed green, and below 1280 pixels nothing said how old the board was.
  it("shows the age of the data at every width when the next analysis is overdue", () => {
    const at = new Date(Date.now() - 5 * 3_600_000).toISOString();
    const { rerender } = render(<TopBar view="today" onNavigate={() => {}} pathCount={0} live analyzedAt={at} />);
    const dots = () => [...screen.getByRole("status").parentElement!.querySelectorAll("[class*=bg-]")].map((e) => /bg-(\w+)-/.exec(e.className)?.[1]);
    expect(screen.getByText("analyzed 5h ago")).toHaveClass("hidden", "xl:inline");
    expect(dots()).toEqual(["emerald", "emerald"]);

    rerender(<TopBar view="today" onNavigate={() => {}} pathCount={0} live analyzedAt={at} stale />);
    expect(screen.getByText("analyzed 5h ago")).toHaveClass("xl:hidden");
    expect(screen.getByText("analyzed 5h ago · the next analysis is overdue")).toHaveClass("hidden", "xl:inline");
    expect(dots()).toEqual(["amber"]);
    expect(screen.getByRole("status")).toHaveTextContent(/^the next analysis is overdue$/);
  });

  it("gives no age before the first analysis", () => {
    render(<TopBar view="today" onNavigate={() => {}} pathCount={0} live analyzedAt="0001-01-01T00:00:00Z" />);
    expect(screen.getByRole("status").parentElement).toHaveAttribute("title", "live");
  });

  it("offers search only when the engine has it", () => {
    const { rerender } = render(<TopBar view="today" onNavigate={() => {}} pathCount={0} live />);
    expect(screen.queryByRole("button", { name: "Search assets" })).not.toBeInTheDocument();
    rerender(<TopBar view="today" onNavigate={() => {}} pathCount={0} live onOpenSearch={() => {}} />);
    expect(screen.getByRole("button", { name: "Search assets" })).toBeInTheDocument();
  });
});

describe("BottomBar", () => {
  it("carries the same sections, with the current one marked", () => {
    const onNavigate = vi.fn();
    render(<BottomBar view="today" onNavigate={onNavigate} pathCount={14} aiEnabled />);
    const nav = screen.getByRole("navigation", { name: "Sections" });
    expect(within(nav).getByRole("button", { current: "page" })).toHaveTextContent("Today");
    expect(within(nav).getAllByRole("button").map((b) => b.textContent)).toEqual(["Today", "Paths14", "Accuracy", "Assistant"]);
    fireEvent.click(within(nav).getByRole("button", { name: /Paths/ }));
    expect(onNavigate).toHaveBeenCalledWith("paths");
  });
});

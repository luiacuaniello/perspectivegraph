import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import LoginGate from "./components/LoginGate";
import {
  fetchAuthConfig,
  fetchDashboard,
  fetchHistory,
  fetchMe,
  fetchStatus,
  type AuthConfig,
  type Dashboard,
  type Status,
} from "./api/client";

// What opens over the page: search and shortcuts, from the keyboard, and the export menu.
vi.mock("./api/client", async (original) => ({
  ...(await original<typeof import("./api/client")>()),
  fetchAuthConfig: vi.fn(),
  fetchDashboard: vi.fn(),
  fetchHistory: vi.fn(),
  fetchMe: vi.fn(),
  fetchStatus: vi.fn(),
}));

beforeEach(async () => {
  const kept = new Map<string, string>();
  vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v) });
  vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
  vi.mocked(fetchStatus).mockResolvedValue({ fingerprint: "g1" } as Status);
  vi.mocked(fetchHistory).mockRejectedValue(new Error("not under test"));
  vi.mocked(fetchDashboard).mockResolvedValue({ posture: { nodes: 9 }, applications: [], attackPaths: [], searchEnabled: true } as unknown as Dashboard);
  window.location.hash = "#paths";
  await act(async () => void render(<App />));
});
afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = "";
});

it("gives the search window a name and the focus, and hands the focus back", () => {
  const before = screen.getByRole("button", { name: "keyboard shortcuts" });
  before.focus();
  fireEvent.keyDown(before, { key: "k", metaKey: true });
  expect(screen.getByRole("dialog", { name: "Search assets and findings" })).toHaveAttribute("aria-modal", "true");
  const field = screen.getByRole("textbox", { name: "Search assets and findings" });
  expect(field).toHaveFocus();
  fireEvent.keyDown(field, { key: "Tab" });
  expect(field).toHaveFocus(); // not on the page behind
  fireEvent.keyDown(field, { key: "Escape" });
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(before).toHaveFocus();
});

it("opens the shortcuts from the page when their key is switched off", () => {
  expect(document.body.textContent).toContain("Press ? for keyboard shortcuts");
  fireEvent.keyDown(document.body, { key: "?" });
  fireEvent.click(screen.getByRole("checkbox", { name: /^Use the keys/ }));
  fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
  expect(document.body.textContent).not.toContain("Press ?");
  fireEvent.keyDown(document.body, { key: "?" });
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "keyboard shortcuts" }));
  expect(screen.getByRole("checkbox", { name: /^Use the keys/ })).not.toBeChecked();
});

// The engine serves the playground when the API asks nobody for a credential. A read-only
// instance asks for none either, and answers the same address with an error.
it.each([
  ["on an open API", { authRequired: false, mode: "none" }, true],
  ["not on a read-only instance", { authRequired: false, mode: "token", anonymousRole: "viewer" }, false],
])("offers the GraphQL playground where there is one: %s", async (_, config, offered) => {
  cleanup();
  vi.mocked(fetchAuthConfig).mockResolvedValue(config as AuthConfig);
  vi.mocked(fetchMe).mockResolvedValue(null);
  await act(
    async () =>
      void render(
        <LoginGate>
          <App />
        </LoginGate>,
      ),
  );
  fireEvent.click(screen.getByRole("button", { name: "Export" }));
  expect(!!screen.queryByRole("menuitem", { name: /GraphQL playground/ })).toBe(offered);
});

import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ShortcutsDialog from "./ShortcutsDialog";
import { isTypingTarget, plainKey } from "../keyboard";

beforeEach(() => {
  const kept = new Map<string, string>();
  vi.stubGlobal("localStorage", { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => void kept.set(k, v) });
});
afterEach(() => vi.unstubAllGlobals());

describe("ShortcutsDialog", () => {
  it("takes the focus, closes on Esc and on ?, and gives the focus back", () => {
    const before = document.createElement("button");
    document.body.append(before);
    before.focus();

    const close = vi.fn();
    const { unmount } = render(<ShortcutsDialog onClose={close} />);
    const dialog = screen.getByRole("dialog", { name: "Keyboard shortcuts" });
    expect(dialog).toHaveFocus();

    fireEvent.keyDown(dialog, { key: "Escape" });
    fireEvent.keyDown(dialog, { key: "?" });
    expect(close).toHaveBeenCalledTimes(2);

    unmount();
    expect(before).toHaveFocus();
    before.remove();
  });

  it("lists the route list's keys", () => {
    render(<ShortcutsDialog onClose={() => {}} />);
    for (const key of ["j", "k", "t", "a", "Enter"]) {
      expect(screen.getByText(key, { selector: "kbd" })).toBeInTheDocument();
    }
  });
});

const press = (target: EventTarget, init: KeyboardEventInit = {}) => {
  let seen: KeyboardEvent | null = null;
  const listen = (e: Event) => (seen = e as KeyboardEvent);
  window.addEventListener("keydown", listen);
  target.dispatchEvent(new KeyboardEvent("keydown", { key: "j", bubbles: true, ...init }));
  window.removeEventListener("keydown", listen);
  return seen!;
};

describe("the switch for the single keys", () => {
  it("is on, and kept in the browser when it is not", () => {
    const { unmount } = render(<ShortcutsDialog onClose={() => {}} />);
    const box = screen.getByRole("checkbox", { name: /^Use the keys j, k, t, a and \?/ });
    expect(box).toBeChecked();
    expect(plainKey(press(document.body))).toBe(true);

    fireEvent.click(box);
    expect(plainKey(press(document.body))).toBe(false);
    unmount();
    render(<ShortcutsDialog onClose={() => {}} />);
    expect(screen.getByRole("checkbox")).not.toBeChecked();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(plainKey(press(document.body))).toBe(true);
  });

  it("is reached with Tab, which stays in the window", () => {
    render(<ShortcutsDialog onClose={() => {}} />);
    const close = screen.getByRole("button", { name: "Close the keyboard shortcuts" });
    const tab = (shiftKey = false) => fireEvent.keyDown(document.activeElement!, { key: "Tab", shiftKey });
    tab();
    expect(close).toHaveFocus();
    tab();
    expect(screen.getByRole("checkbox")).toHaveFocus();
    tab();
    expect(close).toHaveFocus();
    tab(true);
    expect(screen.getByRole("checkbox")).toHaveFocus();
  });
});

describe("plainKey", () => {
  it("takes a bare key on the page and nothing typed into a field", () => {
    const field = document.createElement("textarea");
    const editable = document.createElement("div");
    editable.setAttribute("contenteditable", "true");
    const inDialog = document.createElement("button");
    const dialog = document.createElement("div");
    dialog.setAttribute("role", "dialog");
    dialog.append(inDialog);
    document.body.append(field, editable, dialog);

    expect(plainKey(press(document.body))).toBe(true);
    expect(plainKey(press(document.body, { metaKey: true }))).toBe(false);
    expect(plainKey(press(document.body, { altKey: true }))).toBe(false);
    expect(plainKey(press(field))).toBe(false);
    expect(plainKey(press(editable))).toBe(false);
    expect(plainKey(press(inDialog))).toBe(false);
    expect(isTypingTarget(document.createElement("button"))).toBe(false);

    field.remove();
    editable.remove();
    dialog.remove();
  });
});

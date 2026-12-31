import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { searchAssets, type SearchHit } from "../api/client";
import SearchView from "./SearchView";

vi.mock("../api/client", async (original) => ({
  ...(await original<typeof import("../api/client")>()),
  searchAssets: vi.fn(),
}));

describe("SearchView", () => {
  it("shows a clear disabled state (not a false 'no results') when search is off", () => {
    render(<SearchView enabled={false} />);
    expect(screen.getByText(/Full-text search is off/i)).toBeInTheDocument();
    // It must NOT render the query input in the disabled state.
    expect(screen.queryByPlaceholderText(/Search assets/i)).toBeNull();
  });

  it("renders the search box when enabled", () => {
    render(<SearchView enabled={true} />);
    expect(screen.getByPlaceholderText(/Search assets/i)).toBeInTheDocument();
  });
});

describe("SearchView's answers", () => {
  // The answers come when the test lets them, by the words they are for.
  let answer: Record<string, (hits: SearchHit[]) => void>;
  const hit = (name: string): SearchHit => ({ id: name, label: "Library", name, score: 1 });

  beforeEach(() => {
    vi.useFakeTimers();
    answer = {};
    vi.mocked(searchAssets).mockImplementation((words) => new Promise((resolve) => (answer[words] = resolve)));
  });
  afterEach(() => vi.useRealTimers());

  // Typed, and the wait before the question is over.
  const type = (words: string) =>
    act(() => {
      fireEvent.change(screen.getByRole("textbox"), { target: { value: words } });
      vi.advanceTimersByTime(1000);
    });

  it("drops the answer to earlier words that comes last", async () => {
    render(<SearchView />);
    type("log");
    type("log4j");
    await act(async () => answer["log4j"]([hit("log4j-core")]));
    await act(async () => answer["log"]([hit("syslog")]));
    expect(screen.getByText("log4j-core")).toBeInTheDocument();
    expect(screen.queryByText("syslog")).not.toBeInTheDocument();
  });

  it("says that nothing was found for the words it asked with, and gives no advice on installing", async () => {
    render(<SearchView />);
    type("log4j");
    await act(async () => answer["log4j"]([]));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "payments" } });
    expect(screen.getByText(/No results for/)).toHaveTextContent("No results for “log4j”.");
    expect(document.body).not.toHaveTextContent("OpenSearch");
  });

  it("says that there may be more when the list is full", async () => {
    render(<SearchView />);
    type("log4j");
    await act(async () => answer["log4j"](Array.from({ length: 25 }, (_, i) => hit(`log4j-${i}`))));
    expect(screen.getByText(/The 25 best matches. There may be more/)).toBeInTheDocument();
    type("log4j-core");
    await act(async () => answer["log4j-core"]([hit("log4j-core")]));
    expect(screen.queryByText(/There may be more/)).not.toBeInTheDocument();
  });
});

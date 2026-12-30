import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as client from "../api/client";
import ExportMenu from "./ExportMenu";

describe("ExportMenu", () => {
  afterEach(() => vi.restoreAllMocks());

  it("keeps the downloads behind one control, each saying who it is for", () => {
    render(<ExportMenu canExport showPlayground />);
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    const items = screen.getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual([
      "OSCAL assessment resultsFor GRC and auditors · JSON",
      "SIEM enrichmentPer-asset risk for Splunk, Elastic, Sentinel · NDJSON",
      "GraphQL playground ↗Query the API directly",
    ]);
  });

  it("says that the files do not follow the Scope menu beside it", () => {
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    expect(screen.getByRole("menu")).toHaveTextContent("Both files have every path you can see, whatever Scope is chosen.");
  });

  it("saves the one that is chosen, then closes", async () => {
    const download = vi.spyOn(client, "downloadExport").mockResolvedValue();
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /SIEM/ }));
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());
    expect(download.mock.calls).toEqual([["ndjson"]]);
  });

  it("stays open to say why an export was not saved, until it is tried again", async () => {
    vi.spyOn(client, "downloadExport").mockRejectedValue(new TypeError("Failed to fetch"));
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /OSCAL/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not saved: backend unreachable: Failed to fetch");
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("gives the engine's reason when there is nothing to export yet", async () => {
    const why = 'nothing has been analysed yet for tenant "default"';
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: why, code: "not_analysed" }), { status: 503 })));
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /OSCAL/ }));
    expect((await screen.findByRole("alert")).textContent).toBe(`Not saved: ${why}`);
    vi.unstubAllGlobals();
  });

  it("prepares one file at a time, and says that it does", async () => {
    let arrive = () => {};
    const download = vi.spyOn(client, "downloadExport").mockReturnValue(new Promise((resolve) => (arrive = resolve)));
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /OSCAL/ }));
    expect(screen.getByRole("status")).toHaveTextContent("Preparing the file");
    fireEvent.click(screen.getByRole("menuitem", { name: /OSCAL/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: /SIEM/ }));
    expect(download).toHaveBeenCalledTimes(1);

    arrive();
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("menuitem", { name: /SIEM/ }));
    expect(download).toHaveBeenCalledTimes(2);
  });

  it("comes back to say that an export failed after the menu was closed", async () => {
    let fail: (e: Error) => void = () => {};
    vi.spyOn(client, "downloadExport").mockReturnValue(new Promise((_, reject) => (fail = reject)));
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /OSCAL/ }));
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    fail(new TypeError("Failed to fetch"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not saved: backend unreachable: Failed to fetch");
    expect(screen.getByRole("menuitem", { name: /OSCAL/ })).toBeEnabled();
  });

  it("closes on Escape", () => {
    render(<ExportMenu canExport showPlayground={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  });

  it("offers the playground alone before there is anything to export", () => {
    render(<ExportMenu canExport={false} showPlayground />);
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    expect(screen.getAllByRole("menuitem")).toHaveLength(1);
  });

  it("renders nothing when it would be empty", () => {
    // The playground is hidden on an authenticated API (GraphiQL cannot carry a token).
    const { container } = render(<ExportMenu canExport={false} showPlayground={false} />);
    expect(container).toBeEmptyDOMElement();
  });
});

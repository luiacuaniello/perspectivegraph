import { render } from "@testing-library/react";
import cytoscape, { type ElementDefinition } from "cytoscape";
import { expect, it, vi } from "vitest";
import GraphCanvas from "./GraphCanvas";
import { asset } from "../test/asset";

// jsdom has no canvas to draw on. What cytoscape is given is what the reader sees.
vi.mock("cytoscape", () => {
  const cy: unknown = new Proxy(() => cy, { get: (_, key) => (key === "length" ? 0 : cy) });
  return { default: vi.fn(() => cy) };
});

it("reads a hop as the kill chain beside it does", () => {
  const nodes = [asset({ id: "lib", label: "Library", name: "log4j" }), asset({ id: "cve", label: "CVE", name: "CVE-2026-0001" }), asset({ id: "role", label: "IAM_Role", name: "admin" })];
  const edges = [
    { from: "lib", to: "cve", type: "AFFECTS", probability: 0.003 },
    { from: "cve", to: "role", type: "EXPLOITS", probability: 0.8 },
  ];
  render(<GraphCanvas nodes={nodes} edges={edges} highlightNodes={new Set()} highlightEdges={new Set()} />);
  const [{ elements }] = vi.mocked(cytoscape).mock.calls[0] as unknown as [{ elements: ElementDefinition[] }];
  expect(elements.filter((e) => e.data.source).map((e) => e.data.label)).toEqual(["is vulnerable to under 1%", "exploited, gives access to 80%"]);
});

import cytoscape from "cytoscape";
import { describe, expect, it } from "vitest";
import type { Node } from "../api/client";
import { edgeKey, MARK, MARK_RULES, marksOf } from "./graphMarks";

const node = (over: Partial<Node>): Node => ({ id: "n", label: "Container", name: "n", internetExposed: false, crownJewel: false, runtimeAlert: false, ...over });

// The library without a canvas: it still works out what each asset looks like.
const drawn = (over: Partial<Node>) => {
  const cy = cytoscape({ headless: true, styleEnabled: true, style: MARK_RULES, elements: [{ data: { id: "n" }, classes: marksOf(node(over)) }] });
  const style = (name: string) => cy.$id("n").style(name) as string;
  return { border: style("border-color"), line: style("border-style"), ring: parseFloat(style("outline-width")), ringColour: style("outline-color") };
};
const rgb = (hex: string) => `rgb(${[1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(",")})`;

describe("the marks on the map", () => {
  it("shows an alert on an asset that is an entry or a sensitive asset too", () => {
    for (const [over, border] of [[{ internetExposed: true }, MARK.entry], [{ crownJewel: true }, MARK.jewel]] as const) {
      expect(drawn({ ...over, runtimeAlert: true })).toMatchObject({ border: rgb(border), ring: 2.4, ringColour: rgb(MARK.runtime) });
      expect(drawn(over)).toMatchObject({ border: rgb(border), ring: 0 });
    }
  });

  it("does not show a known-exploited weakness as an alert", () => {
    expect(drawn({ kev: true })).toMatchObject({ border: rgb(MARK.kev), line: "double", ring: 0 });
    expect(new Set(Object.values(MARK)).size).toBe(4);
  });

  it("tells two edges between the same assets apart", () => {
    expect(edgeKey("a", "b", "ASSUMES")).not.toBe(edgeKey("a", "b", "HAS_PERMISSION"));
  });
});

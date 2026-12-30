// The type only: the library is large, and is loaded with the map alone.
import type { StylesheetJson } from "cytoscape";
import type { Node } from "../api/client";

// What the map marks on an asset, each in a way of its own, so that no mark hides another: the
// colour of the border says where an attack starts and what it aims at, a second ring around it
// says that an alert fired there, and a double border says that a weakness is known to be
// exploited. One border colour for all four hid the alert under the entry it fired on.
export const MARK = { entry: "#35c5e8", jewel: "#e3a33a", runtime: "#e2685f", kev: "#c8d4e0" };

export const marksOf = (n: Node) =>
  [n.kev && "kev", n.internetExposed && "seed", n.crownJewel && "jewel", n.runtimeAlert && "runtime"].filter(Boolean).join(" ");

// Cytoscape applies a later rule over an earlier one, so of the two border colours the jewel's
// wins: that is the fact that decides what you do about an asset that is both.
export const MARK_RULES: StylesheetJson = [
  {
    // An alert fired here. The product's one red, same as the flag in the lists - so "this is
    // live" looks identical wherever you meet it.
    selector: "node.runtime",
    style: { "background-color": "#2a1c1c", "outline-color": MARK.runtime, "outline-width": 2.4, "outline-offset": 3 },
  },
  {
    // Known exploited in the wild. Not live, so it is not red.
    selector: "node.kev",
    style: { "border-color": MARK.kev, "border-style": "double", "border-width": 4 },
  },
  {
    // Where an attack starts: internet-exposed.
    selector: "node.seed",
    style: { "border-color": MARK.entry, "border-width": 2.4, "background-color": "#12303c" },
  },
  {
    // Where it aims. The heaviest ring on the canvas: the jewel is the only node whose
    // loss is the thing being prevented.
    selector: "node.jewel",
    style: {
      "border-color": MARK.jewel,
      "border-width": 2.6,
      "background-color": "#2b2213",
      // The jewel is the only node whose label is coloured: it names the thing whose
      // loss is what all of this exists to prevent.
      color: "#e3c48a",
    },
  },
];

// edgeKey is an edge of the map. Two assets can have several, of different types: with the ends
// alone in the key only the first was drawn, and lit up for the other.
export const edgeKey = (from: string, to: string, type: string) => `${from}->${to} ${type}`;

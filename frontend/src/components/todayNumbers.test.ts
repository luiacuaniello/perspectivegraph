import { describe, expect, it } from "vitest";
import { planSays, riskBandNote, shareRound } from "./todayNumbers";
import type { Fix, RiskSimulation } from "../api/client";

describe("shareRound", () => {
  it("makes the parts add up to the whole the page prints", () => {
    // Rounded one by one these read 31 + 20 + 11 = 62 beside a total of 61.
    const parts = shareRound([0.307, 0.197, 0.106]);
    expect(parts.reduce((a, v) => a + v, 0)).toBe(61);
    expect(parts).toEqual([31, 20, 10]);
  });

  it("leaves shares that already add up alone", () => {
    expect(shareRound([0.3, 0.2, 0.1])).toEqual([30, 20, 10]);
    expect(shareRound([])).toEqual([]);
  });
});

describe("planSays", () => {
  const plan = (...openAfter: (number | null | undefined)[]) => openAfter.map((n) => ({ pathCount: 2, openAfter: n })) as Fix[];

  it("says what is left open, by the engine's own count", () => {
    expect(planSays(plan(7, 5, 4), { open: 9 })).toBe("The 3 changes below leave 4 of your 9 open routes.");
    expect(planSays(plan(8), { open: 9 })).toBe("The change below leaves 8 of your 9 open routes.");
    expect(planSays(plan(3, 0), { open: 9 })).toBe("The 2 changes below close all 9 of your open routes.");
    expect(planSays(plan(0), { open: 1 })).toBe("The change below closes your only open route.");
  });

  // Every route that a change closes can have another behind it.
  it("says so when the routes only change places", () => {
    expect(planSays(plan(1), { open: 1 })).toMatch(/^The change below leaves as many routes open as there are now/);
    expect(planSays(plan(9, 10), { open: 9 })).toMatch(/^The 2 changes below leave as many routes open as there are now/);
  });

  it("does not promise that a route closes when nobody counted", () => {
    expect(planSays(plan(7, 5, null), { open: 9 })).toBe("The 3 changes below are on 6 of your 9 open routes.");
    expect(planSays(plan(undefined), { open: 1 })).toBe("The change below is on your only open route.");
  });

  // The plan of one application stood over the routes of the whole environment: "2 of your 8".
  it("sets the changes for one application against its own routes", () => {
    expect(planSays(plan(undefined), { app: "acme/pay", open: 4 })).toBe("The change below is on 2 of the 4 open routes through acme/pay.");
    expect(planSays(plan(undefined), { app: "acme/pay", open: 1 })).toBe("The change below is on the only open route through acme/pay.");
    expect(planSays(plan(undefined), { app: "acme/pay", open: 100, more: true })).toMatch(/ 2 of the 100 or more open routes through acme\/pay\.$/);
  });
});

describe("riskBandNote", () => {
  const risk = (over: Partial<RiskSimulation>) => ({ anyCompromiseProbability: 0.6, sensitivityLow: 0.5, sensitivityHigh: 0.7, ...over }) as RiskSimulation;

  // "between 100% and 100%" read like a bug.
  it("calls a saturated estimate saturated instead of printing a band with no width", () => {
    const note = riskBandNote(risk({ anyCompromiseProbability: 1, sensitivityLow: 1, sensitivityHigh: 1 }));
    expect(note).toMatch(/saturated at 100%/);
    expect(note).not.toMatch(/between/);
  });

  // The simulation of a limited reader's part has no band: "between 0% and 0%" would be one.
  it("speaks of no band where there is none", () => {
    expect(riskBandNote(risk({ sensitivityLow: null, sensitivityHigh: null }))).toBe("The chance that at least one sensitive asset falls is 60%.");
  });

  // It stands beside "Worst reachable: ... at under 1%".
  it("gives an open route a chance, however small", () => {
    const note = riskBandNote(risk({ anyCompromiseProbability: 0, sensitivityLow: 0, sensitivityHigh: 0.004 }));
    expect(note).toMatch(/falls is under 1%; .* between 0% and under 1%\./);
  });

  // Ten guesses also add up to nearly 100%, whatever each of them is.
  it("says whether the band is narrow or wide, and takes a narrow one for no proof", () => {
    const narrow = riskBandNote(risk({ sensitivityLow: 0.59, sensitivityHigh: 0.61 }));
    expect(narrow).toMatch(/narrow.*with good evidence, and also when many routes add up/);
    expect(narrow).not.toMatch(/rather than guesses/);
    expect(riskBandNote(risk({}))).toMatch(/between 50% and 70%.*wide/);
  });
});

import { afterEach, expect, it, vi } from "vitest";
import * as client from "./client";
import { refusals } from "../test/schema";

const NOW = "../docs/api/schema.graphql";
// The last release. A dashboard is rolled out beside its engine, and until that is done it can
// reach one that is still this old. With the next release its schema takes the place of this one.
const BEFORE = "src/test/schema-1.44.1.graphql";

afterEach(() => vi.unstubAllGlobals());

// Every question that the dashboard puts to /graphql.
const QUESTIONS: Record<string, () => Promise<unknown>> = {
  dashboard: () => client.fetchDashboard("acme/pay"),
  path: () => client.fetchPath("ap-1"),
  graph: () => client.fetchGraph("acme/pay", ["n-1"]),
  otherRoutes: () => client.fetchOtherRoutes("n-1"),
  openAfter: () => client.fetchOpenAfter([{ title: "a", kind: "terraform", filename: "a.tf", rationale: "", content: "", pathCount: 1, riskCovered: 1, coveragePct: 1 } as never]),
  labRuns: () => client.fetchLabRuns(),
  status: () => client.fetchStatus(),
  verdict: () => client.fetchVerdict("acme/pay", "abc1234"),
  engine: () => client.fetchEngine(),
  history: () => client.fetchHistory(),
  search: () => client.searchAssets("db"),
  verifyFix: () => client.verifyFix("a", "acme/pay"),
  whatIf: () => client.runWhatIf([{ from: "a", to: "b", type: "EXPOSES" } as never]),
};

// An engine with that schema: it refuses a query for one name it does not know, and tells it.
const engine = (schema: string) => {
  const answers: string[][] = [];
  vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
    const no = refusals(schema, JSON.parse(String(init.body)).query);
    answers.push(no);
    return new Response(JSON.stringify(no.length ? { errors: no.map((message) => ({ message })) } : { data: {} }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
  return answers;
};

it.each(Object.keys(QUESTIONS))("%s is a question that this engine answers", async (name) => {
  const answers = engine(NOW);
  await QUESTIONS[name]().catch(() => undefined); // the answer is empty here: only the question counts
  expect(answers.flat()).toEqual([]);
  expect(answers.length).toBeGreaterThan(0);
});

// The count after a fix is asked apart, and the page goes without it where the engine refuses.
it.each(Object.keys(QUESTIONS).filter((name) => name !== "openAfter"))("%s reaches an engine of the last release in words that it knows", async (name) => {
  const answers = engine(BEFORE);
  await QUESTIONS[name]().catch(() => undefined);
  expect(answers.pop()).toEqual([]);
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  aiExplain,
  aiQuery,
  aiSummary,
  ApiError,
  authToken,
  clearAuthToken,
  createSuppression,
  downloadExport,
  fetchDashboard,
  fetchGraph,
  fetchMe,
  fetchOtherRoutes,
  fetchPath,
  fetchOpenAfter,
  fetchStatus,
  fetchTickets,
  fetchValidations,
  fetchVerdict,
  hasRuntimeToken,
  humanDuration,
  onTurnedAway,
  setAuthToken,
  signOut,
  statusFingerprint,
  trouble,
  type Fix,
} from "./client";

// client.ts is the contract layer between the dashboard and the API. Its pure
// helpers are small but load-bearing: humanDuration renders the "how long has
// this path been open" figure a responder triages on, and the token helpers
// decide whether the UI believes the user is signed in.

describe("humanDuration", () => {
  it("renders sub-minute spans in seconds", () => {
    expect(humanDuration(0)).toBe("0s");
    expect(humanDuration(45)).toBe("45s");
    expect(humanDuration(59.4)).toBe("59s");
  });

  it("switches to minutes at a minute and to hours at an hour", () => {
    expect(humanDuration(60)).toBe("1m");
    expect(humanDuration(3599)).toBe("60m");
    expect(humanDuration(3600)).toBe("1h");
  });

  it("keeps hours readable up to two days, then switches to days", () => {
    // 48h is the boundary: below it hours stay more legible than "2.0d".
    expect(humanDuration(47 * 3600)).toBe("47h");
    expect(humanDuration(48 * 3600)).toBe("2.0d");
  });

  it("drops the decimal once a span passes ten days", () => {
    // "4.2d" is useful precision; "37.4d" is false precision for a stale path.
    expect(humanDuration(4.2 * 86400)).toBe("4.2d");
    expect(humanDuration(37 * 86400)).toBe("37d");
  });
});

describe("auth token handling", () => {
  beforeEach(() => {
    clearAuthToken();
  });

  it("round-trips a runtime token and reports it as runtime-acquired", () => {
    expect(hasRuntimeToken()).toBe(false);
    setAuthToken("tok-123");
    expect(authToken()).toBe("tok-123");
    // Drives whether the UI offers a "sign out" control at all.
    expect(hasRuntimeToken()).toBe(true);
  });

  it("clearing a token signs the user out", () => {
    setAuthToken("tok-123");
    clearAuthToken();
    expect(hasRuntimeToken()).toBe(false);
    // authToken may still fall back to a build-time token, but the runtime
    // session is gone - that distinction is what hasRuntimeToken exists for.
    expect(authToken()).toBeUndefined();
  });
});

// An export was a plain link, and a link carries no credential: on an instance with sign-in
// the file it saved was the refusal.
describe("downloadExport", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    clearAuthToken();
  });

  it("asks with this tab's credential and saves the answer under a name", async () => {
    setAuthToken("tok-123");
    const fetch = vi.fn().mockImplementation(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
    const saved: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(`${this.href} as ${this.download}`);
    });

    await downloadExport("oscal");
    await downloadExport("ndjson");
    expect(fetch.mock.calls.map((c) => c[0])).toEqual(["/export/oscal", "/export/ndjson"]);
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe("Bearer tok-123");
    expect(saved).toEqual(["blob:x as perspectivegraph-oscal.json", "blob:x as perspectivegraph-enrichment.ndjson"]);
  });

  it("saves nothing when the API says no", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response('{"errors":[{"message":"no"}]}', { status: 401 })));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click");
    await expect(downloadExport("oscal")).rejects.toThrow("no");
    expect(click).not.toHaveBeenCalled();
  });
});

// What ends a session, and what does not. An expired token that stayed was asked with every
// few seconds, until the engine locked the address out; a session dropped over an outage
// signs people out of a service that was about to come back.
describe("a refused request", () => {
  const refusal = (status: number, code?: string, message = "said no") =>
    vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ errors: [{ message, ...(code && { extensions: { code } }) }] }), { status }),
    );
  let told: ApiError[];
  let stop: () => void;

  beforeEach(() => {
    told = [];
    stop = onTurnedAway((why) => told.push(why));
    setAuthToken("tok-123");
  });
  afterEach(() => {
    stop();
    clearAuthToken();
    vi.unstubAllGlobals();
  });

  it.each([
    [401, "expired_credential"],
    [401, "invalid_credential"],
    [401, undefined], // an engine older than the codes
    [403, "insufficient_role"],
    [403, "no_tenant"],
  ])("ends the session on a %i %s, once, whichever request meets it", async (status, code) => {
    vi.stubGlobal("fetch", refusal(status, code));
    await Promise.allSettled([fetchStatus(), fetchMe(), createSuppression({ pathId: "p", reason: "false-positive", owner: "o" })]);
    expect(hasRuntimeToken()).toBe(false);
    expect(told.map((why) => [why.status, why.code])).toEqual([[status, code]]);
  });

  it.each([
    [429, "locked"],
    [503, "unverified_credential"],
    [502, undefined],
    [500, undefined],
  ])("keeps the session on a %i %s", async (status, code) => {
    vi.stubGlobal("fetch", refusal(status, code));
    await expect(fetchStatus()).rejects.toBeInstanceOf(ApiError);
    expect(authToken()).toBe("tok-123");
    expect(told).toEqual([]);
  });

  it("keeps the session when it is the action that is refused, not the person", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response('{"error":"admin role required to suppress paths"}', { status: 403 })));
    await expect(createSuppression({ pathId: "p", reason: "false-positive", owner: "o" })).rejects.toThrow("admin role required");
    expect(authToken()).toBe("tok-123");
    expect(told).toEqual([]);
  });

  // An authenticating proxy whose own session ended answers in HTML, or in JSON of its own;
  // the token is as good as it was.
  it.each(["<html>401 Authorization Required</html>", "{}", '{"message":"Unauthorized"}', '{"errors":[]}'])("keeps the session when something in front of the API says 401 with %s", async (body) => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => new Response(body, { status: 401 })));
    await expect(fetchStatus()).rejects.toMatchObject({ status: 401 });
    expect(authToken()).toBe("tok-123");
    expect(told).toEqual([]);
  });

  it("does not end a new session over the answer to the old one", async () => {
    let answer: (r: Response) => void = () => {};
    vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>((resolve) => (answer = resolve))));
    const late = fetchStatus();
    setAuthToken("the-new-one");
    answer(new Response('{"errors":[{"message":"unauthorized"}]}', { status: 401 }));
    await expect(late).rejects.toBeInstanceOf(ApiError);
    expect(authToken()).toBe("the-new-one");
    expect(told).toEqual([]);
  });

  it("leaves a token built into the bundle alone: it would come straight back", async () => {
    clearAuthToken();
    vi.stubEnv("VITE_API_TOKEN", "built-in");
    vi.resetModules();
    const built = await import("./client");
    const tell = vi.fn();
    const stopBuilt = built.onTurnedAway(tell);
    vi.stubGlobal("fetch", refusal(401, "invalid_credential"));
    await expect(built.fetchStatus()).rejects.toThrow("said no");
    expect(built.authToken()).toBe("built-in");
    expect(tell).not.toHaveBeenCalled();
    stopBuilt();
    vi.unstubAllEnvs();
  });

  it("calls the backend unreachable only when it did not answer", () => {
    expect(trouble(new TypeError("Failed to fetch"))).toBe("backend unreachable: Failed to fetch");
    expect(trouble(new ApiError("GraphQL HTTP 502", 502))).toBe("backend unreachable: GraphQL HTTP 502");
    expect(trouble(new ApiError("too many failed attempts", 429, "locked"))).toBe("too many failed attempts");
    expect(trouble(new ApiError("the keys could not be fetched", 503, "unverified_credential"))).toBe("the keys could not be fetched");
    expect(trouble(new ApiError("unknown field", 200))).toBe("unknown field");
  });
});

// Signing out here alone is not enough with SSO: the provider would sign the same person in
// again without asking.
describe("signOut", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each([
    ["https://idp.example/logout?x=1", "https://idp.example/logout?x=1&"],
    ["/realms/pg/logout", "https://dash.example/realms/pg/logout?"], // behind the dashboard's own address
  ])("goes on to the provider's %s", async (logoutUrl, address) => {
    setAuthToken("tok-123");
    const location = { origin: "https://dash.example", pathname: "/", href: "", reload: vi.fn() };
    vi.stubGlobal("location", location);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ oidc: { clientId: "pg", logoutUrl } }))));
    await signOut();
    expect(location.href).toBe(`${address}client_id=pg&post_logout_redirect_uri=${encodeURIComponent("https://dash.example/")}`);
    expect(location.reload).not.toHaveBeenCalled();
    expect(hasRuntimeToken()).toBe(false);
  });
});

// fetchMe's null means this backend cannot say, so the page keeps its best guess: it is not
// an answer about the credential, which arrives through onTurnedAway.
describe("fetchMe", () => {
  const answer = (status: number, body: string, contentType = "application/json") =>
    vi.fn().mockResolvedValue(new Response(body, { status, headers: { "Content-Type": contentType } }));

  beforeEach(() => clearAuthToken());
  afterEach(() => vi.unstubAllGlobals());

  it("sends this tab's credential and returns what it resolved to", async () => {
    setAuthToken("tok-123");
    const fetch = answer(200, JSON.stringify({ subject: "token:1a2b3c4d", role: "viewer", tenant: "default", anonymous: false, canWrite: false }));
    vi.stubGlobal("fetch", fetch);

    expect(await fetchMe()).toMatchObject({ role: "viewer", canWrite: false });
    expect(fetch.mock.calls[0][0]).toBe("/auth/me");
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe("Bearer tok-123");
  });

  it("answers null for a backend without the endpoint, or a proxy that serves the page", async () => {
    vi.stubGlobal("fetch", answer(404, "404 page not found", "text/plain"));
    expect(await fetchMe()).toBeNull();

    vi.stubGlobal("fetch", answer(200, "<!doctype html><html></html>", "text/html"));
    expect(await fetchMe()).toBeNull();

    vi.stubGlobal("fetch", answer(401, '{"errors":[{"message":"no"}]}'));
    expect(await fetchMe()).toBeNull();
  });

  it("throws while the answer may still come, so that it is asked again", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(fetchMe()).rejects.toThrow("Failed to fetch");
    for (const status of [429, 502, 503]) {
      vi.stubGlobal("fetch", answer(status, "<html>", "text/html"));
      await expect(fetchMe()).rejects.toMatchObject({ status });
    }
  });
});

// The dashboard's graph is a route in context, and the server cuts it to that: the route
// travels as a variable (ids come from the graph, which anyone who can ingest can name),
// and nothing asks for the whole environment.
describe("fetchGraph", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks for the route's neighbourhood, with the route as a variable", async () => {
    const graph = { nodes: [{ id: "svc" }], edges: [], total: 4344 };
    const fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ data: { graph } }), { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetch);

    expect(await fetchGraph("payments-api", ["lb", 'svc") { x }'])).toEqual(graph);
    const body = JSON.parse(fetch.mock.calls[0][1].body);
    expect(body.query).toContain("graph(app: $app, around: $around)");
    expect(body.query).toContain("total");
    expect(body.variables).toEqual({ app: "payments-api", around: ["lb", 'svc") { x }'] });
  });

  it("asks an engine older than around for the whole graph, which the route view cuts itself", async () => {
    const graph = { nodes: [{ id: "svc" }, { id: "db" }], edges: [] };
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ errors: [{ message: 'Cannot query field "total" on type "Graph".' }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: { graph } }), { status: 200, headers: { "Content-Type": "application/json" } }),
      );
    vi.stubGlobal("fetch", fetch);

    expect(await fetchGraph("payments-api", ["svc"])).toEqual(graph);
    expect(fetch).toHaveBeenCalledTimes(2);
    const body = JSON.parse(fetch.mock.calls[1][1].body);
    expect(body.query).not.toContain("around");
    expect(body.query).not.toContain("total");
    expect(body.query).not.toMatch(/k8sKind|exposureBasis|place/); // nor what it was not asked without
    expect(body.variables).toEqual({ app: "payments-api" });
  });
});

describe("fetchDashboard", () => {
  afterEach(() => vi.unstubAllGlobals());
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });

  // An older engine names one thing that it does not know, and it can be any of them.
  it.each(["k8sKind", "complete", "entry", "total", "aiModel", "unlisted", "sendError", "suppressed", "closedTicket", "fixPullRequest", "unverified", "exposureBasis", "place", "entryPoints", "failing", "runtimeAlertAt"])("asks an engine too old for %s without what is new", async (name) => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json({ errors: [{ message: `Cannot query field "${name}" on type "X".` }] }))
      .mockResolvedValueOnce(json({ data: { attackPaths: [] } }));
    vi.stubGlobal("fetch", fetch);

    expect(await fetchDashboard("acme/entry")).toEqual({ attackPaths: [] });
    const [asked, again] = fetch.mock.calls.map(([, init]) => JSON.parse(init.body).query);
    expect(asked).toMatch(/remediations \{[^}]*\} complete toFill \}/);
    expect(asked).toMatch(/nodes \{[^}]* k8sKind exposureBasis place runtimeAlertAt \}/);
    expect(asked).toContain("directAccess entry\n");
    expect(asked).toContain("invariantViolations(limit: 50) { total\n");
    expect(asked).toContain("aiEnabled aiModel\n");
    expect(asked).toMatch(/validation \{[^}]* tested unlisted unlistedCounted \}/);
    expect(asked).toMatch(/ticket \{[^}]* sendError \}/);
    expect(asked).toMatch(/posture \{[^}]* nodes edges entryPoints crownJewels \}/);
    expect(again).toBe(
      asked
        .replace(" complete toFill", "")
        .replace(" k8sKind", "")
        .replace("directAccess entry", "directAccess")
        .replace("invariantViolations(limit: 50) { total", "invariantViolations {")
        .replace("aiEnabled aiModel", "aiEnabled")
        .replace(" unlisted unlistedCounted", "")
        .replace(" failing lastError", "")
        .replace(" sendError", "")
        .replace("suppressed: false, ", "")
        .replace("suppressed: true, ", "")
        .replace(/ lapsedSuppression \{[^}]*\} closedTicket \{[^}]*\}/, "")
        .replace(" fixPullRequest { repository blocked }", "")
        .replace(" reason unverified", "")
        .replace(" exposureBasis", "")
        .replace(" place", "")
        .replace(" entryPoints crownJewels", "")
        .replace(" runtimeAlertAt", ""),
    );
    // The Accuracy page leads its per-CVE section with the order, whatever the engine's release.
    expect(again).toMatch(/edge \{[^}]*discrimination \{[^}]*auc aucLow aucHigh verdict/);
    expect(again).toContain('attackPaths(app: "acme/entry"');
  });

  // The engine answers with every part it could read, and an error for each one it could not.
  it("keeps what arrived of an answer, and names what did not", async () => {
    const down = (...path: (string | number)[]) => ({ message: "read the verdicts: connection refused", path });
    const errors = [down("calibration"), down("validation"), down("attackPaths", 0, "validation"), down("attackPaths", 1, "validation"), down("attackPaths", 0, "firstSeen"), down("attackPaths", 0, "reopens"), down("labs")];
    const data = { attackPaths: [{ id: "r1" }, { id: "r2" }], calibration: null, validation: null };
    const answers = (body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => json(body)));

    answers({ data, errors });
    expect(await fetchDashboard()).toEqual({
      ...data,
      missing:
        "Missing here: how accurate the scores are, the test results of the routes, how long the routes have been open, labs. The engine says: read the verdicts: connection refused",
    });
    answers({ data: { attackPaths: [{ id: "r1" }], suppressedRoutes: null }, errors: [down("suppressedRoutes")] });
    expect((await fetchDashboard()).attackPaths).toEqual([{ id: "r1" }]);
    answers({ data: { ...data, attackPaths: null }, errors }); // no routes: there is nothing to show
    await expect(fetchDashboard()).rejects.toThrow(/^read the verdicts: connection refused$/);
  });

  // Any error in the status passed for an engine that does not answer: with the test results out of
  // reach, the page never asked for the routes.
  it("does so for the status, for one route, for the other routes and for a commit", async () => {
    const errors = [{ message: "read the verdicts: connection refused", path: ["validation"] }];
    const questions: [string, unknown, () => Promise<unknown>][] = [
      ["status", { version: "7", passes: 3, fingerprint: null, stale: true }, fetchStatus],
      ["attackPaths", [{ id: "r1", validation: null }], () => fetchPath("r1").then((p) => [p])],
      ["kShortestPaths", [{ id: "r1", suppressed: null }], () => fetchOtherRoutes("db")],
      ["prVerdict", { slug: "acme/pay", paths: [{ id: "r1", ticket: null }] }, () => fetchVerdict("acme/pay", "abc1234")],
    ];
    for (const [part, came, ask] of questions) {
      vi.stubGlobal("fetch", vi.fn(async () => json({ data: { [part]: came }, errors })));
      expect(await ask()).toEqual(came);
      vi.stubGlobal("fetch", vi.fn(async () => json({ data: { [part]: null }, errors }))); // nothing of what was asked for
      await expect(ask()).rejects.toThrow("connection refused");
    }
  });
});

describe("fetchDashboard without the decisions", () => {
  afterEach(() => vi.unstubAllGlobals());
  const down = (...path: (string | number)[]) => ({ message: "read the suppressions: connection refused", path });

  // Without them the engine cannot say which routes are open, and refuses to. The page went blank.
  it("shows the routes as they rank", async () => {
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json({ data: { posture: null, attackPaths: null, suppressedRoutes: null }, errors: [down("attackPaths"), down("suppressedRoutes"), down("posture")] }))
      .mockResolvedValueOnce(json({ data: { posture: null, attackPaths: [{ id: "r1", suppressed: null }, { id: "r2", suppressed: null }] }, errors: [down("attackPaths", 0, "suppressed"), down("posture")] }));
    vi.stubGlobal("fetch", fetch);
    expect(await fetchDashboard("shop", 200)).toEqual({
      posture: null,
      attackPaths: [{ id: "r1", suppressed: null }, { id: "r2", suppressed: null }],
      missing: "Missing here: which routes are suppressed, the counts. The engine says: read the suppressions: connection refused",
    });
    const again = JSON.parse(fetch.mock.calls[1][1].body as string).query;
    expect(again).toContain('attackPaths(app: "shop", limit: 200)');
    expect(again).not.toMatch(/suppressed: |suppressedRoutes/);
  });
});

describe("fetchOpenAfter", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("puts the counts into the plan they were made for, and into no other", async () => {
    const counted = [{ title: "A", openAfter: 5 }, { title: "B", openAfter: null }];
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ data: { remediationPlan: counted } }), { status: 200 })));
    const plan = (...titles: string[]) => titles.map((title) => ({ title, pathCount: 1 })) as Fix[];
    expect(await fetchOpenAfter(plan("A", "B"))).toEqual([{ title: "A", pathCount: 1, openAfter: 5 }, { title: "B", pathCount: 1, openAfter: null }]);
    // Another first change, or fewer of them: each count is of all the changes above it.
    for (const other of [plan("C", "B"), plan("A")]) expect(await fetchOpenAfter(other)).toBe(other);
  });
});

// The suppressed routes come apart from the open ones, so a hundred decisions do not leave a
// page with no open route on it. The page reads one list.
describe("fetchDashboard's list of routes", () => {
  afterEach(() => vi.unstubAllGlobals());
  const answer = (attackPaths: unknown[], suppressedRoutes?: unknown[]) =>
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ data: { attackPaths, suppressedRoutes } }), { status: 200 })));
  const ids = async (limit?: number) => (await fetchDashboard(undefined, limit)).attackPaths.map((p) => p.id);

  it("is one, in the engine's order", async () => {
    answer([{ id: "a", priority: 90 }, { id: "c", priority: 40 }, { id: "b", priority: 40 }], [{ id: "x", priority: 95 }, { id: "y", priority: 41 }]);
    expect(await ids()).toEqual(["x", "a", "y", "c", "b"]);
    const { query } = JSON.parse(vi.mocked(fetch).mock.calls[0][1]!.body as string);
    expect(query).toContain("attackPaths(suppressed: false, limit: 100)");
    expect(query).toContain("suppressedRoutes: attackPaths(suppressed: true, limit: 100)");
  });

  it("has each route once when an older engine sends the same ones twice", async () => {
    const mixed = [{ id: "a", priority: 90 }, { id: "x", priority: 80, suppressed: true }];
    answer(mixed, mixed);
    expect(await ids()).toEqual(["a", "x"]);
  });

  it("says that there can be more when the open ones fill it", async () => {
    answer([{ id: "a" }, { id: "b" }], [{ id: "x" }]);
    expect((await fetchDashboard(undefined, 2)).pathsCut).toBe(true);
    expect((await fetchDashboard(undefined, 3)).pathsCut).toBeUndefined();
  });
});

describe("the name of an asset", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the characters that would turn its text round, and leaves the id to send back", async () => {
    const node = { id: "container:app-\u202Edeifirev\u202C-pod", name: "app-\u202Edeifirev\u202C-pod" };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ data: { attackPaths: [{ id: "p", nodes: [node] }] } }))));
    expect((await fetchPath("p"))?.nodes).toEqual([{ ...node, name: "app-⟨U+202E⟩deifirev⟨U+202C⟩-pod" }]);
  });

  // These two do not come by GraphQL, and printed the name as it is, beside a button that closes a ticket.
  it("does the same in the lists of the tickets and of the outcomes", async () => {
    const [raw, spelt] = ["app-\u202Edeifirev\u202C-pod", "app-⟨U+202E⟩deifirev⟨U+202C⟩-pod"];
    const answers = (body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body))));
    answers({ tickets: [{ id: "tk-1", path_id: `ap-${raw}`, route: `lb → ${raw}`, title: raw, owner: "ana", status: "open" }] });
    expect((await fetchTickets()).tickets[0]).toMatchObject({ pathId: `ap-${raw}`, route: `lb → ${spelt}`, title: spelt });
    answers({ validations: [{ id: "vd-1", outcome: "missed", path_id: `ap-${raw}`, route: `lb → ${raw}`, route_names: ["lb", raw] }] });
    expect((await fetchValidations()).validations[0]).toMatchObject({ path_id: `ap-${raw}`, route: `lb → ${spelt}`, route_names: ["lb", spelt] });
  });

  it("does the same in what the assistant writes", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ answer: "Start with app-\u202Edeifirev.", provider: "anthropic", model: "m" }))));
    for (const ask of [aiSummary, () => aiQuery("what first?"), () => aiExplain("ap-1")]) {
      expect(await ask()).toEqual({ answer: "Start with app-⟨U+202E⟩deifirev.", provider: "anthropic", model: "m" });
    }
  });
});

describe("fetchPath", () => {
  afterEach(() => vi.unstubAllGlobals());
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
  const tooOld = json({ errors: [{ message: 'Unknown argument "id" on field "attackPaths" of type "Query".' }] });

  it("asks for one route by its id", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json({ data: { attackPaths: [{ id: "far" }] } })).mockResolvedValueOnce(json({ data: { attackPaths: [] } }));
    vi.stubGlobal("fetch", fetch);
    expect(await fetchPath("far")).toEqual({ id: "far" });
    expect(JSON.parse(fetch.mock.calls[0][1].body).variables).toEqual({ id: "far" });
    expect(await fetchPath("gone")).toBeNull();
  });

  it("finds it by its place in an engine too old for that", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(tooOld.clone())
      .mockResolvedValueOnce(json({ data: { attackPaths: [{ id: "near" }, { id: "far" }] } }))
      .mockResolvedValueOnce(json({ data: { attackPaths: [{ id: "far", score: 0.1 }] } }));
    vi.stubGlobal("fetch", fetch);
    expect(await fetchPath("far")).toEqual({ id: "far", score: 0.1 });
    expect(JSON.parse(fetch.mock.calls[2][1].body).query).toContain("attackPaths(limit: 1, offset: 1)");
  });

  it.each([
    { came: "in full", errors: undefined },
    { came: "in part", errors: [{ message: "read the tickets: connection refused" }] },
  ])("does not take another route for it when the order moved in between, and the answer came $came", async ({ errors }) => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(tooOld.clone())
      .mockResolvedValueOnce(json({ data: { attackPaths: [{ id: "far" }] } }))
      .mockResolvedValueOnce(json({ data: { attackPaths: [{ id: "new" }] }, errors }));
    vi.stubGlobal("fetch", fetch);
    await expect(fetchPath("far")).rejects.toThrow("the list moved");
  });
});

describe("statusFingerprint", () => {
  const status = { version: "7", passes: 3, paths: 1, analyzedAt: "", prunedNodes: 0, prunedEdges: 0 };

  it("takes the engine's fingerprint, the same on every replica", () => {
    // Two replicas that analysed graph version 7 have run different numbers of passes.
    expect(statusFingerprint({ ...status, fingerprint: "7" })).toBe("7");
    expect(statusFingerprint({ ...status, passes: 40, fingerprint: "7" })).toBe("7");
  });

  it("falls back to version:passes before the first pass and on an older engine", () => {
    expect(statusFingerprint({ ...status, fingerprint: "" })).toBe("7:3");
    expect(statusFingerprint(status)).toBe("7:3");
  });
});

// The dashboard and its engine roll out side by side, so for a while a new dashboard can ask an
// engine older than the fingerprint - which refuses the whole query, not the field. The poll
// must not turn that into an error banner on every tick.
describe("fetchStatus", () => {
  afterEach(() => vi.unstubAllGlobals());
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  const status = { version: "7", passes: 3, paths: 1, analyzedAt: "", prunedNodes: 0, prunedEdges: 0 };

  it("asks for the fingerprint", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ data: { status: { ...status, fingerprint: "7" } } }));
    vi.stubGlobal("fetch", fetch);

    expect(statusFingerprint(await fetchStatus())).toBe("7");
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(JSON.parse(fetch.mock.calls[0][1].body).query).toContain("fingerprint");
  });

  it("asks again without it when the engine does not know the field", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json({ errors: [{ message: 'Cannot query field "fingerprint" on type "Status".' }] }))
      .mockResolvedValueOnce(json({ data: { status } }));
    vi.stubGlobal("fetch", fetch);

    expect(statusFingerprint(await fetchStatus())).toBe("7:3");
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(JSON.parse(fetch.mock.calls[1][1].body).query).not.toMatch(/fingerprint|stale/);
  });

  // The fingerprint stays: without it, each poll behind a load balancer loads everything again.
  it("keeps the fingerprint of an engine that only does not say whether its analysis is overdue", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json({ errors: [{ message: 'Cannot query field "stale" on type "Status".' }] }))
      .mockResolvedValueOnce(json({ data: { status: { ...status, fingerprint: "7" } } }));
    vi.stubGlobal("fetch", fetch);

    expect(statusFingerprint(await fetchStatus())).toBe("7");
    const [first, second] = fetch.mock.calls.map((c) => JSON.parse(c[1].body).query as string);
    expect(first).toContain("fingerprint stale ");
    expect(second).toBe(first.replace(" stale", ""));
  });

  it("does not hide any other error", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ errors: [{ message: "unauthorized" }] }));
    vi.stubGlobal("fetch", fetch);

    await expect(fetchStatus()).rejects.toThrow("unauthorized");
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

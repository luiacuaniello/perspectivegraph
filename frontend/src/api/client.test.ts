import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  authToken,
  clearAuthToken,
  createSuppression,
  downloadExport,
  fetchGraph,
  fetchMe,
  fetchStatus,
  hasRuntimeToken,
  humanDuration,
  onTurnedAway,
  setAuthToken,
  signOut,
  statusFingerprint,
  trouble,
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
    expect(body.variables).toEqual({ app: "payments-api" });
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
    expect(JSON.parse(fetch.mock.calls[1][1].body).query).not.toContain("fingerprint");
  });

  it("does not hide any other error", async () => {
    const fetch = vi.fn().mockResolvedValue(json({ errors: [{ message: "unauthorized" }] }));
    vi.stubGlobal("fetch", fetch);

    await expect(fetchStatus()).rejects.toThrow("unauthorized");
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

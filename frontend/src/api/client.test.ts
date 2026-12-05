import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  authToken,
  clearAuthToken,
  CredentialRejected,
  exportUrl,
  fetchGraph,
  fetchMe,
  fetchStatus,
  hasRuntimeToken,
  humanDuration,
  setAuthToken,
  statusFingerprint,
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

describe("exportUrl", () => {
  it("builds same-origin download paths for both export kinds", () => {
    // Same-origin matters: these are downloaded with the session's credentials.
    expect(exportUrl("ndjson")).toBe("/export/ndjson");
    expect(exportUrl("oscal")).toBe("/export/oscal");
  });
});

// fetchMe separates the one answer that is a verdict on the credential (401) from every
// answer that is not. Collapsing them would either sign someone out over a network blip or
// leave a mistyped token looking signed in.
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

  it("rejects on 401, and only on 401", async () => {
    vi.stubGlobal("fetch", answer(401, '{"errors":[{"message":"unauthorized"}]}'));
    await expect(fetchMe()).rejects.toBeInstanceOf(CredentialRejected);
  });

  it("answers unknown for a backend without the endpoint, a proxy that serves the page, or no network", async () => {
    vi.stubGlobal("fetch", answer(404, "404 page not found", "text/plain"));
    expect(await fetchMe()).toBeNull();

    vi.stubGlobal("fetch", answer(200, "<!doctype html><html></html>", "text/html"));
    expect(await fetchMe()).toBeNull();

    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    expect(await fetchMe()).toBeNull();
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

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { beginSignIn, finishSignIn } from "./signIn";
import { codeChallenge } from "./pkce";

const oidc = {
  authorizeUrl: "https://idp.example/authorize",
  tokenUrl: "https://idp.example/token",
  clientId: "pg",
  scopes: "openid profile",
};
const at = (address: string) => window.history.replaceState(null, "", address);
const jwt = "header.claims.signature";
const pending = () => JSON.parse(sessionStorage.getItem("pg-signin") ?? "null");

// leave starts a sign-in from an address and returns where it would have gone.
async function leave(from: string, params = oidc as Parameters<typeof beginSignIn>[0]): Promise<URL> {
  at(from);
  let went = "";
  await beginSignIn(params, (url) => (went = url));
  return new URL(went);
}

beforeEach(() => sessionStorage.clear());
afterEach(() => {
  vi.unstubAllGlobals();
  at("/");
});

describe("leaving for the identity provider", () => {
  it("asks for a code, with a challenge only this tab can answer", async () => {
    const url = await leave("/#paths/r-1");
    const { state, exchange, returnTo } = pending();
    expect(url.origin + url.pathname).toBe("https://idp.example/authorize");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: "code",
      client_id: "pg",
      redirect_uri: window.location.origin + "/",
      scope: "openid profile",
      state,
      code_challenge: await codeChallenge(exchange.verifier),
      code_challenge_method: "S256",
    });
    expect(state.length).toBeGreaterThanOrEqual(32);
    expect(returnTo).toBe("#paths/r-1");
  });

  it("keeps what the authorize address already asks", async () => {
    // Azure AD B2C names its policy there, Auth0 the audience: a second "?" lost both.
    const url = await leave("/", { ...oidc, authorizeUrl: "https://idp.example/authorize?p=b2c_1_signin&audience=pg&scope=theirs" });
    expect(url.searchParams.get("p")).toBe("b2c_1_signin");
    expect(url.searchParams.get("audience")).toBe("pg");
    expect(url.searchParams.get("client_id")).toBe("pg");
    // Once each: a parameter sent twice is an error (RFC 6749, 3.1).
    expect(url.searchParams.getAll("scope")).toEqual(["openid profile"]);
  });

  it("takes a provider behind the dashboard's own address, given as a path", async () => {
    const url = await leave("/", { ...oidc, authorizeUrl: "/realms/pg/auth", tokenUrl: "/realms/pg/token" });
    expect(url.origin + url.pathname).toBe(window.location.origin + "/realms/pg/auth");
    expect(pending().exchange.tokenUrl).toBe("/realms/pg/token");
  });

  it("refuses an authorize address without https://, which would lead back to this page", async () => {
    await expect(leave("/", { ...oidc, authorizeUrl: "idp.example/authorize" })).rejects.toThrow(/Invalid URL/);
    expect(pending()).toBeNull();
  });

  it("asks for the token itself where there is no token endpoint", async () => {
    const url = await leave("/", { ...oidc, tokenUrl: "" });
    expect(url.searchParams.get("response_type")).toBe("token");
    expect(url.searchParams.get("state")).toBe(pending().state);
    expect(url.searchParams.get("nonce")).toBeTruthy();
    expect(pending().exchange).toBeUndefined();
  });

  it("says what is missing on a page served over plain HTTP", async () => {
    vi.stubGlobal("crypto", { getRandomValues: crypto.getRandomValues.bind(crypto) });
    await expect(leave("/")).rejects.toThrow(/only over HTTPS/);
    expect(pending()).toBeNull();
  });
});

describe("coming back", () => {
  const token = (status: number, body: object) =>
    vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }));

  it("leaves an address that carries no answer alone", async () => {
    at("/#paths/r-1");
    expect(await finishSignIn()).toBeNull();
    expect(window.location.hash).toBe("#paths/r-1");
  });

  it("exchanges the code and puts the address back", async () => {
    await leave("/#verdict/acme/shop/0123abc");
    const { state, exchange } = pending();
    const fetch = token(200, { access_token: jwt });
    vi.stubGlobal("fetch", fetch);
    at(`/?lang=it&code=c1&state=${state}&session_state=s&iss=https%3A%2F%2Fidp.example`);

    expect(await finishSignIn()).toBe(jwt);
    expect(fetch.mock.calls[0][0]).toBe("https://idp.example/token");
    expect(Object.fromEntries(new URLSearchParams(fetch.mock.calls[0][1].body))).toEqual({
      grant_type: "authorization_code",
      code: "c1",
      redirect_uri: window.location.origin + "/",
      client_id: "pg",
      code_verifier: exchange.verifier,
    });
    expect(window.location.search + window.location.hash).toBe("?lang=it#verdict/acme/shop/0123abc");
    // Once: a second look, or a reload, finds nothing to send again.
    expect(await finishSignIn()).toBeNull();
    expect(pending()).toBeNull();
  });

  it("takes a token from the fragment only as the answer to its own question", async () => {
    await leave("/#accuracy", { ...oidc, tokenUrl: "" });
    at(`/#access_token=${jwt}&token_type=Bearer&state=${pending().state}`);
    expect(await finishSignIn()).toBe(jwt);
    expect(window.location.hash).toBe("#accuracy");
  });

  it("cleans an address whose path starts with two slashes", async () => {
    // As a path alone, that names another host: the browser refuses it, and the token stayed.
    const there = window.location.origin + "//";
    await leave(there + "#accuracy", { ...oidc, tokenUrl: "" });
    at(`${there}#access_token=${jwt}&state=${pending().state}`);
    expect(await finishSignIn()).toBe(jwt);
    expect(window.location.href).toBe(there + "#accuracy");
  });

  it.each(["ya29.opaque", "opaque", "one.two.three.four.five"])("refuses an access token that is no signed JWT: %s", async (opaque) => {
    // The engine would turn it away and log nothing about it.
    await leave("/", { ...oidc, tokenUrl: "" });
    at(`/#access_token=${opaque}&state=${pending().state}`);
    await expect(finishSignIn()).rejects.toThrow(/has to be a JWT issued for OIDC_AUDIENCE/);
    await leave("/");
    vi.stubGlobal("fetch", token(200, { access_token: opaque }));
    at(`/?code=c1&state=${pending().state}`);
    await expect(finishSignIn()).rejects.toThrow(/has to be a JWT issued for OIDC_AUDIENCE/);
  });

  it.each([
    ["a token nobody asked for", "/#access_token=planted&state=x", false],
    ["a token with another state", "/#access_token=planted&state=x", true],
    ["a code with another state", "/?code=planted&state=x", true],
    ["a code with no state", "/?code=planted", true],
    ["an error nobody asked about", "/?error=x&error_description=Call%20this%20number", false],
  ])("ignores %s, and repeats nothing of it", async (_, address, started) => {
    if (started) await leave("/#paths/r-1");
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    at(address);
    const failure = await finishSignIn().catch((e: Error) => e);
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).toMatch(/does not belong to a sign-in this tab started/);
    expect((failure as Error).message).not.toMatch(/planted|number/);
    expect(fetch).not.toHaveBeenCalled();
    expect(window.location.search + window.location.hash).toBe("");
    expect(pending()).toBeNull();
  });

  it("does not match an answer without a state to a record without one", async () => {
    sessionStorage.setItem("pg-signin", "{}");
    at("/#access_token=planted");
    await expect(finishSignIn()).rejects.toThrow(/does not belong to a sign-in this tab started/);
  });

  it("does not take a token in place of the code it asked for", async () => {
    await leave("/");
    vi.stubGlobal("fetch", vi.fn());
    at(`/#access_token=odd&state=${pending().state}`);
    await expect(finishSignIn()).rejects.toThrow("sent no code");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("says why the provider refused, in its words", async () => {
    await leave("/#paths/r-1");
    at(`/?error=access_denied&error_description=You+are+not+assigned+to+this+app&state=${pending().state}`);
    await expect(finishSignIn()).rejects.toThrow(
      "the identity provider refused it: You are not assigned to this app (access_denied)",
    );
    expect(window.location.hash).toBe("#paths/r-1");

    await leave("/");
    at(`/?error=${"long".repeat(500)}&state=${pending().state}`);
    expect((await finishSignIn().catch((e: Error) => e) as Error).message.length).toBeLessThan(400);
  });

  it.each([
    ["the code is refused", token(400, { error: "invalid_grant", error_description: "Code not valid" }), /refused the code \(400\): Code not valid \(invalid_grant\)/],
    ["the refusal is not JSON", vi.fn().mockResolvedValue(new Response("<html>", { status: 502 })), /refused the code \(502\): it gave no reason/],
    ["the answer holds no token", token(200, { id_token: "x" }), /holds no access token/],
    ["the endpoint is out of reach", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")), /web origins.*Content-Security-Policy.*OIDC_TOKEN_URL.*connect-src/],
  ])("says so when %s", async (_, answer, words) => {
    await leave("/");
    vi.stubGlobal("fetch", answer);
    at(`/?code=c1&state=${pending().state}`);
    await expect(finishSignIn()).rejects.toThrow(words);
  });
});

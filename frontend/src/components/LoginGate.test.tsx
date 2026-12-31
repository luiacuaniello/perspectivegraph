import { StrictMode } from "react";
import { act, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import LoginGate from "./LoginGate";
import * as client from "../api/client";
import { useApps } from "../auth/apps";
import { READ_ONLY_REASON, roleReason, useReadOnly } from "../auth/readOnly";

// The banner is the only place an unauthenticated instance says so to a human. The
// backend logs it at start-up and /auth/config reports it, but a log scrolls past and an
// endpoint is not read by whoever opens the page - so these pin the three cases that
// decide whether the signal is trustworthy: it appears when the instance IS open, it does
// not appear when a credential is required, and it does not appear when the answer is
// simply unknown. A banner that cries wolf on a network blip teaches people to ignore it.

const BANNER = /requires no credential/i;

// No /auth/me answer unless a test gives one: the gate must work against a backend that
// predates it.
beforeEach(() => {
  vi.spyOn(client, "fetchMe").mockResolvedValue(null);
});
afterEach(() => vi.restoreAllMocks());

describe("LoginGate", () => {
  it("warns when the instance requires no credential", async () => {
    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({
      authRequired: false,
      mode: "none",
    } as client.AuthConfig);

    render(
      <LoginGate>
        <p>dashboard</p>
      </LoginGate>,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(BANNER);
    expect(screen.getByText("dashboard")).toBeInTheDocument();
  });

  it("does not warn when a credential is required", async () => {
    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({
      authRequired: true,
      mode: "token",
    } as client.AuthConfig);

    render(
      <LoginGate>
        <p>dashboard</p>
      </LoginGate>,
    );

    await waitFor(() => expect(screen.queryByText("dashboard")).not.toBeInTheDocument());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows a read-only notice, not the alarm, on an instance published on purpose", async () => {
    // A published instance reports authRequired false like an open one, but its writes are
    // refused and its ingestion is not exposed. The alarm would tell every visitor of a
    // public demo that it is misconfigured - and name settings only its owner can change.
    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({
      authRequired: false,
      mode: "token",
      anonymousRole: "viewer",
    } as client.AuthConfig);

    render(
      <LoginGate>
        <p>dashboard</p>
      </LoginGate>,
    );

    expect(await screen.findByRole("status")).toHaveTextContent(/read-only instance/i);
    expect(screen.getByText("dashboard")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(BANNER)).not.toBeInTheDocument();
  });

  it("tells the dashboard it is read-only only on an instance published on purpose", async () => {
    // The controls decide from this whether to offer writes. An open instance takes writes,
    // so it must not be told otherwise; a published one refuses them.
    const Probe = () => <p>{useReadOnly() ? "read-only" : "writable"}</p>;

    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({
      authRequired: false,
      mode: "token",
      anonymousRole: "viewer",
    } as client.AuthConfig);
    const published = render(
      <LoginGate>
        <Probe />
      </LoginGate>,
    );
    expect(await screen.findByText("read-only")).toBeInTheDocument();
    published.unmount();

    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({ authRequired: false, mode: "none" } as client.AuthConfig);
    render(
      <LoginGate>
        <Probe />
      </LoginGate>,
    );
    expect(await screen.findByText("writable")).toBeInTheDocument();
  });

  it("tells a signed-in viewer that their role, not the instance, is why nothing can change", async () => {
    // /auth/config describes the instance and cannot tell a viewer from an admin; the
    // viewer used to be offered every write and meet a 403.
    vi.spyOn(client, "fetchAuthConfig").mockResolvedValue({ authRequired: true, mode: "token" } as client.AuthConfig);
    vi.spyOn(client, "authToken").mockReturnValue("viewer-token");
    vi.spyOn(client, "fetchMe").mockResolvedValue({
      subject: "token:1a2b3c4d",
      role: "viewer",
      tenant: "default",
      apps: ["acme/pay", "acme/web"],
      anonymous: false,
      canWrite: false,
    });
    const Probe = () => (
      <>
        <p>{useReadOnly() ?? "writable"}</p>
        <p>limited to {useApps().join(", ")}</p>
      </>
    );

    render(
      <LoginGate>
        <Probe />
      </LoginGate>,
    );

    expect(await screen.findByText(roleReason("viewer"))).toBeInTheDocument();
    expect(screen.queryByText(READ_ONLY_REASON)).not.toBeInTheDocument();
    expect(screen.getByText("limited to acme/pay, acme/web")).toBeInTheDocument();
  });

  // From here on the API is the stub: what matters is what the page does with its answers.
  const sso = {
    authRequired: true,
    mode: "both",
    oidc: {
      clientId: "pg",
      authorizeUrl: "https://idp.example/authorize",
      tokenUrl: "https://idp.example/token",
      logoutUrl: "https://idp.example/logout",
    },
  };
  const api = (config: object, me: () => Response, token?: () => Response) =>
    vi.fn().mockImplementation(async (path: string) => {
      if (path === "/auth/config") return new Response(JSON.stringify(config));
      if (path === "https://idp.example/token" && token) return token();
      return me();
    });
  const refusal = (status: number, code?: string) => () =>
    new Response(JSON.stringify({ errors: [{ message: "no", extensions: code ? { code } : undefined }] }), { status });
  const gate = (page = <p>dashboard</p>) => render(<LoginGate>{page}</LoginGate>);

  describe("when the API refuses the credential", () => {
    beforeEach(() => vi.mocked(client.fetchMe).mockRestore());
    afterEach(() => {
      vi.unstubAllGlobals();
      client.clearAuthToken();
      window.history.replaceState(null, "", "/");
    });

    it("comes back and says so, instead of a dashboard that fails every request", async () => {
      client.setAuthToken("mistyped");
      vi.stubGlobal("fetch", api({ authRequired: true, mode: "token" }, refusal(401)));
      gate();
      expect(await screen.findByText(/was not accepted/i)).toBeInTheDocument();
      expect(screen.getByText("Sign in to PerspectiveGraph")).toBeInTheDocument();
      expect(screen.queryByText("dashboard")).not.toBeInTheDocument();
      expect(client.hasRuntimeToken()).toBe(false);
    });

    it("closes an open dashboard when the session expires, and keeps the page for afterwards", async () => {
      client.setAuthToken("good-for-an-hour");
      window.history.replaceState(null, "", "/#verdict/acme/shop/0123abc");
      let me = () => new Response(JSON.stringify({ subject: "jwt:a", role: "viewer", tenant: "default" }));
      vi.stubGlobal("fetch", api(sso, () => me()));
      gate();
      expect(await screen.findByText("dashboard")).toBeInTheDocument();

      me = refusal(401, "expired_credential");
      await client.fetchStatus().catch(() => {});
      expect(await screen.findByText(/sign-in has expired/i)).toBeInTheDocument();
      expect(screen.queryByText("dashboard")).not.toBeInTheDocument();
      expect(window.location.hash).toBe("#verdict/acme/shop/0123abc");
      expect(screen.queryByRole("button", { name: "Use another account" })).not.toBeInTheDocument();
    });

    it("tells someone without a role that the account is the matter, and offers another", async () => {
      client.setAuthToken("no-role");
      vi.stubGlobal("fetch", api(sso, refusal(403, "insufficient_role")));
      gate();
      expect(await screen.findByText(/your account has no role/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Use another account" })).toBeInTheDocument();
    });

    it("does not offer another account where the provider has no way to sign out", async () => {
      // The provider would pick the same account by itself, and the button would seem broken.
      client.setAuthToken("no-role");
      vi.stubGlobal("fetch", api({ ...sso, oidc: { ...sso.oidc, logoutUrl: "" } }, refusal(403, "insufficient_role")));
      gate();
      expect(await screen.findByText(/your account has no role/i)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Use another account" })).not.toBeInTheDocument();
    });

    it("makes an ordinary visitor of someone whose token ends on a published instance", async () => {
      client.setAuthToken("expired");
      const reload = vi.fn();
      vi.stubGlobal("location", { href: "http://localhost/", origin: "http://localhost", pathname: "/", hash: "", reload });
      vi.stubGlobal("fetch", api({ authRequired: false, mode: "token", anonymousRole: "viewer" }, refusal(401, "expired_credential")));
      gate();
      await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
      expect(client.hasRuntimeToken()).toBe(false);
      expect(screen.queryByText("Sign in to PerspectiveGraph")).not.toBeInTheDocument();
    });

    it("keeps the dashboard when the answer is not about the credential", async () => {
      // A network blip says nothing about it; signing someone out over one would.
      client.setAuthToken("good");
      const fetch = api(sso, refusal(503, "unverified_credential"));
      vi.stubGlobal("fetch", fetch);
      gate();
      expect(await screen.findByText("dashboard")).toBeInTheDocument();
      await waitFor(() => expect(fetch).toHaveBeenCalledWith("/auth/me", expect.anything()));
      expect(screen.getByText("dashboard")).toBeInTheDocument();
      expect(client.hasRuntimeToken()).toBe(true);
    });
  });

  it("asks who is signed in until it is told", async () => {
    // Asked once, during a restart or while the provider was out of reach, the page never
    // learned the role, and offered a viewer every change the API refuses.
    vi.useFakeTimers();
    vi.mocked(client.fetchMe).mockRestore();
    try {
      client.setAuthToken("viewer");
      let me = refusal(503, "unverified_credential");
      const fetch = api(sso, () => me());
      vi.stubGlobal("fetch", fetch);
      const asked = () => fetch.mock.calls.filter(([path]) => path === "/auth/me").length;
      const Probe = () => <p>{useReadOnly() ?? "writable"}</p>;
      gate(<Probe />);
      await act(() => vi.advanceTimersByTimeAsync(0));
      expect(screen.getByText("writable")).toBeInTheDocument();

      me = () => new Response(JSON.stringify({ subject: "jwt:a", role: "viewer", tenant: "default", canWrite: false }));
      await act(() => vi.advanceTimersByTimeAsync(5000));
      expect(screen.getByText(roleReason("viewer"))).toBeInTheDocument();
      expect(asked()).toBe(2);
      await act(() => vi.advanceTimersByTimeAsync(20000));
      expect(asked()).toBe(2);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
      client.clearAuthToken();
    }
  });

  describe("on the way back from the identity provider", () => {
    const pending = (returnTo: string) =>
      sessionStorage.setItem(
        "pg-signin",
        JSON.stringify({ state: "s1", returnTo, exchange: { verifier: "v", tokenUrl: "https://idp.example/token", clientId: "pg", redirectUri: "http://localhost/" } }),
      );
    const issued = () => new Response(JSON.stringify({ access_token: "header.claims.signature" }));
    beforeEach(() => vi.mocked(client.fetchMe).mockRestore());
    afterEach(() => {
      vi.unstubAllGlobals();
      client.clearAuthToken();
      window.history.replaceState(null, "", "/");
    });

    it("opens the page the person was on", async () => {
      pending("#paths/r-42");
      window.history.replaceState(null, "", "/?code=c1&state=s1&session_state=x&iss=https%3A%2F%2Fidp.example");
      vi.stubGlobal("fetch", api(sso, () => new Response(JSON.stringify({ role: "viewer" })), issued));
      const At = () => <p>at {window.location.search + window.location.hash}</p>;
      gate(<At />);
      expect(await screen.findByText("at #paths/r-42")).toBeInTheDocument();
      expect(client.authToken()).toBe("header.claims.signature");
    });

    it("exchanges the code once under React's development mode, which runs effects twice", async () => {
      pending("");
      window.history.replaceState(null, "", "/?code=c1&state=s1");
      const token = vi.fn(issued);
      vi.stubGlobal("fetch", api(sso, () => new Response(JSON.stringify({ role: "viewer" })), token));
      render(
        <StrictMode>
          <LoginGate>
            <p>dashboard</p>
          </LoginGate>
        </StrictMode>,
      );
      expect(await screen.findByText("dashboard")).toBeInTheDocument();
      expect(token).toHaveBeenCalledTimes(1);
    });

    it("keeps what went wrong on screen under that mode too", async () => {
      window.history.replaceState(null, "", "/?code=planted&state=x");
      vi.stubGlobal("fetch", api(sso, refusal(401)));
      render(
        <StrictMode>
          <LoginGate>
            <p>dashboard</p>
          </LoginGate>
        </StrictMode>,
      );
      expect(await screen.findByText(/does not belong to a sign-in this tab started/i)).toBeInTheDocument();
    });

    it("points at the configuration when the token just issued is refused", async () => {
      // "Mistyped, expired or revoked" sent people looking at a token nobody had typed.
      pending("");
      window.history.replaceState(null, "", "/?code=c1&state=s1");
      vi.stubGlobal("fetch", api(sso, refusal(401, "invalid_credential"), issued));
      gate();
      expect(await screen.findByText(/did not accept the token it issued/i)).toBeInTheDocument();
    });

    it("takes no token from an address it did not ask for", async () => {
      window.history.replaceState(null, "", "/#access_token=planted&token_type=Bearer&state=whatever");
      vi.stubGlobal("fetch", api(sso, () => new Response(JSON.stringify({ role: "admin" }))));
      gate();
      expect(await screen.findByText(/does not belong to a sign-in this tab started/i)).toBeInTheDocument();
      expect(client.hasRuntimeToken()).toBe(false);
      expect(window.location.hash).toBe("");
    });
  });

  it("asks for a sign-in once a backend that was restarting says it wants one", async () => {
    vi.useFakeTimers();
    try {
      vi.spyOn(client, "authToken").mockReturnValue(undefined);
      const ask = vi.spyOn(client, "fetchAuthConfig").mockRejectedValue(new Error("network"));
      gate();
      await act(() => vi.advanceTimersByTimeAsync(5000));
      expect(screen.getByText("dashboard")).toBeInTheDocument();
      ask.mockResolvedValue(sso as client.AuthConfig);
      await act(() => vi.advanceTimersByTimeAsync(5000));
      expect(screen.getByText("Sign in to PerspectiveGraph")).toBeInTheDocument();
      expect(screen.queryByText("dashboard")).not.toBeInTheDocument();
      ask.mockClear();
      await act(() => vi.advanceTimersByTimeAsync(20000));
      expect(ask).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("stays silent when /auth/config could not be reached", async () => {
    // The gate falls back to "open" so the dashboard still renders, but a failed fetch is
    // not evidence that the instance is open - and saying so would be the false alarm
    // that makes the real one ignorable.
    vi.spyOn(client, "fetchAuthConfig").mockRejectedValue(new Error("network"));

    render(
      <LoginGate>
        <p>dashboard</p>
      </LoginGate>,
    );

    expect(await screen.findByText("dashboard")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

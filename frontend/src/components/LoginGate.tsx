import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  fetchAuthConfig,
  fetchMe,
  authToken,
  onTurnedAway,
  setAuthToken,
  signOut,
  type ApiError,
  type AuthConfig,
  type Me,
} from "../api/client";
import { beginSignIn, finishSignIn } from "../auth/signIn";
import { AlertTriangleIcon, InfoIcon } from "./icons";
import { AppsContext, EVERY_APP } from "../auth/apps";
import { OpenApiContext, ReadOnlyContext, writeRestriction } from "../auth/readOnly";

// OpenInstanceBanner is the only place an unauthenticated instance says so to a human.
// The backend logs a warning at startup and /auth/config reports authRequired: false, but
// a log scrolls past and an endpoint is not read by whoever opens the page - so an install
// exposed by accident looked exactly like one exposed on purpose.
//
// It is deliberately not dismissible. The Helm chart refuses to publish an install without
// a credential, but it can only see exposure arranged through the chart: a patched Service
// or a hand-written Ingress is invisible to it, and this banner is what covers that gap. A
// signal that can be clicked away does not cover it.
//
// It shows in `make demo` too, which runs open by design. That is the point rather than a
// side effect: the demo is where someone learns this is open until they configure it.
function OpenInstanceBanner() {
  return (
    <div
      role="alert"
      className="flex shrink-0 items-center gap-2 border-b border-flag/25 bg-flag-soft px-4 py-2 text-xs text-flag"
    >
      <AlertTriangleIcon className="size-3.5 shrink-0" />
      <span>
        <strong className="font-semibold">This instance requires no credential.</strong>{" "}
        Anyone who can reach it can read these attack paths and post to the ingest endpoint.
        Set <code>API_TOKENS</code> or <code>OIDC_JWKS_URL</code>, and{" "}
        <code>INGEST_HMAC_SECRET</code>, before exposing it.
      </span>
    </div>
  );
}

// ReadOnlyNotice replaces the alarm on an instance published read-only on purpose. It
// reports authRequired false exactly like an open one, but its writes answer 403 and its
// ingestion is not exposed - so the alarm's claims would be false there, and the visitor
// it would reach is the one person who can do nothing about them. What that visitor does
// need to know is why a suppress or a verdict is refused.
function ReadOnlyNotice() {
  return (
    <div
      role="status"
      className="flex shrink-0 items-center gap-2 border-b border-edge/70 bg-panel px-4 py-2 text-xs text-muted"
    >
      <InfoIcon className="size-3.5 shrink-0" />
      <span>
        <strong className="font-semibold text-slate-700">Read-only instance.</strong> Explore every attack
        path freely; changes such as suppressions, verdicts and tickets are turned off.
      </span>
    </div>
  );
}

// How long a question the backend could not answer waits before it is asked again.
const RETRY_MS = 5000;

// LoginGate fronts the dashboard with a runtime login when the API requires auth.
// It reads GET /auth/config (public) to learn the mode, so the same build works
// whether the backend is open, token-secured, or SSO-secured - no rebuild, no
// token baked into the bundle.
//
//   - open API            → renders straight through.
//   - token / both / oidc → asks for a credential: a pasted token, or "Sign in with
//     SSO" (auth/signIn.ts). Either way the token lands in sessionStorage.
//
// The gate comes back when the API turns the credential away - a token expires under an
// open dashboard - and says why, because what to do next differs: sign in again, ask for
// a role, or have the configuration looked at.
export default function LoginGate({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [authed, setAuthed] = useState(false);
  const [config, setConfig] = useState<AuthConfig | null>(null);
  // Whether /auth/config actually answered. A failed fetch falls back to "open" so the
  // dashboard still renders, but it is not evidence that the instance IS open - and
  // claiming so on a network blip would teach people to ignore the banner.
  const [configKnown, setConfigKnown] = useState(false);
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  // The refusal was about the account, not the credential: the same sign-in ends the same way.
  const [wrongAccount, setWrongAccount] = useState(false);
  // One answer from the provider, read once: React runs an effect twice in development, and
  // a code can be exchanged only once.
  const returned = useRef<Promise<string | null> | null>(null);
  const viaSso = useRef(false);
  // Who the credential resolved to (GET /auth/me). Null until it answers, and for good on a
  // backend that predates it - the read-only decision then falls back to what
  // /auth/config alone can tell.
  const [me, setMe] = useState<Me | null>(null);

  useEffect(() => {
    let alive = true;

    async function init() {
      returned.current ??= finishSignIn();
      try {
        const issued = await returned.current;
        if (issued) {
          setAuthToken(issued);
          viaSso.current = true;
        }
      } catch (e) {
        if (alive) setError(`SSO sign-in failed: ${(e as Error).message}.`);
      }

      const c = await fetchAuthConfig().catch(() => null);
      if (!alive) return;
      setConfig(c ?? { authRequired: false, mode: "none" });
      setConfigKnown(!!c);
      setAuthed(!c?.authRequired || !!authToken());
      setReady(true);
    }

    init();
    return () => {
      alive = false;
    };
  }, []);

  // A page opened while the backend restarts does not know whether to ask for a sign-in, so
  // it keeps asking. It used to stay on its guess: a dashboard refused every request.
  useEffect(() => {
    if (!ready || configKnown) return;
    const t = setInterval(() => {
      fetchAuthConfig().then(
        (c) => {
          setConfig(c);
          setConfigKnown(true);
          setAuthed(!c.authRequired || !!authToken());
        },
        () => {},
      );
    }, RETRY_MS);
    return () => clearInterval(t);
  }, [ready, configKnown]);

  // Ask who we are once the dashboard is let through. A token used to be taken on trust:
  // anything pasted opened the dashboard, which then failed every request. Asked until there
  // is an answer: without one a viewer is offered changes the API refuses.
  useEffect(() => {
    if (!ready || !authed) return;
    let alive = true;
    let again: ReturnType<typeof setTimeout>;
    const ask = () =>
      fetchMe().then(
        (m) => alive && setMe(m),
        () => {
          if (alive) again = setTimeout(ask, RETRY_MS);
        },
      );
    void ask();
    return () => {
      alive = false;
      clearTimeout(again);
    };
  }, [ready, authed]);

  // The API refused this tab's credential, on that question or on any later one.
  useEffect(
    () =>
      onTurnedAway((why) => {
        if (config && !config.authRequired) {
          // A published instance: without the token this tab is an ordinary visitor.
          window.location.reload();
          return;
        }
        setMe(null);
        setError(whyTurnedAway(why, viaSso.current));
        setWrongAccount(why.status === 403);
        setAuthed(false);
      }),
    [config],
  );

  if (!ready) return null;
  if (authed || !config) {
    const open = configKnown && config !== null && !config.authRequired;
    const published = open && !!config?.anonymousRole;
    // The notice and the app share the screen's height instead of adding up to more than
    // it. The app fills 100% of what it is given; beside a banner that made the page taller
    // than the window, so a phone scrolled the whole document by the banner's height on top
    // of each view's own scrolling - and the bottom tab bar rode over a page that moved.
    return (
      <ReadOnlyContext.Provider value={writeRestriction(me, published && !authToken())}>
        <div className="flex h-full flex-col">
          {open && !published && <OpenInstanceBanner />}
          {published && <ReadOnlyNotice />}
          <div className="min-h-0 flex-1">
            <OpenApiContext.Provider value={open && !published}>
              <AppsContext.Provider value={me?.apps ?? EVERY_APP}>{children}</AppsContext.Provider>
            </OpenApiContext.Provider>
          </div>
        </div>
      </ReadOnlyContext.Provider>
    );
  }

  const oidc = config.oidc;
  const ssoAvailable = !!(oidc && oidc.authorizeUrl && oidc.clientId);

  const submitToken = () => {
    const t = token.trim();
    if (!t) {
      setError("Paste a token to continue.");
      return;
    }
    setAuthToken(t);
    viaSso.current = false;
    setMe(null);
    setError(null);
    setWrongAccount(false);
    setAuthed(true);
  };

  const ssoLogin = () => {
    if (!oidc) return;
    setError(null);
    beginSignIn(oidc).catch((e) => setError(`Could not start SSO: ${(e as Error).message}.`));
  };

  return (
    <div className="flex min-h-[400px] items-center justify-center p-6">
      <div className="w-full max-w-sm rounded-2xl border border-edge bg-panel p-6 shadow-card">
        <h1 className="text-lg font-semibold text-slate-900">Sign in to PerspectiveGraph</h1>
        <p className="mt-1 text-[13px] text-slate-500">
          This instance requires authentication
          {config.mode === "oidc" ? " (SSO)" : config.mode === "both" ? " (SSO or token)" : ""}.
        </p>
        {/* Above both ways in: what it says is about either of them. */}
        {error && (
          <p role="alert" className="mt-3 text-[13px] text-flag">
            {error}
          </p>
        )}

        {ssoAvailable && (
          <button
            onClick={ssoLogin}
            className="mt-4 w-full rounded-lg bg-accent px-3 py-2 text-sm font-medium text-panel transition hover:opacity-90"
          >
            Sign in with SSO
          </button>
        )}

        {wrongAccount && oidc?.logoutUrl && (
          // The provider still knows this account, so signing in again would pick it by itself.
          <button
            onClick={() => void signOut()}
            className="mt-2 w-full rounded-lg border border-edge bg-ink px-3 py-2 text-sm font-medium text-slate-700 transition hover:border-accent/50"
          >
            Use another account
          </button>
        )}

        {ssoAvailable && (
          <div className="my-4 flex items-center gap-3 text-[12px] text-slate-500">
            <span className="h-px flex-1 bg-edge" />
            or use a token
            <span className="h-px flex-1 bg-edge" />
          </div>
        )}

        <label className="mt-2 block text-[12px] font-medium text-slate-600">API or access token</label>
        <input
          type="password"
          value={token}
          onChange={(e) => {
            setToken(e.target.value);
            setError(null);
          }}
          onKeyDown={(e) => e.key === "Enter" && submitToken()}
          placeholder="Bearer token"
          className="mt-1 w-full rounded-lg border border-edge bg-ink px-3 py-2 text-sm text-slate-800 outline-hidden focus:border-accent"
          autoFocus={!ssoAvailable}
        />
        <button
          onClick={submitToken}
          className="mt-3 w-full rounded-lg border border-edge bg-ink px-3 py-2 text-sm font-medium text-slate-700 transition hover:border-accent/50"
        >
          Continue
        </button>

        <p className="mt-4 text-[12px] leading-relaxed text-slate-500">
          The token is stored only in this tab (sessionStorage) and sent as a Bearer credential. It is never
          written to disk or the bundle.
        </p>
      </div>
    </div>
  );
}

// whyTurnedAway puts the engine's reason into the reader's next step. An engine older than
// the reasons (1.45.0) gives none, and gets the sentence that covers them all.
function whyTurnedAway(why: ApiError, viaSso: boolean): string {
  switch (why.code) {
    case "expired_credential":
      return "This sign-in has expired. Sign in again to carry on where you were. A pasted token that has expired has to be replaced by a new one.";
    case "insufficient_role":
      return "You are signed in, but your account has no role on this instance. Ask whoever runs it to give you one.";
    case "no_tenant":
      return "You are signed in, but your account belongs to no tenant of this instance. Ask whoever runs it to put you in one.";
  }
  return viaSso
    ? "The identity provider signed you in, but this instance did not accept the token it issued. Whoever runs it finds the reason in the engine's log."
    : "That credential was not accepted. It may be mistyped, expired or revoked.";
}

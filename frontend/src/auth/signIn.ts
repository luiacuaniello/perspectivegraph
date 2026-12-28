// The SSO sign-in: leave for the identity provider, come back, and hold a token.
//
// With a token endpoint it is the OIDC Authorization Code flow with PKCE (pkce.ts). Without
// one the provider returns the token itself, in the address's fragment. Either way what
// comes back is taken only as the answer to a sign-in this tab started: an address that
// carries a code or a token is something anyone can send.

import { codeChallenge, generateCodeVerifier, randomString } from "./pkce";

const PENDING_KEY = "pg-signin";

interface Pending {
  state: string;
  // The page the person was on: a link to one route, or to one commit's verdict. The
  // provider sends everybody back to the bare address.
  returnTo: string;
  // This side of the code exchange; absent when the provider returns the token itself.
  exchange?: { verifier: string; tokenUrl: string; clientId: string; redirectUri: string };
}

export interface OidcParams {
  authorizeUrl?: string | null;
  tokenUrl?: string | null;
  clientId?: string | null;
  scopes?: string | null;
}

// What a provider may add to the address on the way back.
const RETURNED = ["code", "state", "session_state", "iss", "scope", "error", "error_description", "error_uri"];

// beginSignIn remembers what the way back needs and leaves for the provider.
export async function beginSignIn(
  oidc: OidcParams,
  leave: (url: string) => void = (url) => window.location.assign(url),
): Promise<void> {
  const clientId = oidc.clientId || "";
  const redirectUri = window.location.origin + window.location.pathname;
  const pending: Pending = { state: randomString(32), returnTo: window.location.hash };
  // set, not a query pasted after a "?": some providers' authorize addresses carry one. A
  // provider behind the dashboard's own address may be given as a path; anything else has to
  // be a whole address, or the way out ends on this same page without a word.
  const at = oidc.authorizeUrl || "";
  const url = at.startsWith("/") ? new URL(at, window.location.origin) : new URL(at);
  const ask = (params: Record<string, string>) =>
    Object.entries(params).forEach(([name, value]) => url.searchParams.set(name, value));

  ask({ client_id: clientId, redirect_uri: redirectUri, scope: oidc.scopes || "openid", state: pending.state });
  if (oidc.tokenUrl) {
    if (!globalThis.crypto?.subtle) {
      throw new Error("browsers allow it only over HTTPS, or on localhost. Open the dashboard at its https:// address");
    }
    const verifier = generateCodeVerifier();
    pending.exchange = { verifier, tokenUrl: oidc.tokenUrl, clientId, redirectUri };
    ask({ response_type: "code", code_challenge: await codeChallenge(verifier), code_challenge_method: "S256" });
  } else {
    ask({ response_type: "token", nonce: randomString(32) });
  }
  sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending));
  leave(url.toString());
}

// finishSignIn reads what the provider put in the address and returns the token it stands
// for: null when the address carries no answer, and an error saying what went wrong when it
// carries one that gives no token. It leaves the address as it was before the sign-in, so
// a reload does not send the answer again and the person is back on their page.
export async function finishSignIn(): Promise<string | null> {
  const url = new URL(window.location.href);
  const fragment = new URLSearchParams(url.hash.slice(1));
  const answer = ["code", "error"].some((p) => url.searchParams.has(p))
    ? url.searchParams
    : ["access_token", "error"].some((p) => fragment.has(p))
      ? fragment
      : null;
  if (!answer) return null;

  const said = Object.fromEntries(answer);
  const pending = takePending();
  const ours = !!pending && !!pending.state && pending.state === said.state;
  RETURNED.forEach((p) => url.searchParams.delete(p));
  url.hash = ours ? pending.returnTo : "";
  // The whole address: a path that starts with two slashes, alone, names another host.
  window.history.replaceState(null, "", url);

  // Nothing an address says is repeated on the page unless this tab asked the question.
  if (!ours) throw new Error("the answer does not belong to a sign-in this tab started. Sign in again from here");
  if (said.error) throw new Error(`the identity provider refused it: ${inItsWords(said)}`);
  if (!pending.exchange) {
    if (!said.access_token) throw new Error("the identity provider sent no token");
    return checkable(said.access_token);
  }
  if (!said.code) throw new Error("the identity provider sent no code");
  return checkable(await exchangeCode(said.code, pending.exchange));
}

// checkable refuses a token the engine could only turn away: Auth0 asked for no audience,
// and Google always, send a string that means something to them alone. Said here, where the
// setting is still in mind; the engine's log has nothing to say about it.
function checkable(token: string): string {
  if (token.split(".").length !== 3) {
    throw new Error(
      "the identity provider sent an access token this instance cannot check: it has to be a JWT issued for OIDC_AUDIENCE",
    );
  }
  return token;
}

async function exchangeCode(code: string, mine: NonNullable<Pending["exchange"]>): Promise<string> {
  let res: Response;
  try {
    res = await fetch(mine.tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: mine.redirectUri,
        client_id: mine.clientId,
        code_verifier: mine.verifier,
      }).toString(),
    });
  } catch {
    // The browser does not say which it was, and both are settings somebody has to make.
    throw new Error(
      `this page could not reach the identity provider's token endpoint. Either the provider does not accept ` +
        `requests from ${window.location.origin} (its "web origins" or CORS setting), or the dashboard's own ` +
        `Content-Security-Policy does not allow that address (OIDC_TOKEN_URL on the dashboard's server, or the ` +
        `connect-src of a config of your own)`,
    );
  }
  const body = (await res.json().catch(() => ({}))) as Record<string, string | undefined>;
  if (!res.ok) throw new Error(`the identity provider refused the code (${res.status}): ${inItsWords(body)}`);
  if (!body.access_token) throw new Error("the identity provider's answer holds no access token");
  return body.access_token;
}

// inItsWords is the provider's own account of an error (RFC 6749), kept to a readable length.
function inItsWords(said: Record<string, string | undefined>): string {
  const words = [said.error_description, said.error && `(${said.error})`].filter(Boolean).join(" ");
  return (words || "it gave no reason").slice(0, 300);
}

function takePending(): Pending | null {
  try {
    const raw = sessionStorage.getItem(PENDING_KEY);
    sessionStorage.removeItem(PENDING_KEY);
    return raw ? (JSON.parse(raw) as Pending) : null;
  } catch {
    return null;
  }
}

// Proof Key for Code Exchange (RFC 7636), for the dashboard's SSO sign-in (signIn.ts).
//
// PKCE lets a public client (a browser SPA with no secret) exchange an
// authorization code safely: the client sends a hash of a random verifier on the
// way out, and the verifier itself on the token exchange, so an intercepted code
// is useless without it.

function base64url(bytes: ArrayBuffer): string {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (const b of arr) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// randomString returns a URL-safe high-entropy string of the given length.
export function randomString(len = 64): string {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return base64url(arr.buffer).slice(0, len);
}

// generateCodeVerifier returns a PKCE code_verifier (43–128 URL-safe chars).
export function generateCodeVerifier(): string {
  return randomString(64);
}

// codeChallenge derives the S256 code_challenge = BASE64URL(SHA-256(verifier)).
export async function codeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(digest);
}

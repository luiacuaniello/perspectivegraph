package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/secwatch"
)

func TestRequireRoleLockout(t *testing.T) {
	ts := NewTokenStore("admin-tok:admin")
	guard := secwatch.New(2, time.Minute, time.Minute, func(string, int) {})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := RequireRole(ts, RoleViewer, audit.Nop{}, guard, nil, next)

	call := func(token, remote string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.RemoteAddr = remote
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Two different guesses from one IP (different source ports) → 401, and the 2nd
	// trips the threshold. The first may come back as often as it likes: a revoked token
	// in a script or an open tab is one wrong credential, not a search for the right one.
	for range 5 {
		if c := call("wrong", "10.0.0.9:1111"); c != http.StatusUnauthorized {
			t.Fatalf("the same bad credential again = %d, want 401", c)
		}
	}
	if c := call("wrong-too", "10.0.0.9:2222"); c != http.StatusUnauthorized {
		t.Fatalf("2nd bad attempt = %d, want 401", c)
	}
	// Now that IP is locked - even a VALID token is refused with 429.
	if c := call("admin-tok", "10.0.0.9:3333"); c != http.StatusTooManyRequests {
		t.Fatalf("locked IP with valid token = %d, want 429", c)
	}
	// A different IP is unaffected.
	if c := call("admin-tok", "10.0.0.42:4444"); c != http.StatusOK {
		t.Fatalf("different IP = %d, want 200", c)
	}
}

// TestLockoutIgnoresAnonymousAndInsufficientRole pins that the brute-force lockout
// only counts *rejected credentials*: a flood of anonymous requests (no token) or
// of valid-token-but-insufficient-role requests must NOT lock the IP out - so a
// login-gated dashboard polling before sign-in can't trip the lockout on itself.
func TestLockoutIgnoresAnonymousAndInsufficientRole(t *testing.T) {
	ts := NewTokenStore("viewer-tok:viewer,admin-tok:admin")
	guard := secwatch.New(2, time.Minute, time.Minute, func(string, int) {})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := RequireRole(ts, RoleAdmin, audit.Nop{}, guard, nil, next) // endpoint needs admin

	call := func(token, remote string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.RemoteAddr = remote
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Anonymous (no credential) flood, well over the threshold - must stay 401, never 429.
	for i := 0; i < 5; i++ {
		if c := call("", "10.1.0.1:1000"); c != http.StatusUnauthorized {
			t.Fatalf("anon #%d = %d, want 401 (never counted/locked)", i, c)
		}
	}
	// Valid token but insufficient role (viewer < admin) flood - also must not count.
	for i := 0; i < 5; i++ {
		if c := call("viewer-tok", "10.1.0.1:2000"); c != http.StatusForbidden {
			t.Fatalf("insufficient-role #%d = %d, want 403 (never counted/locked)", i, c)
		}
	}
	// The IP is NOT locked: a sufficient credential still gets through.
	if c := call("admin-tok", "10.1.0.1:3000"); c != http.StatusOK {
		t.Fatalf("IP must not be locked by anon/insufficient floods, got %d, want 200", c)
	}
}

func TestHMACPerTenant(t *testing.T) {
	v := NewHMACVerifier(map[string]string{"acme": "acme-secret", DefaultTenant: "default-secret"}, 1<<20, nil)
	got := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = PrincipalFromContext(r.Context()).Tenant
		w.WriteHeader(http.StatusAccepted)
	})
	h := v.Require(audit.Nop{}, next)
	body := `{"source":"trivy"}`
	// v2, the signature the default accepts; each request is signed a second apart, so no
	// case below is refused as a replay of another rather than for what it tests.
	at := time.Now()
	sign := func(req *http.Request, secret string) {
		at = at.Add(time.Second)
		req.Header.Set(TimestampHeader, strconv.FormatInt(at.Unix(), 10))
		req.Header.Set(SignatureV2Header, SignV2(secret, at.Unix(), req.Method, req.URL.EscapedPath(), req.URL.Query(), []byte(body)))
	}

	// correct signature for acme + X-Tenant: acme → 202, principal tenant = acme
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader(body))
	req.Header.Set(TenantHeader, "acme")
	sign(req, "acme-secret")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || got != "acme" {
		t.Errorf("acme signed: code=%d tenant=%q, want 202/acme", rec.Code, got)
	}

	// acme's secret used for the default tenant → 401 (tenant isolation)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader(body))
	sign(req, "acme-secret") // no X-Tenant → default
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("cross-tenant secret: got %d, want 401", rec.Code)
	}

	// unknown tenant → 401
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader(body))
	req.Header.Set(TenantHeader, "ghost")
	sign(req, "x")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown tenant: got %d, want 401", rec.Code)
	}
}

// auditCalls is an audit.Recorder that keeps what it is given.
type auditCalls []auditCall

type auditCall struct {
	action, tenant string
	fields         map[string]any
}

func (a *auditCalls) Record(_ context.Context, action, _, _, tenant string, fields map[string]any) {
	*a = append(*a, auditCall{action: action, tenant: tenant, fields: fields})
}

// A tenant no one configured is the caller's word, not a tenant: its denial goes to the
// system's audit chain, with the name it claimed among its fields. Recorded as the
// record's tenant, every name anyone made up - signed or not - would open an audit chain of
// its own.
func TestAnUnknownTenantIsDeniedInTheSystemChain(t *testing.T) {
	v := NewHMACVerifier(map[string]string{"acme": "acme-secret"}, 1<<20, nil)
	var calls auditCalls
	h := v.Require(&calls, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	req := httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader(`{}`))
	req.Header.Set(TenantHeader, "Ghost-Corp")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(calls) != 1 {
		t.Fatalf("recorded %d calls, want the one denial", len(calls))
	}
	if c := calls[0]; c.action != "auth.deny" || c.tenant != "" || c.fields["tenant"] != "ghost_corp" {
		t.Fatalf("recorded %+v, want auth.deny in the system chain naming the tenant claimed", c)
	}
}

func authToken(ts *TokenStore, tok string) (Principal, bool) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	return ts.Authenticate(r)
}

func TestTokenStoreRoleAndTenant(t *testing.T) {
	ts := NewTokenStore("read:viewer, admin:admin:globex, junk, bad:notarole")
	if p, ok := authToken(ts, "read"); !ok || p.Role != RoleViewer || p.Tenant != DefaultTenant {
		t.Errorf("read token = %+v ok=%v, want viewer/default", p, ok)
	}
	if p, ok := authToken(ts, "admin"); !ok || p.Role != RoleAdmin || p.Tenant != "globex" {
		t.Errorf("admin token = %+v ok=%v, want admin/globex", p, ok)
	}
	if _, ok := authToken(ts, "junk"); ok {
		t.Error("malformed entry (no role) should not authenticate")
	}
	if _, ok := authToken(ts, "bad"); ok {
		t.Error("entry with an unknown role should not authenticate")
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Tenant-Seen", PrincipalFromContext(r.Context()).Tenant)
		w.WriteHeader(http.StatusOK)
	})
	// admin token, admin required → ok, tenant globex on context
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer admin")
	RequireRole(ts, RoleAdmin, audit.Nop{}, nil, nil, next).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Tenant-Seen") != "globex" {
		t.Errorf("admin: code=%d tenant=%q, want 200/globex", rec.Code, rec.Header().Get("X-Tenant-Seen"))
	}
	// viewer token, admin required → 403: the credential is good, the role is not
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer read")
	RequireRole(ts, RoleAdmin, audit.Nop{}, nil, nil, next).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("viewer/admin: got %d, want 403", rec.Code)
	}
}

func TestTokenLifecycleHashingAndApps(t *testing.T) {
	secret := "s3cr3t-token"
	hash := sha256Hex(secret)
	// A hashed, tenant+app-scoped admin with a future expiry, plus an expired one.
	spec := "sha256$" + hash + ":admin:globex:2099-12-31:payments|web, old:viewer::2000-01-01"
	ts := NewTokenStore(spec)
	ts.now = func() time.Time { return time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC) }

	// Authenticates with the RAW secret (only the hash is in config) and carries
	// role, tenant, and the app allowlist.
	p, ok := authToken(ts, secret)
	if !ok {
		t.Fatal("hashed token should authenticate with the raw secret")
	}
	if p.Role != RoleAdmin || p.Tenant != "globex" {
		t.Errorf("principal = %+v, want admin/globex", p)
	}
	if len(p.Apps) != 2 || p.Apps[0] != "payments" || p.Apps[1] != "web" {
		t.Errorf("apps = %v, want [payments web]", p.Apps)
	}
	// The stored hash itself is not a usable credential.
	if _, ok := authToken(ts, "sha256$"+hash); ok {
		t.Error("the stored hash must not be accepted as a token")
	}
	// Expiry is enforced.
	if _, ok := authToken(ts, "old"); ok {
		t.Error("expired token (2000-01-01) must be rejected")
	}
	ts.now = func() time.Time { return time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC) }
	if _, ok := authToken(ts, "old"); !ok {
		t.Error("token should be valid before its expiry date")
	}
}

func TestJWTAuthenticator(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-key-1"

	// minimal JWKS endpoint serving the public key
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{"kty": "RSA", "kid": kid, "n": n, "e": e}},
		})
	}))
	defer jwks.Close()

	authn := NewJWTAuthenticator(JWTConfig{
		JWKSURL: jwks.URL, Issuer: "https://idp.example", Audience: "perspectivegraph",
	})
	if !authn.Enabled() {
		t.Fatal("JWT authenticator should be enabled with a JWKS URL")
	}

	mint := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	good := mint(jwt.MapClaims{
		"iss": "https://idp.example", "aud": "perspectivegraph", "sub": "alice",
		"role": "operator", "tenant": "acme", "exp": time.Now().Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer "+good)
	p, ok := authn.Authenticate(req)
	if !ok {
		t.Fatal("valid JWT should authenticate")
	}
	if p.Role != RoleOperator || p.Tenant != "acme" || p.Subject != "jwt:alice" {
		t.Errorf("principal = %+v, want operator/acme/jwt:alice", p)
	}

	// wrong audience → reject
	badAud := mint(jwt.MapClaims{
		"iss": "https://idp.example", "aud": "someone-else", "sub": "alice",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	req = httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer "+badAud)
	if _, ok := authn.Authenticate(req); ok {
		t.Error("JWT with wrong audience must be rejected")
	}

	// expired → reject
	expired := mint(jwt.MapClaims{
		"iss": "https://idp.example", "aud": "perspectivegraph", "sub": "alice",
		"exp": time.Now().Add(-time.Hour).Unix(),
	})
	req = httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer "+expired)
	if _, ok := authn.Authenticate(req); ok {
		t.Error("expired JWT must be rejected")
	}
}

// TestJWKSRefetchOnKeyRotation pins the rotation behavior: an unknown kid (the
// IdP rotated signing keys) triggers a JWKS refetch so freshly-signed tokens keep
// working - but not within jwksMinRefetch of the last fetch, so a flood of bogus
// kids can't amplify into a JWKS-fetch storm.
func TestJWKSRefetchOnKeyRotation(t *testing.T) {
	type keyset struct {
		key *rsa.PrivateKey
		kid string
	}
	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[keyset]
	cur.Store(&keyset{keyA, "key-a"})

	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ks := cur.Load()
		n := base64.RawURLEncoding.EncodeToString(ks.key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(ks.key.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{"kty": "RSA", "kid": ks.kid, "n": n, "e": e}},
		})
	}))
	defer jwks.Close()

	authn := NewJWTAuthenticator(JWTConfig{JWKSURL: jwks.URL, Issuer: "https://idp.example", Audience: "perspectivegraph"})
	mint := func(key *rsa.PrivateKey, kid string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://idp.example", "aud": "perspectivegraph", "sub": "alice",
			"role": "viewer", "exp": time.Now().Add(time.Hour).Unix(),
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	authOK := func(raw string) bool {
		req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		_, ok := authn.Authenticate(req)
		return ok
	}

	// Key A authenticates and populates the cache.
	if !authOK(mint(keyA, "key-a")) {
		t.Fatal("token signed with the current key must authenticate")
	}
	// IdP rotates to key B. Within the rate-limit window the new kid isn't refetched.
	cur.Store(&keyset{keyB, "key-b"})
	if authOK(mint(keyB, "key-b")) {
		t.Error("within jwksMinRefetch, an unknown kid must NOT trigger a refetch (anti-spam)")
	}
	// After the window lapses, the unknown kid triggers a refetch and the rotated key works.
	authn.keys.mu.Lock()
	authn.keys.fetched = time.Now().Add(-2 * jwksMinRefetch)
	authn.keys.mu.Unlock()
	if !authOK(mint(keyB, "key-b")) {
		t.Error("after jwksMinRefetch, a rotated signing key must be picked up via refetch")
	}
}

func TestChainTriesEach(t *testing.T) {
	ts := NewTokenStore("tok:viewer")
	chain := Chain{ts, &JWTAuthenticator{cfg: JWTConfig{}}} // jwt disabled (no JWKS)
	if !chain.Enabled() {
		t.Fatal("chain should be enabled when any member is")
	}
	req := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if p, ok := chain.Authenticate(req); !ok || p.Role != RoleViewer {
		t.Errorf("chain auth = %+v,%v, want viewer/true", p, ok)
	}
}

// The lockout must not be steerable by the caller.
//
// It used to key on the first entry of X-Forwarded-For, taken unconditionally. Rotating
// that header therefore produced a fresh key per attempt and the lockout never fired -
// demonstrated against a running instance: twelve failed logins passed unblocked where
// six from a fixed source were blocked.
func TestRotatingForwardedForDoesNotEvadeTheLockout(t *testing.T) {
	ts := NewTokenStore("good-token:admin")
	guard := secwatch.New(2, time.Minute, time.Minute, func(string, int) {})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// No trusted proxy configured - the default posture.
	h := RequireRole(ts, RoleAdmin, audit.Nop{}, guard, nil, next)

	locked := false
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.9:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i)) // a new "client" each time
		req.Header.Set("Authorization", fmt.Sprintf("Bearer wrong-guess-%d", i))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("six failed attempts with a rotating X-Forwarded-For never tripped the lockout - brute force is unbounded")
	}
}

// The same header let an attacker aim the lockout: the guard runs BEFORE authentication,
// so locking a victim's address rejects that victim's valid credentials too.
func TestForwardedForCannotLockOutSomeoneElse(t *testing.T) {
	ts := NewTokenStore("good-token:admin")
	guard := secwatch.New(2, time.Minute, time.Minute, func(string, int) {})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := RequireRole(ts, RoleAdmin, audit.Nop{}, guard, nil, next)

	// The attacker fails repeatedly while claiming to be the victim.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.9:5555"
		req.Header.Set("X-Forwarded-For", "198.51.100.50") // the victim
		req.Header.Set("Authorization", fmt.Sprintf("Bearer wrong-guess-%d", i))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// The victim, with a VALID credential, must still be served.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.50:4444"
	req.Header.Set("Authorization", "Bearer good-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusTooManyRequests {
		t.Fatal("an attacker locked out a third party by naming them in X-Forwarded-For")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("the victim's valid credential got %d, want 200", rec.Code)
	}
}

// Group -> role mapping. This is where SSO stops being a login and becomes access
// control: Okta and Entra hand out `groups`, not a bespoke `role`, so before this every
// SSO subject arrived with no role and saw nothing - and the fix lived inside an IdP
// this project does not own.
func TestJWTGroupRoleMapping(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-key-1"
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{"kty": "RSA", "kid": kid, "n": n, "e": e}},
		})
	}))
	defer jwks.Close()

	mint := func(extra jwt.MapClaims) string {
		claims := jwt.MapClaims{
			"iss": "https://idp.example", "aud": "perspectivegraph", "sub": "alice",
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		for k, v := range extra {
			claims[k] = v
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	mapping, errs := ParseGroupRoles("pg-viewers=viewer, pg-admins=admin")
	if len(errs) != 0 {
		t.Fatalf("mapping did not parse: %v", errs)
	}

	cases := []struct {
		name   string
		cfg    JWTConfig
		claims jwt.MapClaims
		want   Role
	}{
		{"a mapped group grants its role", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{"groups": []any{"pg-viewers"}}, RoleViewer},
		{"the highest of several mapped groups wins", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{"groups": []any{"pg-viewers", "pg-admins"}}, RoleAdmin},
		{"an unmapped group grants nothing", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{"groups": []any{"everyone", "sales"}}, RoleNone},
		// The claim is often a delimited string rather than an array, depending on the
		// IdP and how the scope was configured. Both are the same fact.
		{"groups as a delimited string", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{"groups": "sales pg-admins"}, RoleAdmin},
		// Some directories namespace the claim; the name has to be configurable or the
		// mapping is unusable exactly where it is most needed.
		{"a custom groups claim name", JWTConfig{GroupsClaim: "https://acme/groups", GroupRoles: mapping},
			jwt.MapClaims{"https://acme/groups": []any{"pg-admins"}}, RoleAdmin},
		// Entra sends the app roles of a user as a list in "roles". The manual has them read as
		// groups: a list in the claim of the role is no role.
		{"an app role, read as a group", JWTConfig{GroupsClaim: "roles", GroupRoles: mapping},
			jwt.MapClaims{"roles": []any{"pg-admins"}}, RoleAdmin},
		{"an app role, read as the role", JWTConfig{RoleClaim: "roles"},
			jwt.MapClaims{"roles": []any{"admin"}}, RoleNone},
		{"a custom role claim name", JWTConfig{RoleClaim: "pg_role"},
			jwt.MapClaims{"pg_role": "operator"}, RoleOperator},
		// Both sources come from the same signed token, so the higher grant is the
		// subject's real entitlement rather than a conflict to arbitrate.
		{"role claim and groups together take the higher", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{"role": "viewer", "groups": []any{"pg-admins"}}, RoleAdmin},
		// The load-bearing default: authenticating proves identity, not entitlement to
		// read a map of how to attack the organisation.
		{"no role and no mapped group is no access", JWTConfig{GroupRoles: mapping},
			jwt.MapClaims{}, RoleNone},
		{"a default role is honoured when an operator sets one", JWTConfig{DefaultRole: RoleViewer},
			jwt.MapClaims{}, RoleViewer},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.JWKSURL, cfg.Issuer, cfg.Audience = jwks.URL, "https://idp.example", "perspectivegraph"
			req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
			req.Header.Set("Authorization", "Bearer "+mint(tc.claims))
			p, ok := NewJWTAuthenticator(cfg).Authenticate(req)
			if !ok {
				t.Fatal("a validly signed token was rejected")
			}
			if p.Role != tc.want {
				t.Errorf("role = %s, want %s", p.Role, tc.want)
			}
		})
	}
}

// The mapping is operator input, and a typo in it must not read as a working config.
func TestParseGroupRoles(t *testing.T) {
	m, errs := ParseGroupRoles("a=admin, b=viewer ,, c=operator")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if m["a"] != RoleAdmin || m["b"] != RoleViewer || m["c"] != RoleOperator {
		t.Errorf("parsed %v", m)
	}

	m, errs = ParseGroupRoles("good=admin,typo=administrator,nosep")
	if len(m) != 1 || m["good"] != RoleAdmin {
		t.Errorf("a bad entry took a good one with it: %v", m)
	}
	if len(errs) != 2 {
		t.Fatalf("want both bad entries reported, got %v", errs)
	}
	if !strings.Contains(strings.Join(errs, " "), "administrator") {
		t.Errorf("the error does not name the offending value: %v", errs)
	}
}

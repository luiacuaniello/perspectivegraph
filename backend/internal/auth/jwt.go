package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	tnt "github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// JWTConfig configures OIDC/JWT authentication.
//
// Issuer and Audience are structurally optional here - this type cannot enforce them,
// and leaving them empty simply skips the corresponding check - but the binary REFUSES
// TO START if JWKSURL is set without both (see checkAuthConfig in cmd/perspectivegraph).
// They are not a recommendation. Skipping audience validation means accepting any token
// the IdP ever minted, including tokens issued to a different relying party sharing the
// same JWKS: another application's user silently becomes this one's, carrying whatever
// role and tenant claims their token happens to hold.
type JWTConfig struct {
	JWKSURL string // OIDC JWKS endpoint (RSA and EC public keys)
	// Issuer and Audience are REQUIRED whenever JWKSURL is set; the startup gate
	// enforces it. See the type comment for what skipping them actually costs.
	Issuer      string // expected "iss"
	Audience    string // expected "aud"
	RoleClaim   string // claim holding the role (default "role")
	TenantClaim string // claim holding the tenant (default "tenant")
	AppsClaim   string // claim holding the application allowlist (default "apps")

	// GroupsClaim and GroupRoles map directory groups onto roles, because that is
	// where enterprise IdPs actually keep authorisation. Okta, Entra and Keycloak can be
	// told to send the groups the directory already has; a `role` claim takes a mapping
	// built for this one application. Without this, every SSO user arrived with no role
	// and saw nothing, and the fix lived in a system this project does not own.
	//
	// GroupRoles is group -> role. A subject in several mapped groups gets the
	// HIGHEST role among them, which is what group membership already means to the
	// people who grant it: adding someone to the admins group is not expected to be
	// undone by their also being in viewers.
	GroupsClaim string // claim holding the group list (default "groups")
	GroupRoles  map[string]Role

	// DefaultRole is the role for a token that matches nothing above. It stays
	// RoleNone unless an operator sets it: authenticating at the IdP proves who
	// someone is, not that they may read a map of how to attack the organisation.
	// Granting everyone the IdP admits a role has to be a decision somebody makes.
	DefaultRole Role

	// RequireTenant refuses a token that names no tenant. It is set when the deployment
	// serves more than one: there the default tenant is a tenant like the others, and a
	// subject the IdP did not place in one would otherwise read the default tenant's graph.
	RequireTenant bool
}

// JWTAuthenticator verifies RSA- and ECDSA-signed JWTs against a cached JWKS and maps the
// claims to a Principal.
type JWTAuthenticator struct {
	cfg            JWTConfig
	keys           *jwksCache
	warnedNoTenant atomic.Bool
	// When explain last wrote, in Unix seconds: of tokens the provider signed, and of others.
	explainedSigned, explainedOther atomic.Int64
	explainedNoRole                 atomic.Int64 // and explainNoRole
}

func NewJWTAuthenticator(cfg JWTConfig) *JWTAuthenticator {
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "role"
	}
	if cfg.TenantClaim == "" {
		cfg.TenantClaim = "tenant"
	}
	if cfg.AppsClaim == "" {
		cfg.AppsClaim = "apps"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	return &JWTAuthenticator{cfg: cfg, keys: newJWKSCache(cfg.JWKSURL)}
}

func (j *JWTAuthenticator) Enabled() bool { return j.cfg.JWKSURL != "" }

func (j *JWTAuthenticator) Authenticate(r *http.Request) (Principal, bool) {
	p, _, ok := j.resolve(r)
	return p, ok
}

// clockSkew is how far the identity provider's clock and this one may disagree. Without it
// a token whose "nbf" is the second it was minted is refused right after the sign-in by a
// machine that runs a little behind.
const clockSkew = 30 * time.Second

func (j *JWTAuthenticator) resolve(r *http.Request) (Principal, refusal, bool) {
	raw := bearer(r)
	// JWTs have three dot-separated parts; skip opaque static tokens cheaply.
	if raw == "" || len(splitN(raw, '.')) != 3 {
		return Principal{}, refusedUnknown, false
	}

	claims := jwt.MapClaims{}
	// Asymmetric algorithms only: RSA, and ECDSA for identity providers that sign with
	// EC keys (ES256 is a common default). Never HS* - the JWKS is public - and never
	// "none". keyfunc also checks each algorithm against its key's type and curve.
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}),
		jwt.WithLeeway(clockSkew),
	}
	if j.cfg.Issuer != "" {
		opts = append(opts, jwt.WithIssuer(j.cfg.Issuer))
	}
	if j.cfg.Audience != "" {
		opts = append(opts, jwt.WithAudience(j.cfg.Audience))
	}
	tok, err := jwt.ParseWithClaims(raw, claims, j.keys.keyfunc(r.Context()), opts...)
	if err != nil || !tok.Valid {
		why := whyRefused(err)
		if why == refusedUnknown || why == refusedEarly {
			j.explain(err, claims)
		}
		if errors.Is(err, jwt.ErrTokenInvalidClaims) { // past the signature: the provider says who it is
			return Principal{Subject: subjectOf(claims)}, why, false
		}
		return Principal{}, why, false
	}

	role := j.roleFrom(claims)
	if role == RoleNone {
		j.explainNoRole(claims)
	}
	tenant := DefaultTenant
	if v, ok := claims[j.cfg.TenantClaim].(string); ok && v != "" {
		tenant = tnt.Normalize(v)
	} else if j.cfg.RequireTenant {
		if j.warnedNoTenant.CompareAndSwap(false, true) {
			slog.Warn("OIDC token refused: it names no tenant, and this deployment serves several. Set the claim "+
				"in the IdP for every user - \"default\" for the default tenant's", "claim", j.cfg.TenantClaim)
		}
		return Principal{Subject: subjectOf(claims)}, refusedNoTenant, false
	}
	return Principal{Subject: subjectOf(claims), Role: role, Tenant: tenant, Apps: parseAppsClaim(claims[j.cfg.AppsClaim])}, refusedUnknown, true
}

// subjectOf is who a signed token is about, as the audit log has it.
func subjectOf(claims jwt.MapClaims) string {
	sub, _ := claims["sub"].(string)
	if sub == "" {
		sub = "jwt"
	}
	return "jwt:" + sub
}

// whyRefused reads the reason out of a verification error. The library checks the signature
// before the claims and then reports every claim that fails, so a token whose only fault is
// its dates is one this identity provider signed for this audience.
func whyRefused(err error) refusal {
	if errors.Is(err, errKeysOutOfReach) {
		return refusedUnverified
	}
	for _, other := range []error{jwt.ErrTokenInvalidIssuer, jwt.ErrTokenInvalidAudience, jwt.ErrTokenRequiredClaimMissing, jwt.ErrInvalidType} {
		if errors.Is(err, other) {
			return refusedUnknown
		}
	}
	switch early, expired := errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenExpired); {
	case early == expired: // neither, or a token that ends before it starts
		return refusedUnknown
	case early:
		return refusedEarly
	}
	return refusedExpired
}

// explain logs why a token was refused. The answer says only that it was, and the person who
// reads "not accepted" right after a good sign-in cannot tell a wrong OIDC_AUDIENCE from a
// wrong OIDC_ISSUER or OIDC_JWKS_URL, the usual mistakes of a first SSO setup.
//
// Once a minute and cut short, because anybody can send a token. The provider's own tokens
// have a minute of their own: nobody else can produce one, so a script that keeps sending
// something else does not use up the line that names the setting.
func (j *JWTAuthenticator) explain(err error, claims jwt.MapClaims) {
	signed := errors.Is(err, jwt.ErrTokenInvalidClaims)
	explained := &j.explainedOther
	if signed {
		explained = &j.explainedSigned
	}
	if !onceAMinute(explained) {
		return
	}
	about := []any{"reason", fmt.Sprintf("%.300s", err)}
	if signed {
		// Past the signature: these are the identity provider's words, not a stranger's.
		about = append(about, "iss", claims["iss"], "want_iss", j.cfg.Issuer, "aud", claims["aud"], "want_aud", j.cfg.Audience)
	}
	slog.Warn("OIDC token refused", about...)
}

// onceAMinute reports whether the last time it said yes is a minute ago.
func onceAMinute(at *atomic.Int64) bool {
	now, last := time.Now().Unix(), at.Load()
	return now-last >= 60 && at.CompareAndSwap(last, now)
}

// explainNoRole logs why somebody the provider vouches for gets nothing here: what the token has
// where the role and the groups are looked for, and the names of its claims. Never a value: those
// are about a person. A list where a role is expected, or a claim of another name, are the usual
// mistakes of a first SSO setup.
func (j *JWTAuthenticator) explainNoRole(claims jwt.MapClaims) {
	if !onceAMinute(&j.explainedNoRole) {
		return
	}
	slog.Warn("OIDC sign-in without a role: the role claim is not the text viewer, operator or admin, and no group is in OIDC_GROUP_ROLES",
		"role_claim", j.cfg.RoleClaim, "role_claim_is", shapeOf(claims[j.cfg.RoleClaim]),
		"groups_claim", j.cfg.GroupsClaim, "groups_claim_is", shapeOf(claims[j.cfg.GroupsClaim]),
		"group_roles", len(j.cfg.GroupRoles), "claims", fmt.Sprintf("%.300s", strings.Join(slices.Sorted(maps.Keys(claims)), " ")))
}

// shapeOf describes a claim without its value.
func shapeOf(claim any) string {
	switch v := claim.(type) {
	case nil:
		return "not in the token"
	case string:
		return "text"
	case []any:
		return fmt.Sprintf("a list of %d", len(v))
	}
	return "neither text nor a list"
}

// roleFrom resolves the role a token grants, from the role claim and the group claim
// together. The highest role any source grants wins, and nothing granting anything means
// DefaultRole - which is RoleNone unless an operator deliberately widened it.
//
// Both sources are read from the same signed token, so preferring one over the other
// would buy no security, only surprise: a subject who is in the admins group AND carries
// role=viewer is someone whose directory says admin, and the directory is what the
// people granting access actually edit.
func (j *JWTAuthenticator) roleFrom(claims jwt.MapClaims) Role {
	role := j.cfg.DefaultRole
	if v, ok := claims[j.cfg.RoleClaim].(string); ok {
		if parsed, ok := parseRole(v); ok && parsed > role {
			role = parsed
		}
	}
	if len(j.cfg.GroupRoles) == 0 {
		return role
	}
	for _, g := range parseAppsClaim(claims[j.cfg.GroupsClaim]) {
		if mapped, ok := j.cfg.GroupRoles[g]; ok && mapped > role {
			role = mapped
		}
	}
	return role
}

// parseAppsClaim accepts the apps allowlist as a JSON array of strings or as a
// single delimited string (comma/space/pipe-separated).
func parseAppsClaim(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		return strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ' ' || r == '|' })
	}
	return nil
}

func splitN(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// ── JWKS cache (minimal: RSA and EC keys) ───────────────────────────

type jwksCache struct {
	url    string
	client *http.Client // dedicated client with a timeout - never http.DefaultClient

	refreshMu sync.Mutex // serializes refreshes so a stale cache triggers one fetch, not a herd

	mu       sync.RWMutex
	keys     map[string]crypto.PublicKey // kid -> *rsa.PublicKey or *ecdsa.PublicKey
	fetched  time.Time                   // when the keys were last fetched
	failedAt time.Time                   // when a fetch last failed
	failure  error                       // and why
}

func newJWKSCache(url string) *jwksCache {
	// A hanging IdP must not stall the auth path: bound the JWKS fetch explicitly
	// (http.DefaultClient has no timeout).
	return &jwksCache{url: url, client: &http.Client{Timeout: 15 * time.Second}, keys: map[string]crypto.PublicKey{}}
}

const jwksTTL = time.Hour

// jwksMinRefetch rate-limits the refetch-on-unknown-kid path: when a token's kid
// isn't cached (the IdP rotated signing keys), we refetch the JWKS to pick up the
// new key promptly instead of rejecting valid tokens until the hour-long TTL
// lapses - but not more than once per this interval, so a flood of tokens bearing
// bogus kids can't turn the auth path into a JWKS-fetch amplifier.
const jwksMinRefetch = time.Minute

// jwksRetry is how long a failed fetch stands before the next one. Requests that need the
// keys meanwhile get the same failure at once: each used to wait its turn for a fetch of its
// own, fifteen seconds apiece when the IdP hangs.
const jwksRetry = 30 * time.Second

// jwksMaxAge is how long a key this IdP published stays good while it cannot be asked again.
// A key past its hour is refreshed first, so one the IdP withdrew goes as soon as the IdP
// answers; what this decides is only that an IdP down for a while does not sign everybody
// out of here. The tokens still end at their own time.
const jwksMaxAge = 24 * time.Hour

// jwksPatience is how long requests go on with the keys they have while one of them fetches
// the list again: just after its hour is up, and just after a fetch failed. At any other
// time they wait for that fetch. The hour is only looked at when a token arrives, so after a
// quiet night the first request finds a list twelve hours old, and whoever sent a second one
// beside it got in with a key the IdP had withdrawn the evening before.
const jwksPatience = 5 * time.Minute

// errKeysOutOfReach marks a token that could not be judged, as opposed to one judged bad.
var errKeysOutOfReach = errors.New("jwks: the identity provider's keys are out of reach")

// keyfunc returns a jwt.Keyfunc that resolves the signing key by "kid",
// refetching the JWKS on a cache miss or when stale.
func (c *jwksCache) keyfunc(ctx context.Context) jwt.Keyfunc {
	return func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		key, age, sinceFailure := c.get(kid)
		if key == nil || age > jwksTTL {
			usable := key != nil && age <= jwksMaxAge
			expected := age <= jwksTTL+jwksPatience || sinceFailure <= jwksPatience
			err := c.refreshOnce(ctx, !usable || !expected)
			// Read again after a failure too: the answer may have withdrawn the old keys and
			// brought none to replace them.
			key, _, _ = c.get(kid)
			if err != nil && (!usable || key == nil) {
				return nil, fmt.Errorf("%w: %w", errKeysOutOfReach, err)
			}
		}
		if key == nil {
			return nil, fmt.Errorf("jwks: no key for kid %q", kid)
		}
		if err := keyFitsAlg(key, token.Method.Alg()); err != nil {
			return nil, err
		}
		return key, nil
	}
}

// keyFitsAlg refuses a token whose algorithm does not match the key it names: RS* needs
// an RSA key, and ES256/384/512 an EC key on P-256/384/521. The JWT library refuses the
// same mismatches inside each signing method (measured); this keeps the rule where the
// key is chosen, so it does not rest on every method's implementation getting it right.
func keyFitsAlg(key crypto.PublicKey, alg string) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "RS") {
			return nil
		}
	case *ecdsa.PublicKey:
		want := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg]
		if want != "" && k.Curve.Params().Name == want {
			return nil
		}
	}
	return fmt.Errorf("jwks: key does not fit algorithm %q", alg)
}

// errRefreshing is refreshOnce's answer to a caller that would not wait for another's fetch.
var errRefreshing = errors.New("jwks: another request is fetching the keys")

// refreshOnce serializes concurrent refreshes: the first waiter fetches, the rest
// observe the now-fresh cache and return without a second network call. It is only
// reached on a cache miss (unknown kid) or past the TTL, so it refetches unless the JWKS
// was already pulled within jwksMinRefetch - that picks up rotated keys within a
// minute while still rate-limiting bogus-kid spam - or a fetch failed within jwksRetry.
//
// wait is false for a caller that holds a key it may go on with (jwksPatience): while an IdP
// hangs, one request waits out the timeout and the others do not.
func (c *jwksCache) refreshOnce(ctx context.Context, wait bool) error {
	if wait {
		c.refreshMu.Lock()
	} else if !c.refreshMu.TryLock() {
		return errRefreshing
	}
	defer c.refreshMu.Unlock()
	c.mu.RLock()
	recent := time.Since(c.fetched) <= jwksMinRefetch
	failing, failure := time.Since(c.failedAt) <= jwksRetry, c.failure
	c.mu.RUnlock()
	if recent {
		return nil
	}
	if failing {
		return failure
	}
	// Not the request's own context: whoever closes the tab first would fail the fetch for
	// everybody who waits for it. The client's timeout bounds it.
	err := c.refresh(context.WithoutCancel(ctx))
	if err == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failedAt, c.failure = time.Now(), err
	last := "never"
	if !c.fetched.IsZero() {
		last = c.fetched.UTC().Format(time.RFC3339)
	}
	slog.Warn("OIDC: could not fetch the identity provider's keys; keys fetched in the last day stay good, other tokens get a 503",
		"err", err, "last_fetched", last)
	return err
}

// get returns the key kid names, if the last list held it, how old that list is, and how
// long ago a fetch last failed.
func (c *jwksCache) get(kid string) (key crypto.PublicKey, age, sinceFailure time.Duration) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keys[kid], time.Since(c.fetched), time.Since(c.failedAt)
}

func (c *jwksCache) refresh(ctx context.Context) error {
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := httpx.Do(ctx, c.client, http.MethodGet, c.url, nil, "", nil, &doc); err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty == "EC" {
			if key, err := ecKey(k.Crv, k.X, k.Y); err == nil {
				keys[k.Kid] = key
			}
			continue
		}
		if k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(new(big.Int).SetBytes(eBytes).Int64()),
		}
	}
	if len(keys) == 0 && len(doc.Keys) == 0 {
		// Not a provider that withdrew its last key but a gateway's error in JSON, or the
		// address of another document. Taking it for the list refused everybody signed in,
		// each of them as a guess.
		return errors.New("jwks: the answer lists no key: OIDC_JWKS_URL has to be the address of the key list")
	}
	if len(keys) == 0 {
		// A provider that moved to keys the engine cannot check. The ones it listed before are
		// withdrawn, so nothing they signed is good any more, but nobody is guessing either.
		c.mu.Lock()
		c.keys = nil
		c.mu.Unlock()
		return errors.New("jwks: none of the keys listed is an RSA or EC one, the types this engine checks, and the ones listed before are withdrawn")
	}
	c.mu.Lock()
	c.keys, c.fetched = keys, time.Now()
	c.mu.Unlock()
	return nil
}

// ecKey builds an EC public key from a JWK's curve and coordinates. The point is
// validated - a point off the curve is refused - by decoding it as an uncompressed point.
func ecKey(crv, x, y string) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve %q", crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(y)
	if err != nil {
		return nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	if len(xb) > size || len(yb) > size {
		return nil, errors.New("EC coordinate longer than the curve")
	}
	point := make([]byte, 1+2*size)
	point[0] = 4 // uncompressed
	copy(point[1+size-len(xb):1+size], xb)
	copy(point[1+2*size-len(yb):], yb)
	return ecdsa.ParseUncompressedPublicKey(curve, point)
}

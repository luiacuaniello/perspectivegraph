// Package auth secures the two front doors and resolves the caller's identity:
//
//   - the ingest webhook (write path) with a per-tenant HMAC-SHA256 signature
//     over the request body - the secret never travels on the wire;
//   - the GraphQL API (read path) with bearer credentials, either static tokens
//     or OIDC/JWT, mapped to an RBAC role and a tenant.
//
// Everything resolves to a Principal {Subject, Role, Tenant} carried on the
// request context, so multi-tenancy and audit work uniformly regardless of how
// the caller authenticated. All doors are opt-in: unset → open (dev), and main
// logs a loud warning. Authenticated requests are written to the audit log.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/clientip"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/secwatch"
	tnt "github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// DefaultTenant is the tenant used when auth is open or no tenant is specified.
const DefaultTenant = tnt.Default

// AnonymousSubject is the subject of a caller who presented no credential: on an open
// instance, and on one published read-only (API_ANONYMOUS_ROLE). An API credential always
// resolves to a prefixed subject ("token:", "jwt:"), so none can resolve to this one.
const AnonymousSubject = "anonymous"

// Role is an RBAC role; higher value = more privilege.
type Role int

const (
	RoleNone Role = iota
	RoleViewer
	RoleOperator
	RoleAdmin
)

func (r Role) String() string {
	switch r {
	case RoleViewer:
		return "viewer"
	case RoleOperator:
		return "operator"
	case RoleAdmin:
		return "admin"
	default:
		return "none"
	}
}

func parseRole(s string) (Role, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "viewer":
		return RoleViewer, true
	case "operator":
		return RoleOperator, true
	case "admin":
		return RoleAdmin, true
	}
	return RoleNone, false
}

// ParseGroupRoles parses the "group=role,group=role" mapping an operator configures.
//
// An entry that does not parse is DROPPED and named in the returned errors rather than
// quietly ignored: a typo in a role name would otherwise mean the group grants nothing,
// which looks exactly like a working config to whoever wrote it and exactly like a
// broken login to whoever is locked out.
func ParseGroupRoles(spec string) (map[string]Role, []string) {
	out := map[string]Role{}
	var errs []string
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		group, roleName, ok := strings.Cut(entry, "=")
		group, roleName = strings.TrimSpace(group), strings.TrimSpace(roleName)
		if !ok || group == "" || roleName == "" {
			errs = append(errs, fmt.Sprintf("%q is not group=role", entry))
			continue
		}
		role, ok := parseRole(roleName)
		if !ok {
			errs = append(errs, fmt.Sprintf("%q: unknown role %q (want viewer|operator|admin)", entry, roleName))
			continue
		}
		out[group] = role
	}
	return out, errs
}

// ParseRole exposes role parsing for configuration, where an unparseable value must be
// reported rather than silently treated as no access.
func ParseRole(s string) (Role, bool) { return parseRole(s) }

// Principal is the authenticated identity on a request.
type Principal struct {
	Subject string // token fingerprint, JWT sub, or "hmac"
	Role    Role
	// Tenant is normalized (tenant.Normalize) by whatever authenticated the principal, so
	// it is the one spelling every store keys the tenant by: "Acme-Corp" is "acme_corp".
	Tenant string
	// Apps, when non-empty, restricts read access to attack paths / assets that
	// touch one of these applications (object-level RBAC within a tenant). Empty
	// means unrestricted (all applications in the tenant).
	Apps []string
}

type ctxKey struct{}

// WithPrincipal stores p on the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// PrincipalFromContext returns the principal, or a DefaultTenant principal when
// auth is open (so downstream code always has a tenant to route by).
func PrincipalFromContext(ctx context.Context) Principal {
	if p, ok := ctx.Value(ctxKey{}).(Principal); ok {
		return p
	}
	return Principal{Subject: AnonymousSubject, Tenant: DefaultTenant}
}

// Authenticator resolves a request to a Principal.
type Authenticator interface {
	Authenticate(r *http.Request) (Principal, bool)
	Enabled() bool
}

// Chain tries each authenticator in order (e.g. static tokens, then JWT).
type Chain []Authenticator

func (c Chain) Enabled() bool {
	for _, a := range c {
		if a != nil && a.Enabled() {
			return true
		}
	}
	return false
}

func (c Chain) Authenticate(r *http.Request) (Principal, bool) {
	p, _, ok := c.resolve(r)
	return p, ok
}

// resolve gives a refused request a Principal too, with nothing but the subject, when an identity
// provider's signature says who is asking.
func (c Chain) resolve(r *http.Request) (Principal, refusal, bool) {
	var who Principal
	why := refusedUnknown
	for _, a := range c {
		if a == nil || !a.Enabled() {
			continue
		}
		p, w, ok := resolve(a, r)
		if ok {
			return p, refusedUnknown, true
		}
		if w != refusedUnknown {
			why = w
		}
		if p.Subject != "" {
			who.Subject = p.Subject
		}
	}
	return who, why, false
}

// refusal is why a presented credential was not accepted. Only refusedUnknown looks like
// guessing, and only it counts toward the brute-force lockout: the others are credentials
// this instance has reason to believe were somebody's.
type refusal int

const (
	// refusedUnknown is a credential nobody vouches for: unknown, malformed, forged, or
	// issued for another application.
	refusedUnknown refusal = iota
	// refusedExpired is one this instance accepted, or would have, until its time ran out.
	refusedExpired
	// refusedEarly is a genuine token whose time has not come: two clocks disagree.
	refusedEarly
	// refusedNoTenant is a genuine token that names no tenant where several are served.
	refusedNoTenant
	// refusedUnverified is a token that could not be judged, because the identity
	// provider's keys are out of reach.
	refusedUnverified
)

// refuser is an Authenticator that can also say why it refused the credential on a request.
type refuser interface {
	resolve(r *http.Request) (Principal, refusal, bool)
}

func resolve(a Authenticator, r *http.Request) (Principal, refusal, bool) {
	if e, ok := a.(refuser); ok {
		return e.resolve(r)
	}
	p, ok := a.Authenticate(r)
	return p, refusedUnknown, ok
}

// ── static bearer tokens → role + tenant ────────────────────────────

// TokenStore maps bearer tokens to a Principal, parsed from a spec of
// comma-separated entries:
//
//		token:role[:tenant[:expiry[:app1|app2]]]
//
//	  - token  - the bearer value, OR "sha256$<hex>" to store only a hash of it
//	    (so the live secret never sits in config/env at rest).
//	  - role   - viewer | operator | admin.
//	  - tenant - optional (defaults to DefaultTenant; empty field keeps the default).
//	  - expiry - optional YYYY-MM-DD; the token is rejected after the end of that
//	    UTC day (token lifecycle / rotation).
//	  - apps   - optional pipe-separated application allowlist; the principal can
//	    only read attack paths / assets touching one of these apps (object RBAC).
type TokenStore struct {
	entries []tokenEntry
	now     func() time.Time
}

type tokenEntry struct {
	hashed    bool      // value is a sha256 hex digest, not the raw token
	value     string    // raw token (plaintext) or lowercase hex digest (hashed)
	principal Principal // role + tenant (normalized) + apps resolved at parse time
	expiry    time.Time // zero = no expiry
	// written is the tenant as API_TOKENS spells it. The principal carries the normalized
	// form; the startup checks need this one, to tell two names that become one tenant
	// from one name written in two cases.
	written string
}

// Tenants lists the tenants the store's tokens name, each once, as they are written. The
// principals the store authenticates carry them normalized.
func (ts *TokenStore) Tenants() []string {
	if ts == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range ts.entries {
		if t := e.written; !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// Len reports how many usable tokens the store holds - entries that parsed, named a
// known role and have not expired. It exists so a caller can tell "no credential was
// configured" apart from "a credential was configured and none of it survived parsing",
// which look identical from the outside and are the same open endpoint.
func (ts *TokenStore) Len() int {
	if ts == nil {
		return 0
	}
	return len(ts.entries)
}

func NewTokenStore(spec string) *TokenStore {
	ts := &TokenStore{now: time.Now}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, ":")
		if len(parts) < 2 || parts[0] == "" {
			slog.Warn("auth: ignoring malformed API_TOKENS entry (need token:role…)")
			continue
		}
		role, ok := parseRole(parts[1])
		if !ok {
			slog.Warn("auth: ignoring API_TOKENS entry with unknown role", "role", parts[1])
			continue
		}
		tenant := DefaultTenant
		if len(parts) >= 3 && parts[2] != "" {
			tenant = parts[2]
		}
		var expiry time.Time
		if len(parts) >= 4 && parts[3] != "" {
			d, err := time.Parse("2006-01-02", parts[3])
			if err != nil {
				slog.Warn("auth: ignoring API_TOKENS entry with bad expiry (want YYYY-MM-DD)", "expiry", parts[3])
				continue
			}
			expiry = d.UTC().Add(24 * time.Hour) // valid through the end of that UTC day
		}
		var apps []string
		if len(parts) >= 5 && parts[4] != "" {
			for _, a := range strings.Split(parts[4], "|") {
				if a = strings.TrimSpace(a); a != "" {
					apps = append(apps, a)
				}
			}
		}
		hashed, value := false, parts[0]
		if h, isHash := strings.CutPrefix(parts[0], "sha256$"); isHash {
			hashed, value = true, strings.ToLower(strings.TrimSpace(h))
		}
		ts.entries = append(ts.entries, tokenEntry{
			hashed: hashed, value: value, expiry: expiry, written: tenant,
			principal: Principal{Subject: "token:" + fingerprint(value), Role: role, Tenant: tnt.Normalize(tenant), Apps: apps},
		})
	}
	return ts
}

func (t *TokenStore) Enabled() bool { return len(t.entries) > 0 }

func (t *TokenStore) Authenticate(r *http.Request) (Principal, bool) {
	p, _, ok := t.resolve(r)
	return p, ok
}

func (t *TokenStore) resolve(r *http.Request) (Principal, refusal, bool) {
	provided := bearer(r)
	if provided == "" {
		return Principal{}, refusedUnknown, false
	}
	presentedHash := sha256Hex(provided)
	now := t.now()
	// Constant-time compare so timing can't distinguish a near-match from a miss.
	var found Principal
	why, ok := refusedUnknown, false
	for _, e := range t.entries {
		cmp := provided
		if e.hashed {
			cmp = presentedHash
		}
		if subtle.ConstantTimeCompare([]byte(cmp), []byte(e.value)) != 1 {
			continue
		}
		if !e.expiry.IsZero() && !now.Before(e.expiry) {
			why = refusedExpired
			continue // matched, but the token has expired
		}
		found, ok = e.principal, true
	}
	return found, why, ok
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func fingerprint(s string) string { return sha256Hex(s)[:8] }

// bearer is the token of an Authorization header, whose scheme is spelled in any case
// (RFC 9110).
func bearer(r *http.Request) string {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// distinct tells one wrong credential from another without keeping either: eight bytes of a
// hash are enough for that, and a flood of them stays small.
func distinct(credential string) uint64 {
	sum := sha256.Sum256([]byte(credential))
	return binary.BigEndian.Uint64(sum[:8])
}

// ── role-gated API middleware ───────────────────────────────────────

// RequireRole authenticates the request, checks the role, stores the principal
// on the context, audits the access, and calls next. OPTIONS passes through.
// guard (nil-safe) locks out an IP that presents too many different wrong credentials,
// blunting credential brute force before the (constant-time) token check runs.
// ips decides which address the lockout keys on and which one the audit records. A nil
// resolver trusts no proxy, which is the safe default rather than the spoofable one.
func RequireRole(authn Authenticator, min Role, rec audit.Recorder, guard *secwatch.Watcher, ips *clientip.Resolver, next http.Handler) http.Handler {
	if rec == nil {
		rec = audit.Nop{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		ip := ips.Of(r)
		if guard.Tripped(ip) {
			metrics.AuthDenied.WithLabelValues("api", "locked").Inc()
			rec.Record(r.Context(), "auth.locked", "unknown", "", "", map[string]any{"path": r.URL.Path, "remote": ip})
			tooManyRequests(w)
			return
		}
		p, why, ok := resolve(authn, r)
		if !ok || p.Role < min {
			no := denialFor(ok, why, bearer(r) != "")
			metrics.AuthDenied.WithLabelValues("api", no.reason).Inc()
			subject := p.Subject
			if subject == "" {
				subject = "unknown"
			}
			rec.Record(r.Context(), "auth.deny", subject, "", "",
				map[string]any{"path": r.URL.Path, "remote": ip, "reason": no.reason})
			if no.guess {
				guard.ObserveDistinct(ip, distinct(bearer(r))) // may trip the lockout + alert
			}
			no.write(w)
			return
		}
		rec.Record(r.Context(), "api", p.Subject, p.Role.String(), p.Tenant,
			map[string]any{"method": r.Method, "path": r.URL.Path, "remote": ip})
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// denial is one way of refusing a request: what the caller is told, and whether the attempt
// counts toward the brute-force lockout.
type denial struct {
	// reason is the label on perspectivegraph_auth_denied_total, the reason in the audit
	// record and the "code" of the answer, which is what a client decides from: the dashboard
	// drops an expired sign-in and keeps one that merely could not be checked.
	reason    string
	status    int
	challenge string // the error of the WWW-Authenticate header (RFC 6750), if any
	message   string
	retry     string // Retry-After, in seconds, if trying again later can work
	guess     bool
}

// denialFor decides it. The lockout keys on an address, and everybody behind one office's
// proxy shares one, so what counts is only what guessing looks like: a credential nobody
// vouches for. None of these is a guess:
//
//   - a request with no credential: a dashboard before anyone signed in. The per-IP rate
//     limiter bounds the volume;
//   - a role too low, or none at all: an authorization miss by somebody the instance knows;
//   - a credential that expired. A tab left open goes on asking with it, and used to lock
//     its whole office out within minutes;
//   - a genuine token that is not valid yet, because this machine's clock runs behind;
//   - a token that cannot be checked because the identity provider does not answer. During
//     its outage every signed-in user would otherwise count as an attacker.
//
// The answer says which it was. It tells a guesser nothing: each needs a signature or a
// token that was right to begin with.
func denialFor(known bool, why refusal, presented bool) denial {
	switch {
	case known:
		return denial{reason: "insufficient_role", status: http.StatusForbidden, challenge: "insufficient_scope",
			message: "forbidden: signed in, but this account has no role that allows it"}
	case !presented:
		return denial{reason: "missing_credential", status: http.StatusUnauthorized,
			message: "unauthorized: no bearer token was sent"}
	case why == refusedExpired:
		return denial{reason: "expired_credential", status: http.StatusUnauthorized, challenge: "invalid_token",
			message: "unauthorized: this credential has expired"}
	case why == refusedEarly:
		return denial{reason: "early_credential", status: http.StatusUnauthorized, challenge: "invalid_token",
			message: "unauthorized: this credential is not valid yet: this instance's clock is behind its issuer's"}
	case why == refusedNoTenant:
		return denial{reason: "no_tenant", status: http.StatusForbidden, challenge: "insufficient_scope",
			message: "forbidden: the token names no tenant, and this instance serves several"}
	case why == refusedUnverified:
		return denial{reason: "unverified_credential", status: http.StatusServiceUnavailable, retry: "30",
			message: "the identity provider's signing keys could not be fetched, so this token cannot be checked now"}
	}
	return denial{reason: "invalid_credential", status: http.StatusUnauthorized, challenge: "invalid_token", guess: true,
		message: "unauthorized: this credential was not accepted"}
}

func (d denial) write(w http.ResponseWriter) {
	if d.status != http.StatusServiceUnavailable {
		c := `Bearer realm="perspectivegraph"`
		if d.challenge != "" {
			c += `, error="` + d.challenge + `"`
		}
		w.Header().Set("WWW-Authenticate", c)
	}
	if d.retry != "" {
		w.Header().Set("Retry-After", d.retry)
	}
	refuse(w, d.status, d.reason, d.message)
}

// ── anonymous read-only access ──────────────────────────────────────
//
// Anonymous gives a request WITHOUT a credential a fixed role, so an instance can be
// published read-only: a public demo, or an internal dashboard a whole company may read.
// It is the anonymous counterpart of OIDC_DEFAULT_ROLE, and like it, a deliberate
// widening the operator asks for by name.
//
// Two rules keep it from becoming a bypass:
//
//   - Only a role BELOW the write threshold is allowed, enforced at construction
//     (NewAnonymous refuses anything above viewer). Writes stay admin-only, so a public
//     instance answers 403 to a suppression or a verdict rather than accepting it.
//   - A PRESENTED credential is never overridden. Anonymous answers only when there is no
//     bearer token at all, so a wrong or expired token still fails authentication - it
//     must, or a leaked token being revoked would silently downgrade to public access
//     instead of failing, and brute-force detection would never see an attempt.
type Anonymous struct{ role Role }

// NewAnonymous returns an authenticator granting role to credential-less requests, or an
// error when role is not one this may hand out.
func NewAnonymous(role Role) (*Anonymous, error) {
	if role > RoleViewer {
		return nil, fmt.Errorf("anonymous access may only grant %q, not %q: a role that can write must be tied to a credential",
			RoleViewer, role)
	}
	return &Anonymous{role: role}, nil
}

func (a *Anonymous) Enabled() bool { return a != nil && a.role >= RoleViewer }

func (a *Anonymous) Authenticate(r *http.Request) (Principal, bool) {
	if !a.Enabled() || bearer(r) != "" {
		return Principal{}, false
	}
	return Principal{Subject: AnonymousSubject, Role: a.role, Tenant: DefaultTenant}, true
}

func tooManyRequests(w http.ResponseWriter) {
	refuse(w, http.StatusTooManyRequests, "locked", "too many failed attempts - temporarily locked out")
}

// refuse answers with an error body of GraphQL's shape, which every client of the API reads.
// code and msg are this package's own words, never a caller's text.
func refuse(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"errors":[{"message":"` + msg + `","extensions":{"code":"` + code + `"}}]}`))
}

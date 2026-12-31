package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/secwatch"
)

// testIdP is an identity provider whose key list can be taken away, replaced, or made to hang.
type testIdP struct {
	*httptest.Server
	t       *testing.T
	key     *rsa.PrivateKey
	kid     atomic.Pointer[string]
	says    atomic.Pointer[string] // sent instead of the key list, with a 200
	down    atomic.Bool
	hang    chan struct{} // while it is open, a request for the keys waits on it
	fetches atomic.Int32
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{t: t, key: key}
	idp.publish("k1")
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idp.fetches.Add(1)
		if idp.hang != nil {
			<-idp.hang
		}
		if idp.down.Load() {
			http.Error(w, "maintenance", http.StatusServiceUnavailable)
			return
		}
		if other := idp.says.Load(); other != nil {
			_, _ = w.Write([]byte(*other))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": *idp.kid.Load(),
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	}))
	t.Cleanup(idp.Close)
	return idp
}

// publish makes kid the one key the provider lists.
func (i *testIdP) publish(kid string) { i.kid.Store(&kid) }

// token mints a token signed by k1 that is good but for what over changes; a nil value
// leaves that claim out.
func (i *testIdP) token(over jwt.MapClaims) string {
	i.t.Helper()
	claims := jwt.MapClaims{"iss": "https://idp.example", "aud": "perspectivegraph", "sub": "alice",
		"role": "viewer", "exp": time.Now().Add(time.Hour).Unix()}
	maps.Copy(claims, over)
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		i.t.Fatal(err)
	}
	return s
}

func (i *testIdP) authn() *JWTAuthenticator {
	return NewJWTAuthenticator(JWTConfig{JWKSURL: i.URL, Issuer: "https://idp.example", Audience: "perspectivegraph"})
}

func asking(bearer string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	r.RemoteAddr = "10.0.0.9:1111"
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

// deniedFor is what perspectivegraph_auth_denied_total says for a reason, as scraped.
func deniedFor(reason string) string {
	w := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	_, after, _ := strings.Cut(w.Body.String(), `perspectivegraph_auth_denied_total{reason="`+reason+`",surface="api"} `)
	count, _, _ := strings.Cut(after, "\n")
	return count
}

// heard is a recorder that keeps the reason of every denial.
type heard struct {
	audit.Nop
	reasons []any
}

func (h *heard) Record(_ context.Context, action, _, _, _ string, fields map[string]any) {
	if action == "auth.deny" {
		h.reasons = append(h.reasons, fields["reason"])
	}
}

// A dashboard left open goes on asking with a token that has expired, every few seconds.
// Each of those counted as a guess, and the lockout keys on an address: one forgotten tab
// shut its whole office out within minutes - half of one, on the single-VM recipe. The same
// went for everybody signed in while the identity provider's keys could not be fetched. So
// each refusal says what is wrong, and only a credential nobody vouches for is a guess.
func TestARefusalSaysWhyAndOnlyAGuessCounts(t *testing.T) {
	idp := newTestIdP(t)
	past, future := time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix()
	static := "s3cret:admin:default:2020-01-01"

	for name, c := range map[string]struct {
		token  string
		down   bool // the provider's keys were never fetched, and cannot be
		status int
		code   string
		header string
		guess  bool
	}{
		"no credential": {token: "", status: 401, code: "missing_credential",
			header: `Bearer realm="perspectivegraph"`},
		"an unknown token": {token: "nope", status: 401, code: "invalid_credential", guess: true,
			header: `Bearer realm="perspectivegraph", error="invalid_token"`},
		"an expired sign-in": {token: idp.token(jwt.MapClaims{"exp": past}), status: 401, code: "expired_credential",
			header: `Bearer realm="perspectivegraph", error="invalid_token"`},
		"an expired static token": {token: "s3cret", status: 401, code: "expired_credential",
			header: `Bearer realm="perspectivegraph", error="invalid_token"`},
		"a sign-in that is not valid yet": {token: idp.token(jwt.MapClaims{"nbf": future}), status: 401, code: "early_credential",
			header: `Bearer realm="perspectivegraph", error="invalid_token"`},
		"a sign-in with no role": {token: idp.token(jwt.MapClaims{"role": nil}), status: 403, code: "insufficient_role",
			header: `Bearer realm="perspectivegraph", error="insufficient_scope"`},
		"the keys are out of reach": {token: idp.token(nil), down: true, status: 503, code: "unverified_credential"},

		// Expired, but nobody's: the age of a token excuses nothing else that is wrong with it.
		"expired, for another application": {token: idp.token(jwt.MapClaims{"exp": past, "aud": "another"}),
			status: 401, code: "invalid_credential", guess: true},
		"expired, for nobody in particular": {token: idp.token(jwt.MapClaims{"exp": past, "aud": nil}),
			status: 401, code: "invalid_credential", guess: true},
		"expired, from another issuer": {token: idp.token(jwt.MapClaims{"exp": past, "iss": "https://evil.example"}),
			status: 401, code: "invalid_credential", guess: true},
		"expired, signed by someone else": {token: newTestIdP(t).token(jwt.MapClaims{"exp": past}),
			status: 401, code: "invalid_credential", guess: true},
		"expired before it starts": {token: idp.token(jwt.MapClaims{"exp": past, "nbf": future}),
			status: 401, code: "invalid_credential", guess: true},
		"not valid yet, for another application": {token: idp.token(jwt.MapClaims{"nbf": future, "aud": "another"}),
			status: 401, code: "invalid_credential", guess: true},
		"no expiry at all, for another application": {token: idp.token(jwt.MapClaims{"exp": nil, "aud": "another"}),
			status: 401, code: "invalid_credential", guess: true},
		"expired, for a list of things that are no name": {token: idp.token(jwt.MapClaims{"exp": past, "aud": []any{7}}),
			status: 401, code: "invalid_credential", guess: true},
		"expired, from an issuer that is no name": {token: idp.token(jwt.MapClaims{"exp": past, "iss": 7}),
			status: 401, code: "invalid_credential", guess: true},
	} {
		t.Run(name, func(t *testing.T) {
			idp.down.Store(c.down)
			defer idp.down.Store(false)
			rec, guard := &heard{}, secwatch.New(1, time.Minute, time.Minute, func(string, int) {})
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("let through") })
			h := RequireRole(Chain{NewTokenStore(static), idp.authn()}, RoleViewer, rec, guard, nil, next)

			before := deniedFor(c.code)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, asking(c.token))
			if after := deniedFor(c.code); after == before {
				t.Errorf("perspectivegraph_auth_denied_total does not count it as %s: %q before and after", c.code, after)
			}
			var body struct {
				Errors []struct {
					Message    string
					Extensions struct{ Code string }
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Errors) != 1 {
				t.Fatalf("body %q: err %v, want one error", w.Body, err)
			}
			if w.Code != c.status || body.Errors[0].Extensions.Code != c.code {
				t.Errorf("answered %d %q, want %d %q", w.Code, body.Errors[0].Extensions.Code, c.status, c.code)
			}
			if got := w.Header().Get("WWW-Authenticate"); c.header != "" && got != c.header || (got == "") != (c.status == http.StatusServiceUnavailable) {
				t.Errorf("WWW-Authenticate: %q, want %q", got, c.header)
			}
			if retry := w.Header().Get("Retry-After"); (retry != "") != (c.status == http.StatusServiceUnavailable) {
				t.Errorf("Retry-After: %q on a %d", retry, w.Code)
			}
			if len(rec.reasons) != 1 || rec.reasons[0] != c.code {
				t.Errorf("audited as %v, want [%s]", rec.reasons, c.code)
			}
			if guard.Tripped("10.0.0.9") != c.guess {
				t.Errorf("counted as a guess: %v, want %v", !c.guess, c.guess)
			}
		})
	}
}

// The scheme's name has no case, and another scheme is not a bearer token.
func TestTheBearerSchemeIsReadInAnyCase(t *testing.T) {
	for header, want := range map[string]string{
		"Bearer good": "good", "bearer good": "good", "BEARER  good ": "good",
		"Basic good": "", "Bearer": "", "good": "", "": "",
	} {
		r := asking("")
		r.Header.Set("Authorization", header)
		if got := bearer(r); got != want {
			t.Errorf("Authorization: %q gives the token %q, want %q", header, got, want)
		}
	}
}

// A tenant claim that is missing is the directory's mistake, not a guess, and the person it
// happens to is told so.
func TestASignInWithoutATenantIsToldSo(t *testing.T) {
	idp := newTestIdP(t)
	authn := NewJWTAuthenticator(JWTConfig{JWKSURL: idp.URL, Issuer: "https://idp.example",
		Audience: "perspectivegraph", RequireTenant: true})
	guard := secwatch.New(1, time.Minute, time.Minute, func(string, int) {})
	w := httptest.NewRecorder()
	RequireRole(Chain{authn}, RoleViewer, nil, guard, nil, http.NotFoundHandler()).ServeHTTP(w, asking(idp.token(nil)))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"no_tenant"`) || guard.Tripped("10.0.0.9") {
		t.Errorf("answered %d %s (locked %v), want 403 no_tenant, not counted", w.Code, w.Body, guard.Tripped("10.0.0.9"))
	}
}

// A token's dates are read with the tolerance two machines' clocks need, and no more.
func TestTokenDatesAllowForClocksThatDisagree(t *testing.T) {
	idp := newTestIdP(t)
	at := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	for name, c := range map[string]struct {
		over jwt.MapClaims
		want refusal
		ok   bool
	}{
		"starts in ten seconds":  {over: jwt.MapClaims{"nbf": at(10 * time.Second)}, ok: true},
		"ended ten seconds ago":  {over: jwt.MapClaims{"exp": at(-10 * time.Second)}, ok: true},
		"starts in a minute":     {over: jwt.MapClaims{"nbf": at(time.Minute)}, want: refusedEarly},
		"ended a minute ago":     {over: jwt.MapClaims{"exp": at(-time.Minute)}, want: refusedExpired},
		"starts now, as minted":  {over: jwt.MapClaims{"nbf": at(0)}, ok: true},
		"ends in the far future": {over: jwt.MapClaims{"exp": at(24 * time.Hour)}, ok: true},
	} {
		if _, why, ok := idp.authn().resolve(asking(idp.token(c.over))); ok != c.ok || (!ok && why != c.want) {
			t.Errorf("%s: accepted %v (reason %d), want %v (%d)", name, ok, why, c.ok, c.want)
		}
	}
}

// aged makes the cached keys look fetched that long ago, and forgets a failed fetch.
func (c *jwksCache) aged(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetched, c.failedAt = time.Now().Add(-d), time.Time{}
}

// failed makes the last fetch that failed look that long past.
func (c *jwksCache) failed(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failedAt, c.failure = time.Now().Add(-d), errors.New("maintenance")
}

// The keys are good for an hour. When they come due and the provider does not answer,
// refusing everybody - each refusal a "guess" - turned its outage into this one's. A key it
// published stays good for a day of that, and one it has withdrawn goes at its first answer.
func TestKeysOutliveTheProvidersOutage(t *testing.T) {
	idp := newTestIdP(t)
	authn, tok := idp.authn(), idp.token(nil)
	accepts := func() (refusal, bool) { _, why, ok := authn.resolve(asking(tok)); return why, ok }
	if _, ok := accepts(); !ok {
		t.Fatal("a good token was refused while the provider answers")
	}

	idp.down.Store(true)
	authn.keys.aged(2 * time.Hour)
	if why, ok := accepts(); !ok {
		t.Fatalf("two hours into an outage a good token was refused (reason %d)", why)
	}
	authn.keys.aged(25 * time.Hour)
	if why, ok := accepts(); ok || why != refusedUnverified {
		t.Fatalf("a day into an outage: accepted %v, reason %d; want refused as unverified", ok, why)
	}

	idp.down.Store(false)
	idp.publish("k2") // k1 is withdrawn
	authn.keys.aged(2 * time.Hour)
	if why, ok := accepts(); ok || why != refusedUnknown {
		t.Fatalf("a token signed by a withdrawn key: accepted %v, reason %d; want refused", ok, why)
	}
}

// A fetch that failed is not repeated by every request that needs the keys: each would wait
// for one of its own, in turn.
func TestAFailedKeyFetchIsNotRepeatedAtOnce(t *testing.T) {
	idp := newTestIdP(t)
	idp.down.Store(true)
	authn := idp.authn()
	for range 20 {
		if _, why, ok := authn.resolve(asking(idp.token(nil))); ok || why != refusedUnverified {
			t.Fatalf("accepted %v, reason %d; want refused as unverified", ok, why)
		}
	}
	if n := idp.fetches.Load(); n != 1 {
		t.Errorf("20 requests fetched the keys %d times, want once", n)
	}
	idp.down.Store(false)
	authn.keys.failed(time.Minute) // the pause after a failure is over
	if _, _, ok := authn.resolve(asking(idp.token(nil))); !ok {
		t.Error("the provider is back and a good token is still refused")
	}
}

// renewing leaves one request waiting for the provider to answer with its keys, and returns
// what lets the provider answer and that request end.
func (i *testIdP) renewing(authn *JWTAuthenticator, tok string) (end func()) {
	i.hang = make(chan struct{})
	before := i.fetches.Load()
	var stuck sync.WaitGroup
	stuck.Go(func() { authn.resolve(asking(tok)) })
	for i.fetches.Load() == before {
		time.Sleep(time.Millisecond)
	}
	return func() {
		close(i.hang)
		stuck.Wait()
	}
}

// A provider that accepts the connection and never answers holds up one request. The others
// have a key they may still use, and go on with it: when the list is just due, and for as
// long as the provider stays that way.
func TestAHangingProviderHoldsUpOneRequest(t *testing.T) {
	for name, state := range map[string]func(*jwksCache){
		"the list is just due": func(c *jwksCache) { c.aged(jwksTTL + time.Minute) },
		"it hung a minute ago": func(c *jwksCache) { c.aged(20 * time.Hour); c.failed(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			idp := newTestIdP(t)
			authn, tok := idp.authn(), idp.token(nil)
			if _, _, ok := authn.resolve(asking(tok)); !ok {
				t.Fatal("a good token was refused while the provider answers")
			}
			state(authn.keys)
			end := idp.renewing(authn, tok)
			defer end()
			done := make(chan bool)
			go func() {
				all := true
				for range 50 {
					_, _, ok := authn.resolve(asking(tok))
					all = all && ok
				}
				done <- all
			}()
			select {
			case ok := <-done:
				if !ok {
					t.Error("a request that did not wait was refused")
				}
			case <-time.After(10 * time.Second):
				t.Error("every request waits for the provider that hangs")
			}
		})
	}
}

// The list is renewed when a token arrives, so after a quiet night it is hours old. Whoever
// holds a key the provider withdrew meanwhile had only to send two requests at once: one
// fetched the new list, and the other went on with the old one.
func TestAWithdrawnKeyOpensNothingAfterAQuietNight(t *testing.T) {
	for name, state := range map[string]func(*jwksCache){
		"two hours":                     func(c *jwksCache) { c.aged(2 * time.Hour) },
		"most of a day":                 func(c *jwksCache) { c.aged(23 * time.Hour) },
		"a night after a failed fetch":  func(c *jwksCache) { c.aged(10 * time.Hour); c.failed(9 * time.Hour) },
		"longer than a key stays good":  func(c *jwksCache) { c.aged(30 * time.Hour) },
		"past it, and failed just then": func(c *jwksCache) { c.aged(30 * time.Hour); c.failed(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			idp := newTestIdP(t)
			authn, tok := idp.authn(), idp.token(nil)
			if _, _, ok := authn.resolve(asking(tok)); !ok {
				t.Fatal("a good token was refused before its key was withdrawn")
			}
			idp.publish("k2")
			state(authn.keys)
			end := idp.renewing(authn, tok)
			var in atomic.Int32
			var others sync.WaitGroup
			for range 20 {
				others.Go(func() {
					if _, _, ok := authn.resolve(asking(tok)); ok {
						in.Add(1)
					}
				})
			}
			time.Sleep(50 * time.Millisecond) // they are at the door while the list is fetched
			end()
			others.Wait()
			if n := in.Load(); n != 0 {
				t.Errorf("%d of 20 requests got in with a key the provider had withdrawn", n)
			}
		})
	}
}

// A 200 that holds no key is a gateway's error or the wrong address, not a provider that has
// none: it neither signs everybody out nor makes guesses of their tokens.
func TestAnAnswerWithoutAKeyIsNoKeyList(t *testing.T) {
	for _, body := range []string{`{"keys":[]}`, `{"keys":null}`, `{}`, `null`, `{"error":"temporarily_unavailable"}`,
		`{"issuer":"https://idp.example"}`} {
		idp := newTestIdP(t)
		authn, tok := idp.authn(), idp.token(nil)
		idp.says.Store(&body)
		if _, why, ok := authn.resolve(asking(tok)); ok || why != refusedUnverified {
			t.Errorf("%s at the first sign-in: accepted %v, reason %d; want refused as unverified", body, ok, why)
		}
		idp.says.Store(nil)
		authn.keys.failed(time.Hour)
		if _, _, ok := authn.resolve(asking(tok)); !ok {
			t.Fatalf("%s, then the list: a good token is refused", body)
		}
		idp.says.Store(&body)
		authn.keys.aged(2 * time.Hour)
		for range 3 {
			if _, why, ok := authn.resolve(asking(tok)); !ok {
				t.Errorf("%s instead of the renewed list: a good token was refused (reason %d)", body, why)
			}
		}
	}
}

// A provider that lists keys of a type the engine cannot check did answer: what it listed
// before is withdrawn, not out of reach, and opens nothing for the rest of the day.
func TestAListOfOtherKeysWithdrawsTheOnesBefore(t *testing.T) {
	idp := newTestIdP(t)
	authn, tok := idp.authn(), idp.token(nil)
	if _, _, ok := authn.resolve(asking(tok)); !ok {
		t.Fatal("a good token was refused before its key was withdrawn")
	}
	moved := `{"keys":[{"kid":"k2","kty":"OKP","crv":"Ed25519","x":"AA"}]}`
	idp.says.Store(&moved)
	authn.keys.aged(2 * time.Hour)
	for range 3 {
		if _, why, ok := authn.resolve(asking(tok)); ok || why != refusedUnverified {
			t.Errorf("accepted %v, reason %d; want refused as unverified", ok, why)
		}
	}
	idp.says.Store(nil)
	authn.keys.failed(time.Hour)
	if _, _, ok := authn.resolve(asking(tok)); !ok {
		t.Error("the key is listed again, and its token is refused")
	}
}

// Whoever closes the tab first does not fail the fetch for everybody waiting on it.
func TestAClosedTabDoesNotFailTheKeyFetch(t *testing.T) {
	idp := newTestIdP(t)
	gone, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("tab closed"))
	authn := idp.authn()
	if _, why, ok := authn.resolve(asking(idp.token(nil)).WithContext(gone)); !ok {
		t.Errorf("the request that fetches the keys was given up, and with it the keys (reason %d)", why)
	}
}

// "Not accepted" right after a good sign-in is all the person at the dashboard is told, so
// the log has to hold the rest: which setting does not fit what the provider sends.
func TestTheLogSaysWhyATokenWasRefused(t *testing.T) {
	var log bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	idp := newTestIdP(t)
	refused := func(times int, token string) string {
		t.Helper()
		log.Reset()
		authn := idp.authn()
		for range times {
			if _, ok := authn.Authenticate(asking(token)); ok {
				t.Fatal("accepted")
			}
		}
		return log.String()
	}

	got := refused(3, idp.token(jwt.MapClaims{"aud": "account"}))
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "invalid audience") ||
		!strings.Contains(got, "aud=account want_aud=perspectivegraph") {
		t.Errorf("a wrong audience, three times: want one line that names both, got %q", got)
	}

	// A signature that does not verify: the reason, and nothing the sender wrote.
	forged := idp.token(jwt.MapClaims{"aud": "written-by-a-stranger"})
	if got = refused(1, forged[:len(forged)-8]+"AAAAAAAA"); !strings.Contains(got, "signature is invalid") || strings.Contains(got, "stranger") {
		t.Errorf("a forged token: %q", got)
	}

	// Anybody can send one, so nobody decides how much of the log it takes.
	long := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{})
	long.Header["kid"] = strings.Repeat("k", 5000)
	signed, err := long.SignedString(idp.key)
	if err != nil {
		t.Fatal(err)
	}
	if got = refused(1, signed); !strings.Contains(got, "no key for kid") || len(got) > 600 {
		t.Errorf("a token with a very long key name: %d characters in the log", len(got))
	}

	// One that is not valid yet names the clock.
	if got = refused(1, idp.token(jwt.MapClaims{"nbf": time.Now().Add(time.Hour).Unix()})); !strings.Contains(got, "not valid yet") {
		t.Errorf("a token from the future: %q", got)
	}

	// A stray client does not use up the line that names the setting.
	log.Reset()
	authn := idp.authn()
	for _, token := range []string{"some.old.script", idp.token(jwt.MapClaims{"aud": "account"}), "some.old.script"} {
		authn.Authenticate(asking(token))
	}
	if got = log.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "aud=account") {
		t.Errorf("a stray client before a wrong audience: want a line for each, got %q", got)
	}

	// An expired one is the ordinary end of a session.
	if got = refused(1, idp.token(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})); got != "" {
		t.Errorf("an expired token was logged: %q", got)
	}
}

// heardFrom is a recorder that keeps the subject of every denial.
type heardFrom struct {
	audit.Nop
	subjects []string
}

func (h *heardFrom) Record(_ context.Context, _, subject, _, _ string, _ map[string]any) {
	h.subjects = append(h.subjects, subject)
}

// Every refusal was recorded as "unknown", also when the identity provider's signature said who
// it was. A name that no signature vouches for is anybody's, and is not written down.
func TestARefusalNamesWhomTheProviderVouchesFor(t *testing.T) {
	idp := newTestIdP(t)
	past := time.Now().Add(-time.Hour).Unix()
	good := idp.token(nil)
	for name, c := range map[string]struct {
		token  string
		tenant bool // several tenants are served
		down   bool
		want   string
	}{
		"no role":                  {token: idp.token(jwt.MapClaims{"role": nil}), want: "jwt:alice"},
		"expired":                  {token: idp.token(jwt.MapClaims{"exp": past}), want: "jwt:alice"},
		"for another application":  {token: idp.token(jwt.MapClaims{"aud": "account"}), want: "jwt:alice"},
		"no tenant":                {token: good, tenant: true, want: "jwt:alice"},
		"no name":                  {token: idp.token(jwt.MapClaims{"role": nil, "sub": nil}), want: "jwt:jwt"},
		"signed by somebody else":  {token: newTestIdP(t).token(nil), want: "unknown"},
		"a signature cut short":    {token: good[:len(good)-8] + "AAAAAAAA", want: "unknown"},
		"the keys out of reach":    {token: good, down: true, want: "unknown"},
		"not a token of any kind":  {token: "nope", want: "unknown"},
		"no credential on the way": {want: "unknown"},
	} {
		idp.down.Store(c.down)
		rec := &heardFrom{}
		authn := NewJWTAuthenticator(JWTConfig{JWKSURL: idp.URL, Issuer: "https://idp.example", Audience: "perspectivegraph", RequireTenant: c.tenant})
		w := httptest.NewRecorder()
		RequireRole(Chain{NewTokenStore("s3cret:admin"), authn}, RoleViewer, rec, nil, nil, http.NotFoundHandler()).ServeHTTP(w, asking(c.token))
		if w.Code == http.StatusNotFound || len(rec.subjects) != 1 || rec.subjects[0] != c.want {
			t.Errorf("%s: answered %d, recorded %q, want one refusal of %q", name, w.Code, rec.subjects, c.want)
		}
	}
}

// Somebody who signed in and has no role is told so, and whoever set it up has to find out why:
// the provider sends the role as a list, or the groups with another name, or nothing. The log
// says what the token has in those places, and no value of it: they are about a person.
func TestTheLogSaysWhyASignInHasNoRole(t *testing.T) {
	var log bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	idp := newTestIdP(t)
	for name, c := range map[string]struct {
		cfg  JWTConfig
		over jwt.MapClaims
		want string
	}{
		"nothing": {over: jwt.MapClaims{"role": nil},
			want: `role_claim=role role_claim_is="not in the token" groups_claim=groups groups_claim_is="not in the token" group_roles=0 claims="aud email exp iss sub"`},
		"a list of roles": {cfg: JWTConfig{RoleClaim: "roles"}, over: jwt.MapClaims{"roles": []string{"Secret.Admin"}},
			want: `role_claim=roles role_claim_is="a list of 1" groups_claim=groups groups_claim_is="not in the token" group_roles=0 claims="aud email exp iss role roles sub"`},
		"a role and groups that say nothing here": {cfg: JWTConfig{GroupRoles: map[string]Role{"pg-admins": RoleAdmin}},
			over: jwt.MapClaims{"role": "Secret.Admin", "groups": []string{"/pg-admins", "secret-team"}},
			want: `role_claim=role role_claim_is=text groups_claim=groups groups_claim_is="a list of 2" group_roles=1 claims="aud email exp groups iss role sub"`},
		"an object": {over: jwt.MapClaims{"role": map[string]any{"secret": true}},
			want: `role_claim=role role_claim_is="neither text nor a list" `},
	} {
		c.cfg.JWKSURL, c.cfg.Issuer, c.cfg.Audience = idp.URL, "https://idp.example", "perspectivegraph"
		c.over["email"] = "alice@secret.example"
		authn, token := NewJWTAuthenticator(c.cfg), idp.token(c.over)
		log.Reset()
		for range 3 {
			if p, ok := authn.Authenticate(asking(token)); !ok || p.Role != RoleNone {
				t.Fatalf("%s: %+v, %v; want a sign-in without a role", name, p, ok)
			}
		}
		if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, c.want) ||
			strings.Contains(strings.ToLower(got), "secret") || strings.Contains(got, "alice") || strings.Contains(got, "/pg-") {
			t.Errorf("%s, three times: the log has %q, want one line with %q and no value", name, got, c.want)
		}
	}

	// A sign-in with a role is no news.
	log.Reset()
	if p, ok := idp.authn().Authenticate(asking(idp.token(nil))); !ok || p.Role != RoleViewer || log.Len() != 0 {
		t.Errorf("a sign-in with a role: %+v, %v, the log has %q", p, ok, log.String())
	}
}

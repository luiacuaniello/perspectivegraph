// Package threatintel enriches CVE nodes with real-world exploitation signal so
// edge weights reflect what attackers actually do, not just severity labels:
//
//   - CISA KEV (Known Exploited Vulnerabilities) - a binary "exploited in the
//     wild" flag. A KEV CVE on a reachable path is confirmed, not theoretical.
//   - FIRST EPSS (Exploit Prediction Scoring System) - the probability a CVE
//     will be exploited in the next 30 days, [0,1].
//
// It is optional (like the search index): with it disabled the Noop source is
// used and the AFFECTS edge keeps its severity-derived probability.
package threatintel

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

const (
	defaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://api.first.org/data/v1/epss"
	epssBatchSize  = 100
)

// TTL is how long what a feed answered is used before it is asked again.
const TTL = 6 * time.Hour

// retryAfter is how long a feed that failed is left alone. Without it an unreachable feed
// would be tried, and its timeout waited for, at every event that names a CVE.
const retryAfter = 10 * time.Minute

// Intel is what the feeds say about one CVE. That a feed does not list it is an answer;
// that the feed could not be read is none, and must not replace what is known already.
// KEVRead and EPSSRead tell the two apart, and the zero Intel is "neither was read".
type Intel struct {
	EPSS       float64 // P(exploitation within 30 days), [0,1]; 0 when EPSS does not score it
	Percentile float64 // EPSS percentile rank, [0,1]
	EPSSRead   bool

	KEV      bool      // present in CISA's Known Exploited Vulnerabilities catalog
	KEVAdded time.Time // the day it entered the catalog; zero when the catalog does not say
	KEVRead  bool
}

// EdgeProbability upgrades a severity-derived fallback with observed intel:
// a KEV CVE is exploited in the wild, so it floors high; otherwise EPSS - mapped
// to a conditional-traversal proxy (see TraversalFromEPSS) - is the better estimate
// when known; otherwise the severity fallback stands.
//
// CAVEAT this addresses (the input-provenance gap): EPSS is a *marginal* probability
// - P(any exploitation activity is observed in the wild for this CVE within 30 days)
// - NOT the quantity the path score needs, which is P(an attacker traverses THIS edge
// | they are positioned on this path). EPSS is a global base rate, usually small in
// absolute terms even for exploitable CVEs, so taking it as p(e) tends to *understate*
// a present attacker's traversal. TraversalFromEPSS is the explicit hook that corrects
// it; it is the identity by default (EPSS used as-is, the honest baseline the
// calibration loop still grades) and applies the configured lift only when opted in.
// The hop carries weight_basis="epss" so the provenance travels with the score.
func (i Intel) EdgeProbability(fallback float64) float64 {
	switch {
	case i.KEV:
		if i.EPSS > 0.95 {
			return i.EPSS
		}
		return 0.95
	case i.EPSS > 0:
		return TraversalFromEPSS(i.EPSS)
	default:
		return fallback
	}
}

// traversalGamma is the exponent of the EPSS -> conditional-traversal map, set once at
// startup. atomic so EdgeProbability reads it lock-free. Default 1.0 (identity).
var traversalGamma atomic.Uint64 // float64 bits; 0 ⇒ unset ⇒ identity

// SetTraversalGamma configures the EPSS -> traversal exponent (see TraversalFromEPSS).
// gamma <= 0 resets to the identity (1.0). Safe to call once at startup.
func SetTraversalGamma(gamma float64) {
	if gamma <= 0 {
		gamma = 1.0
	}
	traversalGamma.Store(math.Float64bits(gamma))
}

// TraversalFromEPSS maps a marginal EPSS score to a conditional-traversal proxy
// p(traverse | positioned) = EPSS^gamma. gamma < 1 lifts EPSS (correcting the
// marginal's under-statement of a positioned attacker), gamma = 1 returns EPSS
// unchanged (the default). Monotone and bounded in [0,1]. This is a *prior* transform,
// not a fitted map: fitting p(traverse|EPSS) from data needs per-edge verdict ground
// truth (path-level verdicts don't isolate a single edge), so until that telemetry
// exists an operator opts into the prior via EPSS_TRAVERSAL_GAMMA rather than the
// engine rewriting the input on a hunch.
func TraversalFromEPSS(epss float64) float64 {
	bits := traversalGamma.Load()
	if bits == 0 {
		return epss // unset ⇒ identity
	}
	g := math.Float64frombits(bits)
	if g == 1.0 {
		return epss
	}
	p := math.Pow(epss, g)
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}

// Basis names the strongest evidence behind the probability EdgeProbability
// returns: "kev" (exploited in the wild) beats "epss" (data-driven prediction);
// "" when neither applies and the severity fallback stands.
func (i Intel) Basis() string {
	switch {
	case i.KEV:
		return "kev"
	case i.EPSS > 0:
		return "epss"
	default:
		return ""
	}
}

// Source returns intel for a set of CVE ids.
type Source interface {
	Enabled() bool
	// Scores returns what the feeds say about the requested CVEs. A feed that cannot be
	// read is no error: the CVEs come back without its answer (see Intel).
	Scores(ctx context.Context, cves []string) map[string]Intel
}

// Noop is the disabled source.
type Noop struct{}

func (Noop) Enabled() bool                                     { return false }
func (Noop) Scores(context.Context, []string) map[string]Intel { return nil }

// New returns a live KEV+EPSS source, or Noop when disabled. Empty URLs use the
// official feeds.
func New(enabled bool, kevURL, epssURL string) Source {
	if !enabled {
		return Noop{}
	}
	if kevURL == "" {
		kevURL = defaultKEVURL
	}
	if epssURL == "" {
		epssURL = defaultEPSSURL
	}
	return &Live{
		kevURL:  kevURL,
		epssURL: epssURL,
		client:  &http.Client{Timeout: 12 * time.Second},
		now:     time.Now,
		epss:    map[string]epssAnswer{},
	}
}

// Live fetches from CISA KEV and FIRST EPSS, caching what they answer for TTL.
type Live struct {
	kevURL, epssURL string
	client          *http.Client
	now             func() time.Time

	mu        sync.Mutex
	kev       map[string]time.Time // the catalog: each CVE, and the day it was added
	kevAt     time.Time            // when it was read
	kevRetry  time.Time            // after a failure, when to try again
	epss      map[string]epssAnswer
	epssRetry time.Time
}

// epssAnswer is what EPSS answered for one CVE, a score of 0 included, and when.
type epssAnswer struct {
	Intel
	at time.Time
}

func (l *Live) Enabled() bool { return true }

// cveID is the only kind of id the feeds list. A scanner also reports GHSA, DLA or TEMP
// ids; what the feeds say of those is known without asking.
var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func (l *Live) Scores(ctx context.Context, cves []string) map[string]Intel {
	if len(cves) == 0 {
		return nil
	}
	now := l.now()
	l.ensureKEV(ctx, now)
	l.ensureEPSS(ctx, now, cves)

	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]Intel, len(cves))
	for _, cve := range cves {
		// A catalog that could not be read again still tells which CVEs it named. One that it
		// did not name may have been added since.
		added, listed := l.kev[cve]
		in := Intel{KEV: listed, KEVAdded: added, KEVRead: listed || now.Sub(l.kevAt) < TTL}
		if e, ok := l.epss[cve]; ok && now.Sub(e.at) < TTL {
			in.EPSS, in.Percentile, in.EPSSRead = e.EPSS, e.Percentile, true
		}
		if !cveID.MatchString(cve) {
			in.KEVRead, in.EPSSRead = true, true
		}
		out[cve] = in
	}
	return out
}

func (l *Live) ensureKEV(ctx context.Context, now time.Time) {
	l.mu.Lock()
	skip := now.Sub(l.kevAt) < TTL || now.Before(l.kevRetry)
	l.mu.Unlock()
	if skip {
		return
	}
	set, err := fetchKEV(ctx, l.client, l.kevURL)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		slog.Warn("threatintel: KEV could not be read; the graph keeps what it knows", "err", err, "retry_after", retryAfter)
		l.kevRetry = now.Add(retryAfter)
		return
	}
	l.kev, l.kevAt = set, now
}

func fetchKEV(ctx context.Context, client *http.Client, url string) (map[string]time.Time, error) {
	var resp struct {
		Vulnerabilities []struct {
			CveID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := httpx.Do(ctx, client, http.MethodGet, url, nil, "", nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Vulnerabilities) == 0 {
		return nil, errors.New("the answer lists no vulnerability")
	}
	set := make(map[string]time.Time, len(resp.Vulnerabilities))
	for _, v := range resp.Vulnerabilities {
		set[v.CveID], _ = time.Parse(time.DateOnly, v.DateAdded)
	}
	return set, nil
}

func (l *Live) ensureEPSS(ctx context.Context, now time.Time, cves []string) {
	l.mu.Lock()
	var need []string
	if !now.Before(l.epssRetry) {
		for _, c := range cves {
			if at := l.epss[c].at; now.Sub(at) >= TTL && cveID.MatchString(c) {
				need = append(need, c)
			}
		}
	}
	l.mu.Unlock()

	for _, chunk := range chunk(need, epssBatchSize) {
		got, err := fetchEPSS(ctx, l.client, l.epssURL, chunk)
		l.mu.Lock()
		if err != nil {
			slog.Warn("threatintel: EPSS could not be read; the graph keeps what it knows", "err", err, "retry_after", retryAfter)
			l.epssRetry = now.Add(retryAfter)
			l.mu.Unlock()
			return
		}
		for _, c := range chunk {
			l.epss[c] = epssAnswer{got[c], now} // a miss too, so that it is not asked again at every event
		}
		l.mu.Unlock()
	}
}

func fetchEPSS(ctx context.Context, client *http.Client, base string, cves []string) (map[string]Intel, error) {
	url := base + "?cve=" + strings.Join(cves, ",")
	var resp struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	if err := httpx.Do(ctx, client, http.MethodGet, url, nil, "", nil, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, errors.New("the answer holds no data")
	}
	out := make(map[string]Intel, len(resp.Data))
	for _, d := range resp.Data {
		epss, _ := strconv.ParseFloat(d.EPSS, 64)
		pct, _ := strconv.ParseFloat(d.Percentile, 64)
		out[d.CVE] = Intel{EPSS: epss, Percentile: pct}
	}
	return out, nil
}

func chunk(s []string, n int) [][]string {
	var out [][]string
	for i := 0; i < len(s); i += n {
		end := i + n
		if end > len(s) {
			end = len(s)
		}
		out = append(out, s[i:end])
	}
	return out
}

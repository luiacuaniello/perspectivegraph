// Package ticket closes the action loop's last mile: a finding only matters once
// someone owns fixing it. It turns an attack path into a tracked, owned ticket -
// recorded locally (the system of record for "who's on this and is it done") and
// optionally dispatched to an external tracker (Jira/GitHub/SOAR) via webhook.
//
// It deliberately mirrors internal/suppress (file-backed, per-tenant, atomic
// writes, nil-safe) plus internal/notify's webhook dispatch - one open ticket per
// path at a time, so the dashboard can show "ticketed · owner" and close it.
package ticket

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/atomicfile"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	tnt "github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// Status is a ticket's lifecycle state.
type Status string

const (
	StatusOpen   Status = "open"
	StatusClosed Status = "closed"
)

// Ticket is one owned unit of remediation work for an attack path.
type Ticket struct {
	ID          string     `json:"id"`
	Tenant      string     `json:"tenant"`
	PathID      string     `json:"path_id"`
	Title       string     `json:"title"`
	Route       string     `json:"route,omitempty"` // human-readable path, for context
	Owner       string     `json:"owner"`           // accountable human/team - required
	Status      Status     `json:"status"`
	ExternalURL string     `json:"external_url,omitempty"` // its page in the tracker, from the tracker's answer
	CreatedAt   time.Time  `json:"created_at"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	// SentAt is when the tracker took the ticket, and SendError why it did not, as of the last
	// try. Neither is set where there was no tracker when the ticket was opened, and on a
	// ticket from before the store kept them.
	SentAt    *time.Time `json:"sent_at,omitempty"`
	SendError string     `json:"send_error,omitempty"`
	// Apps are the applications on the path when the ticket was opened: once it is closed,
	// nothing else says whose it was. Empty on a ticket from before the store kept them.
	Apps []string `json:"apps,omitempty"`
}

var (
	ErrMissingPathID = errors.New("ticket: path id required")
	ErrMissingOwner  = errors.New("ticket: owner required")
	ErrNotFound      = errors.New("ticket: not found")
)

// Store is an in-memory, optionally file-backed set of tickets, isolated per
// tenant and safe for concurrent use. A nil *Store is a valid no-op. When a
// webhook URL is set, creating a ticket also POSTs it to that external tracker.
type Store struct {
	writing    sync.Mutex // held by one change from start to end
	mu         sync.RWMutex
	path       string
	webhookURL string
	byTenant   map[string]map[string]Ticket // tenant -> id -> ticket; replaced by a change, not written to
	now        func() time.Time
	sealer     cryptostore.Sealer
}

// Option configures a Store.
type Option func(*Store)

// WithSealer encrypts the on-disk file at rest (and decrypts on load). The
// default Nop sealer writes plaintext.
func WithSealer(sealer cryptostore.Sealer) Option {
	return func(s *Store) {
		if sealer != nil {
			s.sealer = sealer
		}
	}
}

// Tickets is what the API depends on, so a deployment can keep remediation work in a
// file (one replica) or in Postgres (many) without the handler knowing which.
//
// Reads take a context and return an error for the same reason the suppression store's
// do: an empty list read from a broken database looks exactly like "no outstanding
// work", and a team would re-open tickets that already exist.
type Tickets interface {
	Create(ctx context.Context, t Ticket) (Ticket, error)
	Close(ctx context.Context, tenant, id string) (Ticket, error)
	List(ctx context.Context, tenant string) ([]Ticket, error)
	OpenForPath(ctx context.Context, tenant, pathID string) (Ticket, bool, error)
	Persistent() bool
	Dispatches() bool
}

// validate enforces the accountable minimum, shared by both backends so a ticket one
// accepts cannot be one the other would refuse.
func validate(t Ticket) error {
	if t.PathID == "" {
		return ErrMissingPathID
	}
	if t.Owner == "" {
		return ErrMissingOwner
	}
	return nil
}

// New builds a store. path enables file persistence; webhookURL enables external
// dispatch (empty → dry-run, the ticket is logged and tracked locally only).
func New(path, webhookURL string, opts ...Option) (*Store, error) {
	s := &Store{
		path:       path,
		webhookURL: webhookURL,
		byTenant:   map[string]map[string]Ticket{},
		now:        time.Now,
		sealer:     cryptostore.Nop(),
	}
	for _, opt := range opts {
		opt(s)
	}
	if path == "" {
		return s, nil
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Persistent reports whether tickets are file-backed.
func (s *Store) Persistent() bool { return s != nil && s.path != "" }

// Dispatches reports whether tickets are pushed to an external tracker.
func (s *Store) Dispatches() bool { return s != nil && s.webhookURL != "" }

func tenantKey(t string) string {
	if t == "" {
		return "default"
	}
	return t
}

// Create opens a ticket for a path. If an open ticket already exists for that
// path it is returned unchanged (idempotent - one open ticket per path), so a
// double-click can't fork the work. The new ticket is dispatched to the external
// tracker when one is configured, and so is an existing one that the tracker did
// not take: what came of it is on the ticket.
func (s *Store) Create(ctx context.Context, t Ticket) (Ticket, error) {
	t.Tenant = tnt.Normalize(t.Tenant)
	if s == nil {
		return Ticket{}, errors.New("ticket: store not configured")
	}
	if t.PathID == "" {
		return Ticket{}, ErrMissingPathID
	}
	if t.Owner == "" {
		return Ticket{}, ErrMissingOwner
	}
	t.Tenant = tenantKey(t.Tenant)

	s.writing.Lock()
	if existing, ok := s.openForPath(t.Tenant, t.PathID); ok {
		s.writing.Unlock()
		if unsent(existing, s.now()) {
			return s.dispatch(ctx, existing), nil
		}
		return existing, nil
	}
	t = opened(t, s.webhookURL, s.now())
	err := s.save(t)
	s.writing.Unlock()
	if err != nil {
		return Ticket{}, err
	}
	return s.dispatch(ctx, t), nil
}

// dispatch sends a saved ticket to the tracker and saves what came of it.
func (s *Store) dispatch(ctx context.Context, t Ticket) Ticket {
	if s.webhookURL == "" {
		return dryRun(t)
	}
	sent := dispatched(ctx, s.webhookURL, t, s.now)
	s.writing.Lock()
	defer s.writing.Unlock()
	t = s.byTenant[t.Tenant][t.ID] // it can have been closed meanwhile
	t.SentAt, t.SendError, t.ExternalURL = sent.SentAt, sent.SendError, sent.ExternalURL
	if err := s.save(t); err != nil {
		slog.Warn(notNoted, "id", t.ID, "err", err)
	}
	return t
}

// save puts a ticket in the store: on disk first, and in memory once it is there. One that
// cannot be saved does not take effect. The caller holds writing.
func (s *Store) save(t Ticket) error {
	next := maps.Clone(s.byTenant)
	m := maps.Clone(next[t.Tenant])
	if m == nil {
		m = map[string]Ticket{}
	}
	m[t.ID] = t
	next[t.Tenant] = m
	if err := s.persist(next); err != nil {
		return fmt.Errorf("ticket: %s could not be written: %w", s.path, err)
	}
	s.mu.Lock()
	s.byTenant = next
	s.mu.Unlock()
	return nil
}

// Close marks a ticket done (the path was remediated).
func (s *Store) Close(_ context.Context, tenant, id string) (Ticket, error) {
	tenant = tnt.Normalize(tenant)
	if s == nil {
		return Ticket{}, errors.New("ticket: store not configured")
	}
	s.writing.Lock()
	defer s.writing.Unlock()
	t, ok := s.byTenant[tenantKey(tenant)][id]
	if !ok {
		return Ticket{}, ErrNotFound
	}
	t.Status = StatusClosed
	closed := s.now().UTC()
	t.ClosedAt = &closed
	if err := s.save(t); err != nil {
		return Ticket{}, err
	}
	return t, nil
}

// List returns a tenant's tickets, newest first.
func (s *Store) List(_ context.Context, tenant string) ([]Ticket, error) {
	tenant = tnt.Normalize(tenant)
	if s == nil {
		return nil, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Ticket, 0, len(s.byTenant[tenant]))
	for _, t := range s.byTenant[tenant] {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// OpenForPath returns the open ticket for a path, if any - what the dashboard
// reads to show a "ticketed" badge.
func (s *Store) OpenForPath(_ context.Context, tenant, pathID string) (Ticket, bool, error) {
	tenant = tnt.Normalize(tenant)
	if s == nil {
		return Ticket{}, false, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.openForPath(tenant, pathID)
	return t, ok, nil
}

// openForPath assumes the caller holds one of the locks.
func (s *Store) openForPath(tenant, pathID string) (Ticket, bool) {
	for _, t := range s.byTenant[tenant] {
		if t.PathID == pathID && t.Status == StatusOpen {
			return t, true
		}
	}
	return Ticket{}, false
}

// opened is a new ticket as both backends save it.
func opened(t Ticket, webhookURL string, now time.Time) Ticket {
	t.ID = "tk-" + randHex()
	t.Status, t.CreatedAt, t.ClosedAt = StatusOpen, now.UTC(), nil
	if t.Title == "" {
		t.Title = "Remediate attack path " + t.PathID
	}
	t.SentAt, t.SendError, t.ExternalURL = nil, "", ""
	if webhookURL != "" {
		t.SendError = unanswered
	}
	return t
}

// unanswered is what a ticket says between being saved and the tracker's answer. A restart in
// that time leaves it there, and the ticket is one that the tracker may not have.
const unanswered = "no answer yet"

// unsent reports whether the tracker is known not to have a ticket, so that asking for it again
// sends it again. One that is a few seconds old and still waits is on its way.
func unsent(t Ticket, now time.Time) bool {
	return t.SendError != "" && (t.SendError != unanswered || now.Sub(t.CreatedAt) > 2*dispatchClient.Timeout)
}

const notNoted = "the ticket went to the tracker, and what came of it could not be saved"

// dispatchClient is the shared outbound client. A ticket webhook must never be able to
// hold a request handler open, so the timeout is short and explicit.
var dispatchClient = &http.Client{Timeout: 10 * time.Second}

func dryRun(t Ticket) Ticket {
	slog.Info("ticket created (dry-run - set TICKET_WEBHOOK_URL to dispatch)",
		"id", t.ID, "path", t.PathID, "owner", t.Owner)
	return t
}

// dispatched posts a saved ticket to the configured webhook and gives it back with what came of
// it. Best-effort: a tracker outage never fails the local create. Shared by both backends: where
// the ticket is stored has nothing to do with who is told about it.
func dispatched(ctx context.Context, webhookURL string, t Ticket, now func() time.Time) Ticket {
	// Whoever asked can close the page before the tracker answers. It goes on, or the tracker
	// has a ticket that the board says was not sent.
	page, err := post(context.WithoutCancel(ctx), webhookURL, t)
	if err != nil {
		metrics.OutboundFailures.WithLabelValues("ticket").Inc()
		slog.Warn("the tracker did not take a ticket (tracked locally)", "id", t.ID, "err", httpx.Reason(err))
		t.SendError = "it did not answer"
		if said := (refusal)(""); errors.As(err, &said) {
			t.SendError = string(said)
		}
		return t
	}
	at := now().UTC()
	t.SentAt, t.SendError, t.ExternalURL = &at, "", page
	return t
}

// refusal is what the tracker did instead of taking a ticket, in words for the board.
type refusal string

func (r refusal) Error() string { return string(r) }

// post sends a ticket, and reads from the answer where its page in the tracker is.
func post(ctx context.Context, webhookURL string, t Ticket) (page string, err error) {
	t.SendError, t.Apps = "", nil // the engine's own notes
	body, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := dispatchClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.Request.Method != http.MethodPost {
		// Such a redirect asks for a page, a sign-in most often, and leaves the ticket behind,
		// whatever that page answers.
		return "", refusal(fmt.Sprintf("it sent the ticket on to %s, which did not get it", resp.Request.URL.Host))
	}
	if resp.StatusCode >= 300 {
		return "", refusal(strings.TrimSpace(fmt.Sprintf("it answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))))
	}
	return pageOf(resp), nil
}

// pageOf is the address of the ticket's page as the tracker's answer gives it: html_url (GitHub's
// url is for programs), url or self in its JSON, or the Location header. It is for people to
// open. The engine does not ask for it, and takes nothing but a web address.
func pageOf(resp *http.Response) string {
	var answer struct {
		HTMLURL string `json:"html_url"`
		URL     string `json:"url"`
		Self    string `json:"self"`
	}
	// Not JSON, or another type in one of them: what could be read counts.
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer)
	pages := []string{answer.HTMLURL, answer.URL, answer.Self}
	if l, err := resp.Location(); err == nil {
		pages = append(pages, l.String())
	}
	for _, page := range pages {
		u, err := url.Parse(page)
		if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(page) <= 2048 {
			u.User = nil // a relative Location gets the webhook's own
			return u.String()
		}
	}
	return ""
}

func randHex() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ── persistence ─────────────────────────────────────────────────────

type fileShape struct {
	Tickets []Ticket `json:"tickets"`
}

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(b) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	if b, err = s.sealer.Open(b); err != nil {
		return fmt.Errorf("ticket: decrypt %s: %w", s.path, err)
	}
	var f fileShape
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("ticket: parse %s: %w", s.path, err)
	}
	for _, t := range f.Tickets {
		t.Tenant = tnt.Normalize(t.Tenant) // written before the tenant had one spelling
		if s.byTenant[t.Tenant] == nil {
			s.byTenant[t.Tenant] = map[string]Ticket{}
		}
		s.byTenant[t.Tenant][t.ID] = t
	}
	return nil
}

func (s *Store) persist(byTenant map[string]map[string]Ticket) error {
	if s.path == "" {
		return nil
	}
	var f fileShape
	for _, m := range byTenant {
		for _, t := range m {
			f.Tickets = append(f.Tickets, t)
		}
	}
	sort.Slice(f.Tickets, func(i, j int) bool {
		if f.Tickets[i].Tenant != f.Tickets[j].Tenant {
			return f.Tickets[i].Tenant < f.Tickets[j].Tenant
		}
		return f.Tickets[i].ID < f.Tickets[j].ID
	})

	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if b, err = s.sealer.Seal(b); err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// Unique temp name (not a shared "<path>.tmp") so two concurrent writers can't
	// corrupt each other's partial write; the rename is atomic and the last
	// consistent snapshot wins.
	// Synced before and after the rename (atomicfile): atomic is not durable.
	return atomicfile.Write(s.path, b, 0o600)
}

// Package notify pushes drift alerts - "a new attack path appeared" - to a
// chat/SOAR webhook, turning the analyzer's passes into something a team sees in
// its daily workflow. It is optional: with no webhook configured the Noop
// notifier is used and drift is only logged.
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

// PathSummary is the human-readable digest of one attack path.
type PathSummary struct {
	ID               string  `json:"id"`
	Route            string  `json:"route"` // "a → b → c"
	Score            float64 `json:"score"`
	RuntimeConfirmed bool    `json:"runtime_confirmed"`
	KEV              bool    `json:"kev"`
}

// DriftEvent is the change in critical paths between two analysis passes.
type DriftEvent struct {
	Tenant   string        `json:"tenant"`
	Appeared []PathSummary `json:"appeared"`
	Resolved []PathSummary `json:"resolved"`
}

// Empty reports whether nothing changed.
func (d DriftEvent) Empty() bool { return len(d.Appeared) == 0 && len(d.Resolved) == 0 }

// Join is what two events changed together, for a receiver that did not get the older one. A
// route that appeared in one and was resolved in the other is in neither list: it stands as
// the receiver last heard of it.
func Join(older, newer DriftEvent) DriftEvent {
	except := func(list []PathSummary, others ...[]PathSummary) []PathSummary {
		named := map[string]bool{}
		for _, p := range slices.Concat(others...) {
			named[p.ID] = true
		}
		return slices.DeleteFunc(slices.Clone(list), func(p PathSummary) bool { return named[p.ID] })
	}
	return DriftEvent{Tenant: newer.Tenant,
		Appeared: append(except(older.Appeared, newer.Appeared, newer.Resolved), except(newer.Appeared, older.Resolved)...),
		Resolved: append(except(older.Resolved, newer.Resolved, newer.Appeared), except(newer.Resolved, older.Appeared)...)}
}

// Notifier delivers drift events.
type Notifier interface {
	Enabled() bool
	Notify(ctx context.Context, ev DriftEvent) error
}

// Noop drops events (alerting disabled).
type Noop struct{}

func (Noop) Enabled() bool                            { return false }
func (Noop) Notify(context.Context, DriftEvent) error { return nil }

// Webhook posts drift events to a chat/SOAR endpoint. Format "slack" sends a
// Slack-compatible `{"text": …}` message (also works for Mattermost/Discord-ish
// receivers); "generic" POSTs the raw DriftEvent JSON for SOAR/SIEM consumers.
type Webhook struct {
	url    string
	format string
	client *http.Client
}

// New returns a Webhook notifier, or Noop when url is empty.
func New(url, format string) Notifier {
	if url == "" {
		return Noop{}
	}
	if format == "" {
		format = "slack"
	}
	return &Webhook{url: url, format: format, client: &http.Client{Timeout: 10 * time.Second}}
}

func (w *Webhook) Enabled() bool { return true }

// Notify sends the event. A receiver that does not take it, for its length most often, gets it
// once more without the names of the routes: how many there are is short.
func (w *Webhook) Notify(ctx context.Context, ev DriftEvent) error {
	if ev.Empty() {
		return nil
	}
	err := w.post(ctx, ev, ev)
	if httpx.Refused(err) {
		slog.Warn("the drift webhook refused an alert: it is sent the numbers alone", "tenant", ev.Tenant, "err", httpx.Reason(err))
		err = w.post(ctx, ev, DriftEvent{Tenant: ev.Tenant})
	}
	return err
}

// post sends an event with the routes of named, which are all of them or none.
func (w *Webhook) post(ctx context.Context, ev, named DriftEvent) error {
	var payload any
	if w.format == "generic" {
		payload = struct {
			DriftEvent
			AppearedTotal int `json:"appeared_total"`
			ResolvedTotal int `json:"resolved_total"`
		}{named, len(ev.Appeared), len(ev.Resolved)}
	} else {
		payload = map[string]string{"text": slackText(ev, named)}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if err := httpx.Do(ctx, w.client, http.MethodPost, w.url, nil, "application/json", body, nil); err != nil {
		return fmt.Errorf("drift webhook: %w", err)
	}
	return nil
}

// maxListed is how many routes a chat message names. The first alert after a while can have
// hundreds, and a chat cuts or refuses a message that is too long.
const maxListed = 20

func slackText(ev, named DriftEvent) string {
	var b strings.Builder
	scope := ev.Tenant
	if scope == "" {
		scope = "default"
	}
	if len(ev.Appeared) > 0 {
		fmt.Fprintf(&b, ":rotating_light: *PerspectiveGraph drift* (tenant `%s`): %d new critical attack path%s\n",
			scope, len(ev.Appeared), plural(len(ev.Appeared)))
		if len(named.Appeared) == 0 {
			b.WriteString("• not named here: the message with their names was refused. The dashboard lists them\n")
		}
		for i, p := range named.Appeared {
			if i == maxListed {
				fmt.Fprintf(&b, "• and %d more\n", len(ev.Appeared)-i)
				break
			}
			tags := ""
			if p.RuntimeConfirmed {
				tags += " ⚡runtime"
			}
			if p.KEV {
				tags += " 🔥KEV"
			}
			fmt.Fprintf(&b, "• %s  (%.0f%%)%s\n", p.Route, p.Score*100, tags)
		}
	}
	if len(ev.Resolved) > 0 {
		fmt.Fprintf(&b, ":white_check_mark: %d path%s resolved\n", len(ev.Resolved), plural(len(ev.Resolved)))
	}
	return strings.TrimRight(b.String(), "\n")
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// LogDrift emits a structured drift log line (always, regardless of webhook).
func LogDrift(ev DriftEvent) {
	if ev.Empty() {
		return
	}
	slog.Warn("attack-path drift",
		"tenant", ev.Tenant, "appeared", len(ev.Appeared), "resolved", len(ev.Resolved))
}

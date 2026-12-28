package graph

import (
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// An alert says what happened at one moment, and nobody comes back to say that it is over.
// So a node keeps its latest alert with the time it fired, and it counts as live for a
// window from then. Every read that hands out nodes sees to that (Settled): past the window
// ontology.PropRuntimeAlert is gone, and the time, the rule and the priority are still there.

// DefaultAlertWindow is how long an alert counts as live unless SetAlertWindow says otherwise.
const DefaultAlertWindow = 24 * time.Hour

var alertWindow atomic.Int64

func init() { SetAlertWindow(DefaultAlertWindow) }

// SetAlertWindow sets how long an alert counts as live, for the alerts already stored too.
// Zero or less keeps the default.
func SetAlertWindow(d time.Duration) {
	if d <= 0 {
		d = DefaultAlertWindow
	}
	alertWindow.Store(int64(d))
}

// alertKeys are the properties of one alert: they are written over, and kept, together.
var alertKeys = []string{ontology.PropRuntimeAlert, ontology.PropRuntimeAlertAt, ontology.PropRuntimeRule,
	ontology.PropRuntimePriority, "runtime_output", "proc_cmdline"}

// AlertTime is when the alert on a node fired. ok is false where there is none, or no time of
// it.
func AlertTime(props map[string]any) (at time.Time, ok bool) {
	s, _ := props[ontology.PropRuntimeAlertAt].(string)
	at, err := time.Parse(time.RFC3339, s)
	return at, err == nil
}

// HasAlert reports whether a write brings an alert, which the stored one may overrule (Outdated).
func HasAlert(props map[string]any) bool {
	_, ok := AlertTime(props)
	return ok
}

// dateAlert writes when the alert of a report fired: when it was received, for one that does
// not say, or that names a time still to come. What the report does not say of its alert is
// written empty, or the rule of the alert before it would stand beside this one's time. It
// writes to props.
func dateAlert(props map[string]any, received time.Time) {
	if props[ontology.PropRuntimeAlert] != true {
		return
	}
	at, ok := AlertTime(props)
	if !ok || at.After(received) {
		at = received
	}
	for _, k := range alertKeys {
		if _, said := props[k]; !said {
			props[k] = ""
		}
	}
	props[ontology.PropRuntimeAlertAt] = at.UTC().Format(time.RFC3339)
}

// alertEnd is when the alert of a node stops counting as live. One stored before its time was
// kept has none: how old it is cannot be told, and it does not count.
func alertEnd(props map[string]any) time.Time {
	at, ok := AlertTime(props)
	if props[ontology.PropRuntimeAlert] != true || !ok {
		return time.Time{}
	}
	return at.Add(time.Duration(alertWindow.Load()))
}

// NextAlertEnd is when the first of the live alerts on these nodes stops counting, or the
// zero time when there is none. A graph nobody writes to changes then.
func NextAlertEnd(nodes []ontology.Node) time.Time {
	var next time.Time
	for _, n := range nodes {
		if end := alertEnd(n.Properties); !end.IsZero() && (next.IsZero() || end.Before(next)) {
			next = end
		}
	}
	return next
}

// Outdated lists the properties of a write that must not go over the stored ones of a node.
// Of a write that came late, what the node has: its source has reported the asset again since.
// Two go by a time of their own, because a later report of the asset may have said nothing of
// them: an answer (IsClaim), which is outdated when its source has given that one again
// (lateClaim), and an alert, which is when it is not later than the alert the node has.
func Outdated(stored, written map[string]any, late bool, lateClaim func(key string) bool) []string {
	fired, isAlert := AlertTime(written)
	last, had := AlertTime(stored)
	var out []string
	for k := range written {
		_, has := stored[k]
		if isAlert && slices.Contains(alertKeys, k) {
			if had && !fired.After(last) {
				out = append(out, k)
			}
		} else if IsClaim(k) {
			// The next report of the same change leaves no origin where it says no.
			_, number, mark := marked(k, strings.SplitN(k, ":", 3)[1])
			if late && (lateClaim(k) || mark && number == changeNumber(stored)) {
				out = append(out, k)
			}
		} else if late && has {
			out = append(out, k)
		}
	}
	return out
}

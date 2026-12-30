package action

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/outbound"
)

// refusedFor is how long a pull request or a commit is left alone after the forge refused it
// for good reason - it is gone, or the token may not write there. Asked on every pass, it cost
// a call each time, and the calls that count against the forge's limits.
const refusedFor = 10 * time.Minute

// delivery tells a forge what the passes found, behind the analysis: a forge that did not
// answer held up every tenant's, ten seconds for each call. What a pass says of a tenant
// replaces what an earlier one had left to say.
type delivery[M any] struct {
	kind string // in perspectivegraph_outbound_failures_total
	line *outbound.Line[M]
	// todo is what the forge has not heard yet of a message.
	todo func(tenant string, m M) []errand
	held func(ctx context.Context, tenant string) bool
	// refused is when each pull request or commit may be asked about again, and unanswered
	// when one last got no answer: it goes last, or it would hold up the others each time.
	refused, unanswered map[string]time.Time
}

// errand is something to tell the forge about one pull request or one commit, its key.
type errand struct {
	key string
	run func(ctx context.Context) error
}

func newDelivery[M any](kind string, todo func(tenant string, m M) []errand) *delivery[M] {
	d := &delivery[M]{
		kind: kind, todo: todo,
		held:    func(context.Context, string) bool { return true },
		refused: map[string]time.Time{}, unanswered: map[string]time.Time{},
	}
	d.line = outbound.New(kind, func(_, newer M) M { return newer }, d.tell)
	return d
}

func (d *delivery[M]) whileHeld(held func(ctx context.Context, tenant string) bool) { d.held = held }

// hear takes what a pass has to say. A dry run calls nobody, so it is done here and now.
func (d *delivery[M]) hear(ctx context.Context, tenant string, m M, dryRun bool) {
	if !dryRun {
		d.line.Put(ctx, tenant, m)
		return
	}
	for _, e := range d.todo(tenant, m) {
		_ = e.run(ctx)
	}
}

// tell runs the errands, one after the other. It stops where the forge itself is the trouble,
// and the error keeps the message for a later try. It also stops, for good, once a newer pass
// speaks for the tenant, here or in the replica that analyses it now: a status it posted
// after that would be out of date.
func (d *delivery[M]) tell(ctx context.Context, tenant string, m M) error {
	now := time.Now()
	over := func(_ string, at time.Time) bool { return now.Sub(at) > time.Hour }
	maps.DeleteFunc(d.refused, over)
	maps.DeleteFunc(d.unanswered, over)
	errands := d.todo(tenant, m)
	slices.SortStableFunc(errands, func(a, b errand) int { return d.unanswered[a.key].Compare(d.unanswered[b.key]) })

	told := false
	for _, e := range errands {
		if now.Before(d.refused[e.key]) {
			continue
		}
		if d.line.Newer(tenant) {
			return nil
		}
		if !d.held(ctx, tenant) {
			slog.Info("not told: this replica does not hold the tenant now, and the next pass of the one that does tells it",
				"what", d.kind, "tenant", tenant)
			return nil
		}
		err := e.run(ctx)
		if err == nil {
			told = true
			delete(d.unanswered, e.key)
			continue
		}
		if ctx.Err() != nil {
			return err // stopping: the forge did nothing wrong
		}
		metrics.OutboundFailures.WithLabelValues(d.kind).Inc()
		if away(err) {
			d.unanswered[e.key] = now
			if told {
				err = outbound.Partly(err)
			}
			return err
		}
		d.refused[e.key] = now.Add(refusedFor)
		slog.Error("the forge refused it: not asked again for a while",
			"what", d.kind, "about", strings.ReplaceAll(e.key, "\x00", " "), "for", refusedFor, "err", err)
	}
	return nil
}

// away reports whether an error is about the forge and not about what was asked of it: no
// answer, an error of its own, too many requests, or a token that it does not take.
func away(err error) bool {
	code, says := httpx.Status(err), strings.ToLower(err.Error())
	return code == 0 || code >= http.StatusInternalServerError ||
		code == http.StatusUnauthorized || code == http.StatusTooManyRequests ||
		httpx.Wait(err) > 0 || strings.Contains(says, "rate limit") || strings.Contains(says, "too quickly")
}

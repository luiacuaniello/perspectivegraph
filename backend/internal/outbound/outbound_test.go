package outbound

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

// receiver is what a line sends to: it takes a message, refuses it, or keeps it waiting.
type receiver struct {
	hold chan struct{} // when set, a delivery waits until it is closed

	mu    sync.Mutex
	start time.Time
	heard []string
	down  error
}

func (r *receiver) send(ctx context.Context, tenant, m string) error {
	r.mu.Lock()
	r.heard = append(r.heard, fmt.Sprintf("%s %s:%s", time.Since(r.start), tenant, m))
	down := r.down
	r.mu.Unlock()
	if r.hold != nil {
		select {
		case <-r.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return down
}

// answer is what it says to a delivery from now on: nil takes it.
func (r *receiver) answer(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.start, r.down = time.Now(), err
}

// said is what the receiver was sent since the last look, and how long after its answer changed.
func (r *receiver) said() string {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	defer func() { r.heard = nil }()
	return strings.Join(r.heard, ", ")
}

func newLine() (*Line[string], *receiver) {
	r := &receiver{start: time.Now()}
	return New("message", func(older, newer string) string { return older + "+" + newer }, r.send), r
}

// The analysis hands a message over and goes on. What comes in while one is on its way waits,
// joined into one message per tenant.
func TestAMessageOnItsWayHoldsNobodyUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		l, r := newLine()
		r.hold = make(chan struct{})
		l.Put(ctx, "acme", "1")
		if got := r.said(); got != "0s acme:1" {
			t.Fatalf("sent %q, want the first at once", got)
		}
		for _, m := range []string{"2", "3"} {
			l.Put(ctx, "acme", m)
			l.Put(ctx, "globex", m)
		}
		if got := r.said(); got != "" || !l.Newer("acme") || l.Newer("initech") {
			t.Fatalf("sent %q while another is on its way; one waits for acme: %v, for initech: %v", got, l.Newer("acme"), l.Newer("initech"))
		}
		close(r.hold)
		if got := r.said(); got != "0s acme:2+3, 0s globex:2+3" {
			t.Errorf("then sent %q, want one message per tenant", got)
		}
		l.Put(ctx, "acme", "4")
		if got := r.said(); got != "0s acme:4" {
			t.Errorf("after everything was sent, sent %q", got)
		}
		if l.Newer("acme") {
			t.Error("a message waits, though everything was sent")
		}
	})
}

// A receiver that refuses is asked again, less and less often, with what is new by then.
func TestARefusedMessageIsTriedAgainAfterAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		l, r := newLine()
		r.answer(errors.New("no route to host"))
		l.Put(ctx, "acme", "1")
		time.Sleep(30 * time.Second)
		l.Put(ctx, "acme", "2") // does not end the pause
		time.Sleep(40 * time.Minute)
		if got, want := r.said(), "0s acme:1, 1m0s acme:1+2, 3m0s acme:1+2, 7m0s acme:1+2, 15m0s acme:1+2, 25m0s acme:1+2, 35m0s acme:1+2"; got != want {
			t.Errorf("sent %q, want %q", got, want)
		}
		r.answer(nil)
		time.Sleep(10 * time.Minute)
		if got := r.said(); got != "4m30s acme:1+2" {
			t.Errorf("sent %q, want the message the receiver now takes, once", got)
		}
		r.answer(errors.New("no route to host"))
		l.Put(ctx, "acme", "3")
		time.Sleep(90 * time.Second)
		if got := r.said(); got != "0s acme:3, 1m0s acme:3" {
			t.Errorf("sent %q, want the pauses to start over after a success", got)
		}
		// One that took a part of the message is there: it is not left alone for longer.
		r.answer(Partly(errors.New("too many requests")))
		time.Sleep(3 * time.Minute)
		if got := r.said(); got != "1m30s acme:3, 2m30s acme:3" {
			t.Errorf("sent %q, want each try a minute after the last", got)
		}
		r.answer(nil)
		time.Sleep(time.Hour)
	})
}

// A message the receiver never takes does not keep the other tenants' from it.
func TestTheTenantsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		var heard []string
		l := New("message", func(_, newer string) string { return newer }, func(_ context.Context, tenant, m string) error {
			heard = append(heard, tenant)
			if m == "too long" {
				return errors.New("400 Bad Request")
			}
			return nil
		})
		l.Put(ctx, "acme", "too long")
		l.Put(ctx, "globex", "hello")
		time.Sleep(90 * time.Second)
		synctest.Wait()
		if want := []string{"acme", "globex", "acme"}; !slices.Equal(heard, want) {
			t.Errorf("served %q, want %q", heard, want)
		}
		l.Put(ctx, "acme", "short")
		time.Sleep(time.Hour)
	})
}

// The pause is as long as the receiver asks for, within reason. And the log says why, without
// the address: whoever has a chat's webhook can write to it.
func TestTheReceiverSaysHowLongToWait(t *testing.T) {
	var log bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	for asked, want := range map[string]time.Duration{"": time.Minute, "5": time.Minute, "300": 5 * time.Minute, "86400": time.Hour} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", asked)
			http.Error(w, "busy", http.StatusTooManyRequests)
		}))
		busy := httpx.Do(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/hooks/s3cret", nil, "", nil, nil)
		srv.Close()
		synctest.Test(t, func(t *testing.T) {
			log.Reset()
			l, r := newLine()
			r.answer(busy)
			l.Put(context.Background(), "acme", "1")
			if r.said(); !strings.Contains(log.String(), "next_try_in="+want.String()) || !strings.Contains(log.String(), "busy") || strings.Contains(log.String(), "s3cret") {
				t.Errorf("asked to wait %q, the log says %s", asked, &log)
			}
			r.answer(nil)
			time.Sleep(2 * time.Hour)
			if got := r.said(); got != want.String()+" acme:1" {
				t.Errorf("asked to wait %q: sent %q, want it after %v", asked, got, want)
			}
		})
	}
}

// A line ends with its context, in a delivery as in a pause: the bubble fails on a goroutine
// that is left.
func TestALineEndsWithTheContext(t *testing.T) {
	for name, hold := range map[string]chan struct{}{"in a delivery": make(chan struct{}), "in a pause": nil} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(context.Background())
				l, r := newLine()
				if hold != nil {
					r.hold = make(chan struct{})
				}
				r.answer(errors.New("no route to host"))
				l.Put(ctx, "acme", "1")
				l.Put(ctx, "globex", "1")
				if got := r.said(); got != "0s acme:1" {
					t.Fatalf("sent %q", got)
				}
				stop()
				if got := r.said(); got != "" {
					t.Errorf("sent %q after the engine was told to stop", got)
				}
			})
		})
	}
}

// Package outbound is the way to a system the engine tells things: a chat, a code forge. The
// analysis hands a message over and goes on. A receiver that is slow, or away, does not hold
// it up, and what it did not take waits for it.
package outbound

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

// After a failure the receiver is left alone: for shortPause, then twice as long each time, up
// to longPause. Its answer can ask for more (Retry-After), up to longestWait.
const (
	shortPause  = time.Minute
	longPause   = 10 * time.Minute
	longestWait = time.Hour
)

// Line delivers messages to one receiver, one at a time, on a goroutine of its own that ends
// when there is nothing left to deliver, or with the context. While one is on its way, or the
// receiver is left alone, there is room for one message per tenant: the next is joined to it.
type Line[M any] struct {
	what string
	join func(older, newer M) M
	send func(ctx context.Context, tenant string, m M) error

	mu      sync.Mutex
	running bool
	waiting map[string]M
	turn    []string // the tenants with a message waiting, in the order they are served
}

// New makes a line. what names its messages in the log. join makes one message of two that
// wait. send delivers one, and an error from it keeps the message for the next try.
func New[M any](what string, join func(older, newer M) M, send func(ctx context.Context, tenant string, m M) error) *Line[M] {
	return &Line[M]{what: what, join: join, send: send, waiting: map[string]M{}}
}

// Put hands a tenant's message over and returns at once.
func (l *Line[M]) Put(ctx context.Context, tenant string, m M) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if older, ok := l.waiting[tenant]; ok {
		m = l.join(older, m)
	} else {
		l.turn = append(l.turn, tenant)
	}
	l.waiting[tenant] = m
	if !l.running {
		l.running = true
		go l.run(ctx)
	}
}

func (l *Line[M]) run(ctx context.Context) {
	pause := shortPause
	for {
		tenant, m, ok := l.next(ctx)
		if !ok {
			return
		}
		err := l.send(ctx, tenant, m)
		if err == nil {
			pause = shortPause
			continue
		}
		l.keep(tenant, m)
		if ctx.Err() != nil {
			continue // stopping: next ends the line
		}
		if errors.As(err, new(partly)) {
			pause = shortPause
		}
		wait := min(max(pause, httpx.Wait(err)), longestWait)
		pause = min(2*pause, longPause)
		slog.Warn("not delivered: tried again later, with what is new by then",
			"what", l.what, "tenant", tenant, "next_try_in", wait, "err", httpx.Reason(err))
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

// Newer reports whether a later message of the tenant waits behind the one that is being sent.
func (l *Line[M]) Newer(tenant string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.waiting[tenant]
	return ok
}

// partly is the error of a message that the receiver took a part of.
type partly struct{ error }

func (p partly) Unwrap() error { return p.error }

// Partly says that the receiver took a part of the message before err: it is there, and the
// pauses start again from the short one.
func Partly(err error) error { return partly{err} }

// next takes the message to deliver now. Without one the line ends, and Put starts it again.
func (l *Line[M]) next(ctx context.Context) (tenant string, m M, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.turn) == 0 || ctx.Err() != nil {
		l.running = false
		return tenant, m, false
	}
	tenant, l.turn = l.turn[0], l.turn[1:]
	m = l.waiting[tenant]
	delete(l.waiting, tenant)
	return tenant, m, true
}

// keep puts back a message that was not delivered, behind the other tenants', joined to what
// came in meanwhile.
func (l *Line[M]) keep(tenant string, m M) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if newer, ok := l.waiting[tenant]; ok {
		m = l.join(m, newer)
	} else {
		l.turn = append(l.turn, tenant)
	}
	l.waiting[tenant] = m
}

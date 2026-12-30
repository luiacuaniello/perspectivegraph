package audit

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"
)

// Reads is a Recorder that folds repeated reads. The first read of a kind - one action, by
// one subject with one role in one tenant, with the same fields - is recorded at once, as
// it happens; the same read made again is counted, and at the end of each window the
// repeats become one record: the read's own fields, plus how many times it was repeated
// and when first and last. A kind not read again for a window is forgotten, and its next
// read is recorded at once again.
//
// A dashboard polls every few seconds, and every poll is a read of the attack map: each
// one a record, in a chain whose appends are serialised. Folded, a user watching the same
// view all day leaves one record a window instead of a dozen, and nothing about who read
// what, from where and when is lost - a read whose result changed is another kind.
//
// The actions it is given are folded, and the refusal of a caller who is signed in, or let in
// as a visitor (see folds). Every other record goes through as it is, so a write that happened,
// an export and a credential turned away stay one record per event. A crash loses the repeats
// not yet written, never a first read.
type Reads struct {
	next    Recorder
	actions map[string]bool
	window  time.Duration
	now     func() time.Time

	mu     sync.Mutex
	kinds  map[[sha256.Size]byte]*repeats
	closed bool

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// repeats is one kind of read, and its repeats since it was last written.
type repeats struct {
	action, subject, role, tenant string
	fields                        map[string]any
	n                             int
	first, last                   time.Time // of the repeats; last is of the latest read
}

// maxReadKinds bounds how many kinds of read are followed at once, and so the memory
// folding takes. Past it a new kind is recorded every time it is read, as without folding.
const maxReadKinds = 4096

// NewReads folds the given actions of next's records over window. A window of zero or less
// folds nothing.
func NewReads(next Recorder, window time.Duration, actions ...string) *Reads {
	r := &Reads{
		next:    next,
		actions: map[string]bool{},
		window:  window,
		now:     time.Now,
		kinds:   map[[sha256.Size]byte]*repeats{},
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	if window <= 0 {
		r.closed = true
		close(r.done)
		return r
	}
	for _, a := range actions {
		r.actions[a] = true
	}
	go r.run()
	return r
}

// folds reports whether a record's repeats are counted. Beside the reads it is the refusal of a
// caller the instance let in, whose role does not allow what it asked for: the only auth.deny
// that names a role. That caller gets the same answer as often as the rate limit lets it ask,
// and one record each time would fill the log. A credential turned away names no role: how
// many of those there are is what tells somebody guessing.
func (r *Reads) folds(action, role string) bool {
	return r.actions[action] || action == "auth.deny" && role != ""
}

// Record records the first read of a kind and counts its repeats; any other record goes
// straight through.
func (r *Reads) Record(ctx context.Context, action, subject, role, tenant string, fields map[string]any) {
	if r.folds(action, role) {
		if key, ok := kindOf(action, subject, role, tenant, fields); ok && r.repeated(key, action, subject, role, tenant, fields) {
			return
		}
	}
	r.next.Record(ctx, action, subject, role, tenant, fields)
}

// repeated counts a read of a kind already recorded, and reports whether it was one. A new
// kind is followed from now on, up to maxReadKinds.
func (r *Reads) repeated(key [sha256.Size]byte, action, subject, role, tenant string, fields map[string]any) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	now := r.now()
	if k := r.kinds[key]; k != nil {
		if k.n == 0 {
			k.first = now
		}
		k.n++
		k.last = now
		return true
	}
	if len(r.kinds) < maxReadKinds {
		r.kinds[key] = &repeats{action: action, subject: subject, role: role, tenant: tenant, fields: fields, last: now}
	}
	return false
}

// kindOf is what makes two reads the same read. The fields are part of it: two views of the
// attack map that showed different paths are two kinds.
func kindOf(action, subject, role, tenant string, fields map[string]any) ([sha256.Size]byte, bool) {
	b, err := json.Marshal([]any{action, subject, role, tenant, fields})
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(b), true
}

func (r *Reads) run() {
	defer close(r.done)
	ticker := time.NewTicker(r.window)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.flush(false)
		case <-r.stop:
			r.flush(true)
			return
		}
	}
}

// flush writes one record for every kind of read repeated since it was last written, and
// forgets the kinds not read for a window. Closing, it writes what is left and follows no
// kind any more.
func (r *Reads) flush(closing bool) {
	r.mu.Lock()
	now := r.now()
	var due []repeats
	for key, k := range r.kinds {
		if k.n > 0 {
			due = append(due, *k)
			k.n = 0
		} else if now.Sub(k.last) >= r.window {
			delete(r.kinds, key)
		}
	}
	if closing {
		r.closed = true
		clear(r.kinds)
	}
	r.mu.Unlock()

	slices.SortFunc(due, func(a, b repeats) int { return cmp.Compare(a.first.UnixNano(), b.first.UnixNano()) })
	for _, k := range due {
		fields := make(map[string]any, len(k.fields))
		maps.Copy(fields, k.fields)
		fields["repeats"] = k.n
		fields["first"] = k.first.UTC().Format(time.RFC3339Nano)
		fields["last"] = k.last.UTC().Format(time.RFC3339Nano)
		// No request's context: the record stands for many requests, so it names none.
		r.next.Record(context.Background(), k.action, k.subject, k.role, k.tenant, fields)
	}
}

// Close writes the repeats not yet written, and stops folding: what is recorded after it
// goes straight through.
func (r *Reads) Close() error {
	r.once.Do(func() { close(r.stop) })
	<-r.done
	return nil
}

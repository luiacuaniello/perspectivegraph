package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// Large events, and knowing when all of one has landed.
//
// A NATS message is capped by the server's max_payload - 1 MiB by default - and one
// event was one message. The Kubernetes and IAM collectors put a whole cluster or account
// in one event, so a large estate was refused at ingest with a 502 and never reached the
// graph at all; genload split its events for exactly this reason, and nothing else did.
// Every event over the limit is now split into chunks, nodes first, each a valid event
// carrying the original's source, kind, time and tenant.
//
// Splitting has a price the merge gate would pay: an ingest can now be several messages,
// consumed by several replicas, and an analyzer pass can run between them - over half a
// report, whose verdict may be clean because the half that makes it red has not landed.
// So an ingest is a batch: its messages carry the batch id, each consumer records the one
// it applied in a key-value bucket every replica shares, and BatchStatus says when the
// last one landed. The gate waits for that before it trusts a verdict.

// ErrTooLarge is returned for an event holding one node or edge that does not fit in a
// message, alone or with the nodes it has to travel with, or whose nodes would have to
// travel too often (splitEvent). Nothing can split it further. It reports TooLarge, which the
// ingest door answers with 413 rather than 502 - without the bus importing the HTTP layer.
var ErrTooLarge error = tooLargeError{"a node or an edge, with the images and CVEs it refers to, is too large for the messages of the event bus"}

// errTooOften is the ErrTooLarge of an event whose nodes would have to travel too often: no
// element of it is too large, and sent in parts it can pass.
var errTooOften error = tooLargeError{"the event joins so many images to so many CVEs that the event bus would carry them over and over: send it in parts, a few images in each"}

type tooLargeError struct{ why string }

func (e tooLargeError) Error() string { return e.why }
func (tooLargeError) TooLarge() bool  { return true }
func (tooLargeError) Is(err error) bool {
	_, is := err.(tooLargeError)
	return is
}

// Message headers of a batched publish.
const (
	hdrBatch = "Pg-Batch"
	hdrSeq   = "Pg-Batch-Seq"
	hdrTotal = "Pg-Batch-Total"
)

// batchTTL is how long the bucket remembers a batch - far longer than a gate waits, and
// longer than a failing event is retried: a batch forgotten before its last message landed
// is never complete, and a complete snapshot in it would retract nothing.
const batchTTL = 3 * time.Hour

// headerRoom is what a message keeps free under max_payload for its headers.
const headerRoom = 1024

// maxAgain is how many times its own size an event may have the bus carry again, in images
// and CVEs that are sent with every chunk that needs them. An export of a whole registry, in
// which each edge needs another image, takes about two.
const maxAgain = 4

var batchIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// BatchStatus is how much of one ingest has been applied to the graph.
type BatchStatus struct {
	ID       string
	Tenant   string
	Messages int
	Applied  int
	// AppliedAt is when the last message was applied - set only once all of them were.
	AppliedAt time.Time
}

// Complete reports whether every message of the batch has been applied.
func (s BatchStatus) Complete() bool { return s.Messages > 0 && s.Applied >= s.Messages }

// messageLimit is the largest event body one message may carry on this connection.
func (b *Broker) messageLimit() int {
	return int(b.nc.MaxPayload()) - headerRoom
}

// PublishBatch publishes an ingest's events as one batch, splitting any that exceed the
// message limit, and returns the batch id and how many messages it took. The id is empty
// when the batch cannot be tracked - the events are still published.
func (b *Broker) PublishBatch(ctx context.Context, events []ontology.Event) (string, int, error) {
	return b.publishBatch(ctx, events, b.subjectFor)
}

// PublishGateBatch is PublishBatch on the gate lane, for an ingest a merge gate may be
// waiting on: it is consumed beside the bulk lane rather than behind it (see durableName).
func (b *Broker) PublishGateBatch(ctx context.Context, events []ontology.Event) (string, int, error) {
	return b.publishBatch(ctx, events, b.gateSubjectFor)
}

func (b *Broker) publishBatch(ctx context.Context, events []ontology.Event, subjectFor func(string) string) (string, int, error) {
	var bodies [][]byte
	var subjects []string
	for _, ev := range events {
		chunks, err := splitEvent(ev, b.messageLimit())
		if err != nil {
			return "", 0, err
		}
		for _, c := range chunks {
			bodies = append(bodies, c)
			subjects = append(subjects, subjectFor(ev.Source))
		}
	}
	if len(bodies) == 0 {
		return "", 0, nil
	}

	id := ""
	if kv := b.batches(); kv != nil {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", 0, err
		}
		candidate := hex.EncodeToString(raw[:])
		tenant := events[0].Tenant
		// The total is written before any message, so a consumer that is quick can never
		// make the batch look complete early.
		if _, err := kv.Put(ctx, candidate+".total", []byte(strconv.Itoa(len(bodies))+"|"+tenant)); err != nil {
			slog.Warn("ingest batch not tracked; the gate will not be able to wait for it", "err", err)
		} else {
			id = candidate
		}
	}
	// A complete snapshot is applied - what it omits retracted - only once the whole batch
	// has reached the graph, and only a tracked batch can say when that is.
	snapshot := false
	for _, ev := range events {
		snapshot = snapshot || ev.Snapshot != nil
	}
	if snapshot && id == "" {
		slog.Warn("a complete snapshot was published untracked: nothing it omits will be retracted")
	}
	// One span for the batch, its context in every message: each message's handling is
	// then a child of it, in whichever replica consumes it.
	ctx, span := tracing.StartKind(ctx, tracing.KindProducer, "publish "+subjects[0],
		tracing.String("messaging.system", "nats"),
		tracing.String("messaging.destination.name", subjects[0]),
		tracing.Int("messaging.batch.message_count", len(bodies)),
		tracing.String("perspectivegraph.batch.id", id))
	defer span.End()
	for i, body := range bodies {
		msg := &nats.Msg{Subject: subjects[i], Data: body, Header: nats.Header{}}
		if id != "" {
			msg.Header.Set(hdrBatch, id)
			msg.Header.Set(hdrSeq, strconv.Itoa(i))
			msg.Header.Set(hdrTotal, strconv.Itoa(len(bodies)))
			if snapshot {
				msg.Header.Set(hdrSnapshot, "1")
			}
		}
		tracing.Inject(ctx, msg.Header)
		if _, err := b.js.PublishMsg(ctx, msg); err != nil {
			span.RecordError(err)
			return "", 0, fmt.Errorf("publish %q: %w", subjects[i], err)
		}
	}
	return id, len(bodies), nil
}

// markApplied records that one message of a batch reached the graph. Best effort: a
// failure costs the gate its wait - it reports UNKNOWN - never an event.
func (b *Broker) markApplied(ctx context.Context, h nats.Header) {
	id, seq := h.Get(hdrBatch), h.Get(hdrSeq)
	kv := b.batches()
	if kv == nil || !batchIDRe.MatchString(id) {
		return
	}
	if _, err := strconv.Atoi(seq); err != nil {
		return
	}
	// One key per message, not a counter: a redelivered message rewrites its own key
	// instead of counting twice.
	if _, err := kv.Put(context.WithoutCancel(ctx), id+"."+seq, nil); err != nil {
		slog.Warn("could not record an applied ingest message", "batch", id, "err", err)
	}
}

// BatchStatus reports how much of a batch has been applied. An unknown or expired id
// yields a zero status and no error.
func (b *Broker) BatchStatus(ctx context.Context, id string) (BatchStatus, error) {
	st := BatchStatus{ID: id}
	kv := b.batches()
	if kv == nil || !batchIDRe.MatchString(id) {
		return st, nil
	}
	total, err := kv.Get(ctx, id+".total")
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	n, tenant, _ := strings.Cut(string(total.Value()), "|")
	st.Messages, _ = strconv.Atoi(n)
	st.Tenant = tenant

	lister, err := kv.ListKeysFiltered(ctx, id+".*")
	if err != nil {
		return st, err
	}
	var last time.Time
	for key := range lister.Keys() {
		if strings.HasSuffix(key, ".total") {
			continue
		}
		st.Applied++
		if e, err := kv.Get(ctx, key); err == nil && e.Created().After(last) {
			last = e.Created()
		}
	}
	if st.Complete() {
		st.AppliedAt = last
	}
	return st, nil
}

// splitEvent serialises ev as one message body, or as several when it exceeds limit: the
// nodes first, in order, then the edges, each chunk a copy of the event's other fields.
// Keeping the nodes ahead of the edges lets most edges land at once; one that arrives
// before its endpoint is parked by the store until it does (graph.EdgeParker).
//
// An image or a CVE that an edge touches is sent in the same chunk as the edge, and again
// in the next chunk that needs it; so is the image a workload runs. The normalizer sees one
// chunk at a time, and what it works out for one element it reads off another: the id an
// image's edges end at, from the image's name; the weight of an edge into a CVE, from the
// CVE's name. Neither can be read off the edge, whose ends are hashes. A chunk of edges
// alone left a scanned image without its libraries, and a known-exploited CVE at the weight
// of its severity.
func splitEvent(ev ontology.Event, limit int) ([][]byte, error) {
	whole, err := json.Marshal(ev)
	if err != nil {
		return nil, fmt.Errorf("marshal event: %w", err)
	}
	if len(whole) <= limit {
		return [][]byte{whole}, nil
	}
	s := newSplitter(ev, limit, len(whole))
	// The edges are cut first, to know which nodes they take along, and sent last. Those that
	// need the same node go one after the other, so that it is sent again only where a chunk
	// ends between them.
	edges := slices.Clone(ev.Edges)
	slices.SortStableFunc(edges, func(a, b ontology.Edge) int { return slices.Compare(s.ends(a), s.ends(b)) })
	for _, e := range edges {
		b, _ := json.Marshal(e)
		if err := s.add(len(b), s.ends(e)); err != nil {
			return nil, err
		}
		s.chunk.Edges = append(s.chunk.Edges, e)
	}
	last, err := s.finish()
	if err != nil {
		return nil, err
	}
	for i, n := range ev.Nodes {
		if s.sent[i] {
			continue
		}
		err := s.add(s.size[i], s.runs(n))
		if errors.Is(err, ErrTooLarge) {
			err = s.add(s.size[i], nil) // joined to its image all the same, if with a note that it was inferred
		}
		if err != nil {
			return nil, err
		}
		s.put(i)
	}
	first, err := s.finish()
	if err != nil {
		return nil, err
	}
	return append(first, last...), nil
}

// splitter fills one chunk after another with the elements of an event.
type splitter struct {
	ev     ontology.Event
	limit  int
	whole  int                    // the size of the event in one piece
	named  map[string]int         // its images and CVEs, by id
	weight map[ontology.Label]int // the bytes of all its images, and of all its CVEs
	images map[string][]int       // its images, by the last name of their reference
	size   []int                  // the size of each node
	sent   []bool                 // the nodes put in a chunk so far
	again  int                    // the bytes spent on nodes that had been sent before

	empty int            // the size of a chunk with nothing in it
	chunk ontology.Event // the one being filled
	used  int            // its size, or a few bytes more
	in    map[int]bool   // the nodes in it
	out   [][]byte
}

func newSplitter(ev ontology.Event, limit, whole int) *splitter {
	s := &splitter{ev: ev, limit: limit, whole: whole, named: map[string]int{}, weight: map[ontology.Label]int{}, images: map[string][]int{},
		size: make([]int, len(ev.Nodes)), sent: make([]bool, len(ev.Nodes))}
	for i, n := range ev.Nodes {
		b, _ := json.Marshal(n)
		s.size[i] = len(b)
		if n.Label == ontology.LabelImage || n.Label == ontology.LabelCVE {
			s.named[n.ID] = i
			s.weight[n.Label] += s.size[i]
		}
		if name := lastName(n.Name); n.Label == ontology.LabelImage && name != "" {
			s.images[name] = append(s.images[name], i)
		}
	}
	s.start()
	b, _ := json.Marshal(s.chunk)
	s.empty, s.used = len(b), len(b)
	return s
}

// lastName is an image reference without registry, path, tag and digest: what every
// spelling of one image has in common.
func lastName(ref string) string {
	name := ref[strings.LastIndex(ref, "/")+1:]
	if i := strings.IndexAny(name, ":@"); i >= 0 {
		name = name[:i]
	}
	return strings.ToLower(name)
}

// runs are the images a workload names: every container of a pod has one.
func (s *splitter) runs(n ontology.Node) []int {
	refs, _ := n.Properties[ontology.PropImageRefs].(string)
	if refs == "" {
		refs, _ = n.Properties[ontology.PropImageRef].(string)
	}
	var with []int
	var names []string // an image has one last name, so each name is taken once and no image twice
	for _, ref := range strings.Split(refs, ",") {
		if name := lastName(ref); !slices.Contains(names, name) {
			names = append(names, name)
			with = append(with, s.images[name]...)
		}
	}
	return with
}

// ends are the nodes that have to be in the same chunk as this edge. Of an image and a CVE
// the first is the one whose kind weighs more in this event: sorted by it, the edges send the
// lighter kind again and not the heavier one.
func (s *splitter) ends(e ontology.Edge) []int {
	var with []int
	for _, id := range []string{e.To, e.From} {
		if i, ok := s.named[id]; ok && !slices.Contains(with, i) {
			with = append(with, i)
		}
	}
	if len(with) == 2 && s.weight[s.ev.Nodes[with[1]].Label] > s.weight[s.ev.Nodes[with[0]].Label] {
		slices.Reverse(with)
	}
	return with
}

func (s *splitter) start() {
	s.chunk, s.used, s.in = s.ev, s.empty, map[int]bool{}
	s.chunk.Nodes, s.chunk.Edges = nil, nil
}

func (s *splitter) put(i int) {
	s.chunk.Nodes = append(s.chunk.Nodes, s.ev.Nodes[i])
	s.sent[i], s.in[i] = true, true
}

// add makes room for an element of this size and puts the nodes it needs beside it; the
// caller puts in the element. What no message can hold is refused, and so is an event made to
// have the bus carry a few large nodes over and over (maxAgain).
func (s *splitter) add(size int, with []int) error {
	all := s.empty + size + 1
	for _, i := range with {
		all += s.size[i] + 1
	}
	if all > s.limit {
		return ErrTooLarge
	}
	need, again := s.cost(with)
	if s.used+size+1+need > s.limit {
		if err := s.flush(); err != nil {
			return err
		}
		need, again = s.cost(with)
	}
	if s.again+again > maxAgain*s.whole {
		return errTooOften
	}
	for _, i := range with {
		if !s.in[i] {
			s.put(i)
		}
	}
	s.used += size + 1 + need
	s.again += again
	return nil
}

// cost is how many bytes these nodes add to the chunk, and how many of those were sent
// before.
func (s *splitter) cost(with []int) (need, again int) {
	for _, i := range with {
		if s.in[i] {
			continue
		}
		need += s.size[i] + 1
		if s.sent[i] {
			again += s.size[i] + 1
		}
	}
	return need, again
}

func (s *splitter) flush() error {
	body, err := json.Marshal(s.chunk)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	s.out = append(s.out, body)
	s.start()
	return nil
}

// finish closes the chunk being filled and hands over the chunks so far.
func (s *splitter) finish() ([][]byte, error) {
	if len(s.chunk.Nodes)+len(s.chunk.Edges) > 0 {
		if err := s.flush(); err != nil {
			return nil, err
		}
	}
	out := s.out
	s.out = nil
	return out, nil
}

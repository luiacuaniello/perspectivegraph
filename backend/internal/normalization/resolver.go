// Package normalization consumes events off the bus, resolves asset identity
// across tools (so Trivy's "image:tag", an ECR image URI, and a K8s PodSpec
// collapse to one node), and upserts the result into the graph.
//
// Identity resolution here is two complementary things:
//
//   - Canonicalization - rewriting ids so the same real asset reported by
//     different tools converges (registry prefixes stripped from image refs,
//     plus a learned alias table).
//   - Relationship inference - synthesizing edges that no single tool reports
//     but the graph needs, e.g. linking a runtime/cloud Container to the Image
//     a scanner analyzed (Container --HOSTS--> Image) via its image reference.
package normalization

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/scrub"
	"github.com/luiacuaniello/perspectivegraph/internal/search"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Normalizer is the bus handler that turns events into graph mutations, routing
// each event to its tenant's isolated store.
type Normalizer struct {
	manager *graph.Manager
	indexer search.Indexer
	intel   threatintel.Source
	scrub   bool
}

// New returns a Normalizer with secret scrubbing on by default - the safe posture
// for a tool that must not become a store of the credentials its scanners
// captured. Disable it with WithScrub(false).
func New(manager *graph.Manager) *Normalizer {
	return &Normalizer{manager: manager, indexer: search.Noop{}, intel: threatintel.Noop{}, scrub: true}
}

// WithIndexer attaches a full-text indexer; resolved nodes are indexed after
// they are written to the graph. Returns the normalizer for chaining.
func (n *Normalizer) WithIndexer(idx search.Indexer) *Normalizer {
	if idx != nil {
		n.indexer = idx
	}
	return n
}

// WithThreatIntel attaches a KEV/EPSS source; CVE nodes are enriched and their
// AFFECTS edges reweighted by observed exploitation likelihood. Returns the
// normalizer for chaining.
func (n *Normalizer) WithThreatIntel(src threatintel.Source) *Normalizer {
	if src != nil {
		n.intel = src
	}
	return n
}

// WithScrub toggles secret redaction at ingest (see internal/scrub). On by
// default; pass false only when you have a deliberate reason to persist raw
// scanner values. Returns the normalizer for chaining.
func (n *Normalizer) WithScrub(enabled bool) *Normalizer {
	n.scrub = enabled
	return n
}

// Handle is the broker consumer callback: it routes the event to its tenant's
// store and search index.
func (n *Normalizer) Handle(ctx context.Context, ev ontology.Event) error {
	// A pull request's scan describes a change that may never be merged, not what runs:
	// it must never retract anything. The ingest webhook already refuses to declare one
	// complete; this holds for whatever reaches the bus by another way.
	if ev.Snapshot != nil && ev.CompleteSnapshot() == nil {
		slog.Warn("ignoring a complete-snapshot declaration on a pull request's event, or with an invalid scope",
			"source", ev.Source)
		ev.Snapshot = nil
	}
	ev.PartialOf = ev.PartialScope()
	ev = n.canonicalize(ev)
	ev = inferImageHosts(ev)
	ev = dropInternal(ev)
	ev = classifyCrownJewels(ev) // authoritative data classification (Macie/DLP/tag) first…
	ev = inferCrownJewels(ev)    // …then the weaker name heuristic fills any gaps

	tenant := graph.NormalizeTenant(ev.Tenant)
	store, err := n.manager.For(ctx, tenant)
	if err != nil {
		return err
	}
	if err := n.enrichThreatIntel(ctx, store, &ev); err != nil {
		return err
	}
	if n.scrub {
		ev = scrubSensitive(ev) // last: redact secrets a scanner captured before they hit the store
	}
	// An edge still waiting for its endpoint does not stop the rest of the event, so the
	// nodes are in the graph even when the event comes back for a redelivery - and they
	// belong in the search index too.
	actx, span := tracing.Start(ctx, "graph.apply", tracing.String("perspectivegraph.tenant", tenant),
		tracing.Int("perspectivegraph.nodes", len(ev.Nodes)), tracing.Int("perspectivegraph.edges", len(ev.Edges)))
	applyErr := graph.ApplyEvent(actx, store, ev)
	if errors.Is(applyErr, graph.ErrEndpointsMissing) {
		span.SetAttributes(tracing.Bool("perspectivegraph.edges_waiting", true))
	} else {
		span.RecordError(applyErr)
	}
	span.End()
	if applyErr != nil && !errors.Is(applyErr, graph.ErrEndpointsMissing) {
		return applyErr
	}
	if n.indexer.Enabled() {
		if err := n.indexer.Index(ctx, tenant, ev.Nodes); err != nil {
			slog.Warn("full-text index failed (continuing)", "tenant", tenant, "err", err)
		}
	}
	return applyErr
}

// canonicalize rewrites node ids through image-ref normalization so duplicate
// assets converge before they hit the graph - and an image scope with them, so two
// scans of one image under different registry spellings describe the same scope.
func (n *Normalizer) canonicalize(ev ontology.Event) ontology.Event {
	if sn := ev.Snapshot; sn != nil {
		c := *sn
		c.Scope = CanonicalScope(sn.Scope)
		ev.Snapshot = &c
	}
	ev.PartialOf = CanonicalScope(ev.PartialOf)
	rewrite := map[string]string{}
	for i := range ev.Nodes {
		node := &ev.Nodes[i]
		canon := node.ID
		// Images: key on the registry-stripped repo:tag.
		if node.Label == ontology.LabelImage {
			if id := ontology.NewID(ontology.LabelImage, NormalizeImageRef(node.Name)); id != canon {
				canon = id
			}
		}
		if canon != node.ID {
			rewrite[node.ID] = canon
			node.ID = canon
		}
	}
	if len(rewrite) > 0 {
		apply := func(id string) string {
			if c, ok := rewrite[id]; ok {
				return c
			}
			return id
		}
		for i := range ev.Edges {
			ev.Edges[i].From = apply(ev.Edges[i].From)
			ev.Edges[i].To = apply(ev.Edges[i].To)
		}
	}
	return ev
}

// enrichThreatIntel stamps the event's CVE nodes with what KEV and EPSS say of them, and
// reweights each AFFECTS edge into a CVE by its observed exploitation likelihood (KEV/EPSS
// beat a severity guess). A no-op when the source is disabled or the event names no CVE.
//
// What a feed that cannot be read would have said, the graph may know from before, and an
// edge may come without its CVE: the store is asked then, and then only. Without it such
// an event put a severity guess back over the weight of a known-exploited CVE.
func (n *Normalizer) enrichThreatIntel(ctx context.Context, store graph.Store, ev *ontology.Event) error {
	if !n.intel.Enabled() {
		return nil
	}
	name := map[string]string{} // the CVEs, by id
	for _, node := range ev.Nodes {
		if node.Label == ontology.LabelCVE && node.Name != "" {
			name[node.ID] = node.Name
		}
	}
	var absent []string
	for _, e := range ev.Edges {
		if name[e.To] == "" && e.Type == ontology.EdgeAffects && strings.HasPrefix(e.To, string(ontology.LabelCVE)+":") {
			absent = append(absent, e.To)
		}
	}
	stored, err := storedCVEs(ctx, store, absent)
	if err != nil {
		return err
	}
	for id, node := range stored {
		name[id] = node.Name
	}
	if len(name) == 0 {
		return nil
	}
	intel := n.intel.Scores(ctx, slices.Sorted(maps.Values(name)))

	var unread []string
	for id, cve := range name {
		if _, have := stored[id]; !have && !(intel[cve].KEVRead && intel[cve].EPSSRead) {
			unread = append(unread, id)
		}
	}
	known, err := storedCVEs(ctx, store, unread)
	if err != nil {
		return err
	}
	maps.Copy(stored, known)

	for i := range ev.Nodes {
		if node := &ev.Nodes[i]; name[node.ID] != "" {
			node.Properties = stampIntel(node.Properties, intel[name[node.ID]])
		}
	}
	for i := range ev.Edges {
		if e := &ev.Edges[i]; e.Type == ontology.EdgeAffects && name[e.To] != "" {
			weighByIntel(e, orStored(intel[name[e.To]], stored[e.To]))
		}
	}
	return nil
}

// inferImageHosts links any Container/VM that declares the images it runs to the
// corresponding Image nodes, so a finding on an image becomes reachable from
// the workload. An Image node is stubbed in case no scanner reported it yet.
func inferImageHosts(ev ontology.Event) ontology.Event {
	nodes := make(map[string]bool, len(ev.Nodes)) // the event's nodes, by id
	for _, node := range ev.Nodes {
		nodes[node.ID] = true
	}
	hosts := map[[2]string]bool{} // its HOSTS edges, by their two ends
	for _, e := range ev.Edges {
		if e.Type == ontology.EdgeHosts {
			hosts[[2]string{e.From, e.To}] = true
		}
	}
	for _, node := range ev.Nodes {
		if node.Label != ontology.LabelContainer && node.Label != ontology.LabelVirtualMachine {
			continue
		}
		refs, _ := node.Properties[ontology.PropImageRefs].(string)
		if refs == "" {
			refs, _ = node.Properties[ontology.PropImageRef].(string)
		}
		for _, ref := range strings.Split(refs, ",") {
			ev = hostImage(ev, node.ID, ref, nodes, hosts)
		}
	}
	return ev
}

// hostImage draws the HOSTS edge from a workload to one image it runs: to the node of each
// name the reference gives it, for a scan may go by either. What it adds it notes in nodes
// and hosts, the event's own.
func hostImage(ev ontology.Event, workload, ref string, nodes map[string]bool, hosts map[[2]string]bool) ontology.Event {
	names := imageNames(ref)
	for _, name := range names {
		key, method, confidence := imageMatch(name)
		imgID := ontology.NewID(ontology.LabelImage, key)
		if !nodes[imgID] {
			nodes[imgID] = true
			// Carry the join provenance so the analyst can see this image identity
			// was *inferred* from a ref - and how confidently - not asserted.
			ev.Nodes = append(ev.Nodes, ontology.Node{
				ID:    imgID,
				Label: ontology.LabelImage,
				Name:  key,
				Properties: map[string]any{
					ontology.PropResolutionMethod:     method,
					ontology.PropResolutionConfidence: confidence,
					ontology.PropResolutionAlias:      name,
				},
			})
		}
		if hosts[[2]string{workload, imgID}] {
			continue
		}
		hosts[[2]string{workload, imgID}] = true
		props := map[string]any{
			ontology.PropResolutionMethod:     method,
			ontology.PropResolutionConfidence: confidence,
		}
		if len(names) > 1 {
			// Two names are not two ways in: the workload runs this image or it does not.
			props[ontology.PropWeightCause] = workload + " runs " + names[1]
		}
		ev.Edges = append(ev.Edges, ontology.Edge{
			Type: ontology.EdgeHosts,
			From: workload,
			To:   imgID,
			// A weaker join lowers the edge probability too, so a path resting
			// on a shaky correlation scores lower than one on a hard identity.
			ExploitProbability: 0.6 + 0.35*confidence,
			Properties:         props,
		})
	}
	return ev
}

// imageNames are the names a reference gives an image: two when it has both a tag and a
// digest ("repo:tag@sha256:…"), as most deployment tools pin it, and one otherwise.
func imageNames(ref string) []string {
	if ref = strings.TrimSpace(ref); ref == "" {
		return nil
	}
	if name, digest, pinned := strings.Cut(ref, "@"); pinned && name != untagged(name) {
		return []string{name, untagged(name) + "@" + digest}
	}
	return []string{ref}
}

// crownJewelSignals are name fragments that strongly imply a data store holds
// something worth stealing. Deliberately conservative - only data stores (which
// are exfiltration targets by nature) are inferred, so a guessed jewel is a rare,
// auditable event, not noise.
var crownJewelSignals = []string{
	"pii", "customer", "secret", "credential", "ssn", "payment", "financial",
	"patient", "billing", "sensitive", "cardholder", "private-key",
}

// scrubSensitive redacts secret-looking values out of node and edge properties
// before they reach the graph, so the attack map never persists a raw credential
// a scanner happened to capture (see internal/scrub). Identity fields (id, name)
// are deliberately left intact - they are how nodes dedup and join - so only
// property VALUES are inspected. A node that had a value redacted is
// stamped PropSecretsScrubbed so the masking is auditable.
func scrubSensitive(ev ontology.Event) ontology.Event {
	for i := range ev.Nodes {
		if scrubProps(ev.Nodes[i].Properties) {
			if ev.Nodes[i].Properties == nil {
				ev.Nodes[i].Properties = map[string]any{}
			}
			ev.Nodes[i].Properties[ontology.PropSecretsScrubbed] = true
		}
	}
	for i := range ev.Edges {
		scrubProps(ev.Edges[i].Properties)
	}
	return ev
}

// scrubProps redacts secret-looking values in place and reports whether anything was masked.
func scrubProps(props map[string]any) bool {
	hit := false
	for k, v := range props {
		switch k {
		case ontology.PropImageRef, ontology.PropImageRefs, ontology.PropARN:
			continue // the tag of an image named …-secret reads like one, and so does a secret's ARN
		}
		key := k
		if name, ok := props["name"].(string); ok && k == "value" {
			key = name // an environment variable, as Kubernetes writes it
		}
		if red, found := scrubValue(key, v); found {
			props[k], hit = red, true
		}
	}
	return hit
}

// scrubValue redacts a property's value: its text, also where it says what it is only with
// its key, or the texts in its list or object.
func scrubValue(key string, v any) (any, bool) {
	switch v := v.(type) {
	case string:
		return scrub.RedactNamed(key, v)
	case []any:
		hit := false
		for i := range v {
			if red, found := scrubValue(key, v[i]); found {
				v[i], hit = red, true
			}
		}
		return v, hit
	case map[string]any:
		return v, scrubProps(v)
	}
	return v, false
}

// dropInternal takes out what the graph keeps for itself (graph.IsInternal): a source that sent
// it would speak for another one.
func dropInternal(ev ontology.Event) ontology.Event {
	for i := range ev.Nodes {
		n := len(ev.Nodes[i].Properties)
		maps.DeleteFunc(ev.Nodes[i].Properties, func(key string, _ any) bool { return graph.IsInternal(key) })
		if n != len(ev.Nodes[i].Properties) {
			slog.Warn("dropping properties that only the graph writes", "node", ontology.Truncate(ev.Nodes[i].ID), "source", ev.Source)
		}
	}
	return ev
}

// classifyCrownJewels marks any node carrying a sensitive `classification`
// property as a crown jewel with basis "classified:<value>" - authoritative, so
// it runs before the name heuristic and an explicit owner tag still wins. One that says the
// data is not sensitive takes back what the same classifier said before, and nothing else.
// Another word says nothing.
func classifyCrownJewels(ev ontology.Event) ontology.Event {
	for i := range ev.Nodes {
		node := &ev.Nodes[i]
		cls, _ := node.Properties[ontology.PropClassification].(string)
		cls = strings.ToLower(strings.TrimSpace(cls))
		if cls == "" {
			continue
		}
		switch {
		case ontology.PublicClass(cls):
			basis, _ := node.Properties[ontology.PropCrownJewelBasis].(string)
			by := graph.JewelClaimant(cmp.Or(basis, "classified:"+cls), ev.Source)
			node.Properties[graph.ClaimKey(ontology.PropCrownJewel, by)] = false
			continue
		case !ontology.SensitiveClass(cls):
			continue
		}
		if _, tagged := node.Properties[ontology.PropCrownJewel]; tagged {
			continue // never override an explicit owner decision
		}
		if node.Properties == nil {
			node.Properties = map[string]any{}
		}
		node.Properties[ontology.PropCrownJewel] = true
		// Keep a richer basis the source already set (e.g. "classified:macie:pii").
		if _, ok := node.Properties[ontology.PropCrownJewelBasis]; !ok {
			node.Properties[ontology.PropCrownJewelBasis] = "classified:" + cls
		}
	}
	return ev
}

// inferCrownJewels reduces reliance on perfect hand-tagging: an untagged Database
// or Bucket whose name strongly implies sensitive data is marked a crown jewel,
// with crown_jewel_basis="inferred:<signal>" so the guess is transparent and
// auditable. An explicit tag (crown_jewel already present) always wins, and so does one
// that says no: a guess made in an earlier event is cancelled where it is read (Node.Bool).
func inferCrownJewels(ev ontology.Event) ontology.Event {
	for i := range ev.Nodes {
		node := &ev.Nodes[i]
		if node.Label != ontology.LabelDatabase && node.Label != ontology.LabelBucket {
			continue
		}
		if _, tagged := node.Properties[ontology.PropCrownJewel]; tagged || node.Bool(ontology.PropTaggedNotSensitive) {
			continue // never override an explicit owner decision
		}
		hay := strings.ToLower(node.Name + " " + node.ID)
		for _, sig := range crownJewelSignals {
			if strings.Contains(hay, sig) {
				if node.Properties == nil {
					node.Properties = map[string]any{}
				}
				node.Properties[ontology.PropCrownJewel] = true
				node.Properties[ontology.PropCrownJewelBasis] = ontology.CrownJewelBasisInferred + sig
				break
			}
		}
	}
	return ev
}

// imageMatch maps an image ref to its canonical node key and how confident the
// container→image join is: a digest pin is an exact identity, a tagged ref is
// strong, a bare name (no tag/digest) is weak and worth verifying.
func imageMatch(ref string) (key, method string, confidence float64) {
	key = NormalizeImageRef(ref)
	switch {
	case strings.Contains(ref, "@sha256:") || strings.Contains(ref, "@sha512:"):
		return key, "digest", 1.0
	case ref != untagged(ref):
		return key, "tag", 0.85
	default:
		return key, "name", 0.6
	}
}

// NormalizeImageRef strips a registry host prefix (and Docker Hub's implicit
// "library/" namespace) and makes the tag explicit, so equivalent image references
// resolve to the same node:
//
//	123.dkr.ecr.us-east-1.amazonaws.com/payments-api:1.4.2  ->  payments-api:1.4.2
//	docker.io/library/nginx:1.25                            ->  nginx:1.25
//	library/nginx:1.25                                      ->  nginx:1.25
//	nginx                                                   ->  nginx:latest
//	nginx:1.25@sha256:…                                     ->  nginx@sha256:…
//	payments-api:1.4.2                                      ->  payments-api:1.4.2 (unchanged)
//
// A scan of files or of a repository goes by a path or a URL. No tag belongs on one.
func NormalizeImageRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if strings.Trim(ref, "/.~") != ref || strings.Contains(ref, "//") {
		return withoutRegistry(ref)
	}
	return exactName(withoutRegistry(ref))
}

func withoutRegistry(ref string) string {
	_, name := cutRegistry(ref)
	// Docker Hub official images: the "library/" namespace and the bare name a
	// scanner reports are the same image.
	if rest, ok := strings.CutPrefix(name, "library/"); ok && !strings.Contains(rest, "/") {
		return rest
	}
	return name
}

// cutRegistry splits the registry off an image reference: "" for one that names none.
func cutRegistry(ref string) (registry, name string) {
	ref = strings.TrimSpace(ref)
	if host, rest, ok := strings.Cut(ref, "/"); ok &&
		(strings.Contains(host, ".") || strings.Contains(host, ":") || host == "localhost") {
		return host, rest
	}
	return "", ref
}

// exactName writes a name so that it says which image it means, and in one way: no tag is
// "latest", and beside a digest, which is the image itself, a tag adds nothing.
func exactName(name string) string {
	if repo, digest, pinned := strings.Cut(name, "@"); pinned {
		return untagged(repo) + "@" + digest
	}
	if name == "" || name != untagged(name) {
		return name
	}
	return name + ":latest"
}

// untagged takes the tag off an image's name. A colon before the last slash is not one: it
// is a registry's port.
func untagged(name string) string {
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		return name[:i]
	}
	return name
}

// ImageScope is the snapshot scope of one scanned image: its whole reference, written in one
// way. The registry is part of it, though not of the node's id: two registries can hold two
// images under one name and tag, and a scan of one says nothing of what the other has.
func ImageScope(ref string) string {
	registry, name := cutRegistry(ref)
	switch registry {
	case "", "index.docker.io", "registry-1.docker.io":
		registry = "docker.io"
	}
	if registry == "docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return ontology.ImageScopePrefix + registry + "/" + exactName(name)
}

// CanonicalScope is the form a snapshot scope is recorded and swept under: an image
// scope's reference is written in one way, every other scope is taken as written.
func CanonicalScope(scope string) string {
	if ref, ok := strings.CutPrefix(scope, ontology.ImageScopePrefix); ok {
		return ImageScope(ref)
	}
	return scope
}

// formerImageScope is the scope a scan of this image was recorded under up to 1.44.1, when
// the registry was no part of it, or "". A copy of an image kept under the original's whole
// name ("proxy.corp/ghcr.io/acme/app:1") has none that is safe to sweep: its former scope
// is the original's own today.
func formerImageScope(scope string) string {
	ref, ok := strings.CutPrefix(scope, ontology.ImageScopePrefix)
	if !ok {
		return ""
	}
	name := withoutRegistry(ref)
	if registry, _ := cutRegistry(name); registry != "" {
		return ""
	}
	return ontology.ImageScopePrefix + name
}

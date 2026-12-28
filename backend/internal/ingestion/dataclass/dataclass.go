// Package dataclass ingests data-classification findings from a real classifier
// (AWS Macie, a DLP scan, or a tag-policy export) and marks the named asset as a
// crown jewel - authoritative evidence that it holds sensitive data, far stronger
// than guessing from the asset's name. The classification rides on the asset node
// (matched by stable id to the cloud/k8s feeds), and the normalizer turns a
// sensitive class (pii/phi/pci/…) into crown_jewel with a "classified:…" basis.
package dataclass

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// report is a list of classification findings, e.g. Macie's sensitive-data results.
type report struct {
	Source  string   `json:"source"` // default source label (e.g. "macie")
	Records []record `json:"records"`
}

type record struct {
	Asset  string `json:"asset"`  // the data store's name (must match the cloud/k8s feeds)
	Label  string `json:"label"`  // ontology label: Bucket (default) | Database
	Kind   string `json:"kind"`   // classification: one of ontology.SensitiveClasses, or a finding type of Macie's
	Source string `json:"source"` // optional per-record source override
	// Account and Region locate a Database (?account= sets the account for the whole
	// report). A database name is unique only within one account and Region, so the
	// cloud feeds key databases with both, and a classification without them cannot
	// find its database. Buckets ignore them: their names are unique across AWS.
	Account string `json:"account"`
	Region  string `json:"region"`
}

type Collector struct{}

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return "dataclass" }

func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	var rep report
	if err := ingestion.Decode(r, &rep); err != nil {
		return nil, fmt.Errorf("decode dataclass report: %w", err)
	}

	var nodes []ontology.Node
	var others []string
	at := map[[2]string]int{} // where the answer of a classifier for an asset is in nodes
	for i, rec := range rep.Records {
		asset := strings.TrimSpace(rec.Asset)
		kind := classOf(rec.Kind)
		if asset == "" || kind == "" {
			continue
		}
		label, ok := labelOf(rec.Label)
		if !ok {
			return nil, fmt.Errorf(".records[%d] (%q): its label is %q, and must be Bucket or Database",
				i, ontology.Truncate(asset), ontology.Truncate(rec.Label))
		}
		// "public" and "internal" say that the data is not sensitive. Of another word nobody knows.
		if weight(kind) == 0 {
			others = append(others, kind)
		}
		src := firstNonEmpty(rec.Source, rep.Source, "classifier")
		// Same id the cloud feed used → this merges onto the existing asset.
		id := ontology.NewID(label, asset)
		if label == ontology.LabelDatabase {
			id = ingestion.RegionalID(label, firstNonEmpty(rec.Account, opts.Account), rec.Region, asset)
		}
		// A classifier has a record for each object it looked at, or each thing it found.
		seen, again := at[[2]string{id, src}]
		if !again {
			seen = len(nodes)
			at[[2]string{id, src}], nodes = seen, append(nodes, ontology.Node{})
		} else if was, _ := nodes[seen].Properties[ontology.PropClassification].(string); weight(kind) <= weight(was) {
			continue
		}
		nodes[seen] = ontology.Node{
			ID:    id,
			Label: label,
			Name:  asset,
			Properties: map[string]any{
				ontology.PropClassification:  kind,
				"classification_source":      src,
				ontology.PropCrownJewelBasis: "classified:" + src + ":" + kind,
			},
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("dataclass report has no usable records (need asset + kind)")
	}
	if len(others) > 0 {
		opts.Notes.Warn("kind(s) that mark nothing as sensitive: %s; those that do are %s",
			ingestion.Quoted(others), strings.Join(ontology.SensitiveClasses, ", "))
	}

	return []ontology.Event{{
		Source:     c.Source(),
		Kind:       ontology.KindAsset,
		ObservedAt: time.Now().UTC(),
		Nodes:      nodes,
	}}, nil
}

// weight orders the answers of a classifier for one asset: what it found counts before that it
// found nothing, and a word that says neither comes last.
func weight(kind string) int {
	switch {
	case ontology.SensitiveClass(kind):
		return 2
	case ontology.PublicClass(kind):
		return 1
	}
	return 0
}

// labelOf is what a record says its asset is, in the graph's word or in that of AWS.
func labelOf(word string) (label ontology.Label, ok bool) {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "", "bucket", "s3":
		return ontology.LabelBucket, true
	case "database", "rds":
		return ontology.LabelDatabase, true
	}
	return "", false
}

// classOf is the class a record gives its asset. Macie gives the type of its finding, as in
// SensitiveData:S3Object/Personal: the first part says that the data is sensitive, and the
// last one why, if by one of our words.
func classOf(kind string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	found, ok := strings.CutPrefix(kind, "sensitivedata:")
	if !ok {
		return kind
	}
	if _, why, _ := strings.Cut(found, "/"); ontology.SensitiveClass(why) {
		return why
	}
	return "sensitive"
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

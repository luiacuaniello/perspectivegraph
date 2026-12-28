package dataclass

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const sample = `{"source":"macie","records":[
  {"asset":"customer-exports","kind":"PII"},
  {"asset":"payments-db","label":"Database","kind":"pci","source":"dlp"},
  {"asset":"","kind":"pii"},
  {"asset":"x","kind":""}
]}`

func TestParse(t *testing.T) {
	events, err := New().Parse(strings.NewReader(sample), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Source != "dataclass" || ev.Kind != ontology.KindAsset {
		t.Errorf("source/kind = %q/%q", ev.Source, ev.Kind)
	}
	// Only the two complete records become nodes; empty asset / empty kind skipped.
	if len(ev.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(ev.Nodes))
	}

	byID := map[string]ontology.Node{}
	for _, n := range ev.Nodes {
		byID[n.ID] = n
	}

	bucket := byID[ontology.NewID(ontology.LabelBucket, "customer-exports")]
	if bucket.Label != ontology.LabelBucket {
		t.Errorf("default label should be Bucket, got %q", bucket.Label)
	}
	if bucket.Properties[ontology.PropClassification] != "pii" {
		t.Errorf("classification = %v, want lower-cased 'pii'", bucket.Properties[ontology.PropClassification])
	}
	if bucket.Properties[ontology.PropCrownJewelBasis] != "classified:macie:pii" {
		t.Errorf("basis = %v, want classified:macie:pii", bucket.Properties[ontology.PropCrownJewelBasis])
	}

	db := byID[ontology.NewID(ontology.LabelDatabase, "payments-db")]
	if db.Label != ontology.LabelDatabase {
		t.Errorf("explicit Database label not honoured: %q", db.Label)
	}
	if db.Properties[ontology.PropCrownJewelBasis] != "classified:dlp:pci" {
		t.Errorf("per-record source override lost: %v", db.Properties[ontology.PropCrownJewelBasis])
	}
}

// The words of a classifier are its own. One that nothing reads marked nothing, and one for a
// store that is no bucket and no database made a bucket of that name: both without a word.
func TestTheWordsOfAClassifier(t *testing.T) {
	for _, tc := range []struct {
		label, kind string
		wantLabel   ontology.Label // "" is a refusal
		wantClass   string
		sensitive   bool
		remark      bool
	}{
		{"", "PII", ontology.LabelBucket, "pii", true, false},
		{"bucket", "personal", ontology.LabelBucket, "personal", true, false},
		{"S3", " Credentials ", ontology.LabelBucket, "credentials", true, false},
		{"", "secrets", ontology.LabelBucket, "secrets", true, false},
		{"", "SensitiveData:S3Object/Personal", ontology.LabelBucket, "personal", true, false},
		{"", "SensitiveData:S3Object/Credentials", ontology.LabelBucket, "credentials", true, false},
		{"", "SensitiveData:S3Object/Financial", ontology.LabelBucket, "financial", true, false},
		{"", "SensitiveData:S3Object/Multiple", ontology.LabelBucket, "sensitive", true, false},
		{"", "SensitiveData:S3Object/CustomIdentifier", ontology.LabelBucket, "sensitive", true, false},
		{"DATABASE", "pci", ontology.LabelDatabase, "pci", true, false},
		{"RDS", "pci", ontology.LabelDatabase, "pci", true, false},

		{"", "public", ontology.LabelBucket, "public", false, false},
		{"", "Internal", ontology.LabelBucket, "internal", false, false},
		{"", "customer", ontology.LabelBucket, "customer", false, true},
		{"", "Policy:IAMUser/S3BucketPublic", ontology.LabelBucket, "policy:iamuser/s3bucketpublic", false, true},

		{"DynamoDB", "pii", "", "", false, false},
	} {
		var notes ingestion.Notes
		events, err := New().Parse(strings.NewReader(`{"records":[{"asset":"exports","label":"`+tc.label+`","kind":"`+tc.kind+`"}]}`), ingestion.Options{Notes: &notes})
		if tc.wantLabel == "" {
			if want := `.records[0] ("exports"): its label is "` + tc.label + `", and must be Bucket or Database`; err == nil || err.Error() != want {
				t.Errorf("label %q: err = %v, want %s", tc.label, err, want)
			}
			continue
		}
		if err != nil {
			t.Errorf("label %q, kind %q: %v", tc.label, tc.kind, err)
			continue
		}
		n := events[0].Nodes[0]
		class, _ := n.Properties[ontology.PropClassification].(string)
		if n.Label != tc.wantLabel || class != tc.wantClass || ontology.SensitiveClass(class) != tc.sensitive {
			t.Errorf("label %q, kind %q: a %s of the class %q, sensitive: %v; want a %s of the class %q, sensitive: %v",
				tc.label, tc.kind, n.Label, class, ontology.SensitiveClass(class), tc.wantLabel, tc.wantClass, tc.sensitive)
		}
		if remarked := len(notes.Warnings) == 1 && strings.HasPrefix(notes.Warnings[0], `kind(s) that mark nothing as sensitive: "`+tc.wantClass+`"; those that do are pii, `); remarked != tc.remark || !remarked && notes.Warnings != nil {
			t.Errorf("kind %q: remarks %q, want one: %v", tc.kind, notes.Warnings, tc.remark)
		}
	}
}

// A classifier has a record for each object of a bucket, or for each thing it found. What it
// found counts, in whatever order the records come, and another one's answer stands beside it.
func TestOneAnswerForAnAssetByClassifier(t *testing.T) {
	for _, tc := range []struct{ name, records, want string }{
		{"found, then not", `{"asset":"x","kind":"pii"},{"asset":"x","kind":"public"}`, "[classified:macie:pii]"},
		{"not, then found", `{"asset":"x","kind":"public"},{"asset":"x","kind":"pii"}`, "[classified:macie:pii]"},
		{"found, and another finding", `{"asset":"x","kind":"SensitiveData:S3Object/Personal"},{"asset":"x","kind":"Policy:IAMUser/S3BucketPublic"}`, "[classified:macie:personal]"},
		{"another finding, then nothing", `{"asset":"x","kind":"Policy:IAMUser/S3BucketPublic"},{"asset":"x","kind":"internal"}`, "[classified:macie:internal]"},
		{"two classifiers", `{"asset":"x","kind":"pii"},{"asset":"x","kind":"public","source":"dlp"}`, "[classified:macie:pii classified:dlp:public]"},
		{"two assets", `{"asset":"x","kind":"pii"},{"asset":"y","kind":"public"}`, "[classified:macie:pii classified:macie:public]"},
	} {
		events, err := New().Parse(strings.NewReader(`{"source":"macie","records":[`+tc.records+`]}`), ingestion.Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []any
		for _, n := range events[0].Nodes {
			got = append(got, n.Properties[ontology.PropCrownJewelBasis])
		}
		if fmt.Sprint(got) != tc.want {
			t.Errorf("%s: %v, want %s", tc.name, got, tc.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for name, body := range map[string]string{
		"empty":       ``,
		"not json":    `<<x>>`,
		"no records":  `{"records":[]}`,
		"all skipped": `{"records":[{"asset":"","kind":""}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New().Parse(strings.NewReader(body), ingestion.Options{}); err == nil {
				t.Errorf("expected an error for %q", name)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample)
	f.Add(``)
	f.Add(`{`)
	f.Add(`{"records":[{"asset":"a","label":"Database","kind":"pii"}]}`)
	c := New()
	f.Fuzz(func(t *testing.T, data string) {
		events, err := c.Parse(strings.NewReader(data), ingestion.Options{})
		if err != nil {
			return
		}
		for _, ev := range events {
			for _, n := range ev.Nodes {
				if n.ID == "" || !ontology.IsValidLabel(n.Label) {
					t.Fatalf("emitted malformed node: %+v", n)
				}
			}
		}
	})
}

// Package labrecord carries the latest result of each lab that puts the engine's rules to a
// referee that is not the engine. Most put them to a real AWS account with AWS as the
// referee: what S3 says of a bucket policy, what a stranger's request gets, what IAM's policy
// simulator or Kubernetes' authorizer allows an identity to do. Others put them to a
// benchmark someone else built, with that benchmark's answers as the referee - KubeHound's
// test cluster, say. The lab scripts write one record per run into records/, and the records
// are built into the binary, so every instance shows how the rules of its own version were
// checked. They are evidence about the engine, not about the estate it reads.
//
// The checks settle facts a route's steps rest on - is this bucket open, can this role
// escalate, does this service account get that role - not whether a whole route is
// exploitable end to end, which needs real exploitation and is the calibration's question.
package labrecord

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed records
var files embed.FS

// Verdicts a check can carry.
const (
	Agree     = "agree"     // the engine says what the referee says
	Disagree  = "disagree"  // a false positive or a miss
	Unsettled = "unsettled" // the referee gave no answer that settles it
)

// Check is one question put to the referee and to the engine.
type Check struct {
	Case     string `json:"case"`     // the resource or principal, as the lab names it
	Question string `json:"question"` // what was asked, in a sentence
	Referee  string `json:"referee"`  // where the referee's answer came from
	// The referee's answer. AWS labs keep it where it has always been; a lab another
	// referee settles writes it to answer, so nothing reads it as AWS's.
	AWS     string `json:"aws,omitempty"`
	Answer  string `json:"answer,omitempty"`
	Engine  string `json:"engine"`  // the engine's answer
	Verdict string `json:"verdict"` // agree | disagree | unsettled
	Note    string `json:"note,omitempty"`
}

// Run is one lab's latest run.
type Run struct {
	Lab   string `json:"lab"`   // the script's name
	Title string `json:"title"` // what the lab checks
	// Authority is who settles the checks, when it is not AWS: the benchmark a lab puts
	// the engine to. Empty is AWS, the referee of every lab before the first such one.
	Authority string    `json:"authority,omitempty"`
	Command   string    `json:"command"` // how to run it again
	Region    string    `json:"region"`
	Engine    string    `json:"engine"` // the engine version the run was made with
	RanAt     time.Time `json:"ran_at"`
	Cost      string    `json:"cost"`
	Checks    []Check   `json:"checks"`
}

// AuthorityName is who settles the run's checks.
func (r Run) AuthorityName() string {
	if r.Authority == "" {
		return "AWS"
	}
	return r.Authority
}

// RefereeAnswer is the referee's answer, wherever the record keeps it.
func (c Check) RefereeAnswer() string {
	if c.Answer != "" {
		return c.Answer
	}
	return c.AWS
}

// Count is how many of the run's checks carry the verdict.
func (r Run) Count(verdict string) int {
	n := 0
	for _, c := range r.Checks {
		if c.Verdict == verdict {
			n++
		}
	}
	return n
}

var (
	once    sync.Once
	loaded  []Run
	errLoad error
)

// All returns every record built into the binary, newest run first. They are read once:
// they cannot change while the binary runs.
func All() ([]Run, error) {
	once.Do(func() { loaded, errLoad = load(files, "records") })
	return loaded, errLoad
}

// accountID is any twelve-digit number - the shape of an AWS account ID, which a record
// must never publish. Lab names and versions never contain one.
var accountID = regexp.MustCompile(`(^|[^0-9])[0-9]{12}([^0-9]|$)`)

func load(fsys fs.FS, dir string) ([]Run, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var runs []Run
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".json" {
			continue
		}
		raw, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if accountID.Match(raw) {
			return nil, fmt.Errorf("lab record %s carries a twelve-digit number, the shape of an AWS account ID: records are published", e.Name())
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var r Run
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("lab record %s: %w", e.Name(), err)
		}
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("lab record %s: %w", e.Name(), err)
		}
		runs = append(runs, r)
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].RanAt.After(runs[j].RanAt) })
	return runs, nil
}

func (r Run) validate() error {
	switch {
	case strings.TrimSpace(r.Lab) == "" || strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.Command) == "":
		return fmt.Errorf("lab, title and command are required")
	case r.RanAt.IsZero():
		return fmt.Errorf("ran_at is required")
	case len(r.Checks) == 0:
		return fmt.Errorf("a run without checks checked nothing")
	}
	for i, c := range r.Checks {
		if c.Case == "" || c.Question == "" || c.Referee == "" {
			return fmt.Errorf("check %d: case, question and referee are required", i)
		}
		if c.RefereeAnswer() == "" || (c.AWS != "" && c.Answer != "") {
			return fmt.Errorf("check %d (%s): the referee's answer is required, in aws or in answer and not both", i, c.Case)
		}
		if r.Authority != "" && c.AWS != "" {
			return fmt.Errorf("check %d (%s): %s settles this lab, so its answer goes in answer, not aws", i, c.Case, r.Authority)
		}
		switch c.Verdict {
		case Agree, Disagree, Unsettled:
		default:
			return fmt.Errorf("check %d (%s): verdict %q is none of agree, disagree, unsettled", i, c.Case, c.Verdict)
		}
	}
	return nil
}

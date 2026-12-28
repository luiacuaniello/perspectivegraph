package aws

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testdata = "../../../testdata"

// TestCollectFromFixtures proves the reuse: the AWS connector, pointed at local
// describe-* JSON, produces the same cloudnet + iam events the upload path does -
// with no AWS account in sight.
func TestCollectFromFixtures(t *testing.T) {
	c := New(Fixtures(testdata))
	if c.Source() != "aws" || c.Mode() != "fixtures" {
		t.Fatalf("source/mode = %q/%q", c.Source(), c.Mode())
	}

	events, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("expected events from the fixtures")
	}

	bySource := map[string]int{}
	nodes := 0
	for _, ev := range events {
		bySource[ev.Source]++
		nodes += len(ev.Nodes)
	}
	if bySource["cloudnet"] == 0 {
		t.Error("expected cloudnet (network) events")
	}
	if bySource["iam"] == 0 {
		t.Error("expected iam events")
	}
	if nodes == 0 {
		t.Error("expected the parsed events to carry nodes")
	}
}

// TestMissingFixturesIsNotFatal: an absent feed file is skipped, not an error,
// so a dir with only some feeds (or none) degrades cleanly.
func TestMissingFixturesIsNotFatal(t *testing.T) {
	c := New(Fixtures("/nonexistent-dir-xyz"))
	events, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("missing fixtures should not error, got: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("missing fixtures should yield no events, got %d", len(events))
	}
}

// Fixtures is the mode of a connector configured without one. When its directory holds none of
// the files, every run is an error that names the setting to change: a Region and a role with
// no mode beside them used to read nothing and report success. The files may come later, and
// the next run reads them.
func TestAFixturesRunThatReadsNothingIsAnError(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	for _, cfg := range []Config{
		{Region: "eu-west-1", RoleARN: roleOne},
		{Mode: "fixtures", FixturesDir: filepath.Join(dir, "none")},
		{Mode: "fixtures", FixturesDir: dir},
	} {
		src, err := NewFromConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if evs, err := src.Collect(ctx); err == nil || len(evs) != 0 || !strings.Contains(err.Error(), "AWS_CONNECTOR_MODE=sdk") {
			t.Errorf("%+v: %d events, error %v; want an error that names AWS_CONNECTOR_MODE=sdk", cfg, len(evs), err)
		}
	}

	src, err := NewFromConfig(ctx, Config{Mode: "fixtures", FixturesDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	dump, err := os.ReadFile(filepath.Join(testdata, "iam-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "iam-sample.json"), dump, 0o600); err != nil {
		t.Fatal(err)
	}
	if evs, err := src.Collect(ctx); err != nil || len(evs) == 0 {
		t.Errorf("one of the files is there: %d events, error %v; want them read", len(evs), err)
	}
}

// Roles are a list and the Region is not. Written as one, every call of every run would fail;
// it is refused at the start instead, with the rule.
func TestAListOfRegionsIsRefused(t *testing.T) {
	_, err := NewFromConfig(context.Background(), Config{Mode: "sdk", Region: "eu-west-1,us-east-1"})
	if err == nil || !strings.Contains(err.Error(), `"eu-west-1,us-east-1": one Region, not a list`) {
		t.Errorf("got %v, want the Region refused", err)
	}
}

// The tap is handed each feed's describe-* JSON as read, with the account: the gate lays
// a Terraform plan's network over the account's, which the events alone cannot rebuild.
func TestTapHandsOverTheRawFeeds(t *testing.T) {
	got := map[Feed][]byte{}
	src, err := NewFromConfig(context.Background(), Config{FixturesDir: testdata,
		Tap: func(feed Feed, account string, raw []byte) {
			if account != "" {
				t.Errorf("fixtures name no account, got %q", account)
			}
			got[feed] = raw
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got[FeedNetwork]), `"security_groups"`) {
		t.Errorf("network feed = %.80q, want the cloudnet bundle", got[FeedNetwork])
	}
	if len(got[FeedIAM]) == 0 {
		t.Error("the IAM feed was not handed over")
	}
}

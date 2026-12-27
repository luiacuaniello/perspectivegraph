package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// lateSTS fails its first questions, then names the account.
type lateSTS struct {
	fails, asked int
	account      string
	unbounded    bool // a question came without a limit on its time, or with one too wide or too tight
}

func (l *lateSTS) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	l.asked++
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > 15*time.Second || time.Until(end) < time.Second {
		l.unbounded = true
	}
	if l.asked <= l.fails {
		return nil, errDown
	}
	return &sts.GetCallerIdentityOutput{Account: aws.String(l.account)}, nil
}

// The engine can start before the network, or before AWS gives it credentials, and AWS then
// does not say which account it reads. That failure used to be kept as the answer: until the
// next start instances, VPCs and APIs went without their account and nothing was retracted,
// while the connector's status said that all was well.
func TestTheAccountIsAskedForUntilAWSNamesIt(t *testing.T) {
	const account = "123456789012"
	// What a pass made of the account: whether the machine carries it, whether its feeds were
	// taken for whole snapshots, and the account written in the API Gateway feed.
	type made struct {
		known, snapshots bool
		api              string
		read             string // the feeds handed over, each with the account it was told
	}
	pass := func(t *testing.T, c *Connector) (made, error) {
		t.Helper()
		var m made
		c.tap = func(feed Feed, account string, raw []byte) {
			m.read += string(feed) + ":" + account + " "
			if feed == FeedAPIGateway {
				var b struct{ Account string }
				if err := json.Unmarshal(raw, &b); err != nil {
					t.Fatal(err)
				}
				m.api = b.Account
			}
		}
		events, err := c.Collect(context.Background())
		snapshots, machines, named := 0, 0, 0
		for _, ev := range events {
			if ev.Snapshot != nil {
				snapshots++
				if !strings.HasPrefix(ev.Snapshot.Scope, "aws:"+account) {
					t.Errorf("a snapshot of %q", ev.Snapshot.Scope)
				}
			}
			for _, n := range ev.Nodes {
				if n.Label != ontology.LabelVirtualMachine {
					continue
				}
				machines++
				id := ontology.NewID(ontology.LabelVirtualMachine, "i-web")
				if n.Properties[ontology.PropAccount] == account {
					named++
					id = ontology.ScopedID(ontology.LabelVirtualMachine, account, "i-web")
				}
				if n.Name == "web-tier" && n.ID != id {
					t.Errorf("the machine's id is %s, want %s", n.ID, id)
				}
			}
		}
		if machines == 0 || named != 0 && named != machines {
			t.Fatalf("%d of %d machines carry the account, want all or none", named, machines)
		}
		m.known = named != 0
		if snapshots != 0 && snapshots != len(events) {
			t.Errorf("%d of %d events are of a whole snapshot, want all or none", snapshots, len(events))
		}
		m.snapshots = snapshots != 0
		return m, err
	}

	type want struct {
		made
		fails bool
		asked int // in all, by the end of the pass
	}
	whole := made{known: true, snapshots: true, api: account, read: "cloudnet:" + account + " iam:" + account + " apigateway:" + account + " "}
	bare := made{read: "cloudnet: iam: apigateway: "}
	for _, c := range []struct {
		name   string
		sts    *lateSTS
		passes []want
	}{
		{"it answers", &lateSTS{account: account}, []want{{whole, false, 1}, {whole, false, 1}}},
		{"it fails as the pass begins", &lateSTS{fails: 1, account: account}, []want{{whole, false, 2}, {whole, false, 2}}},
		{"it fails for a pass", &lateSTS{fails: 2, account: account}, []want{{bare, true, 2}, {whole, false, 3}, {whole, false, 3}}},
		{"it fails longer", &lateSTS{fails: 5, account: account}, []want{{bare, true, 2}, {bare, true, 4}, {whole, false, 6}}},
		{"it answers without an account", &lateSTS{}, []want{{bare, true, 2}, {bare, true, 4}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn := New(&sdkTransport{ec2: fakeEC2{}, iam: fakeIAM{}, apigwV2: fakeAPIGWv2{}, sts: c.sts, region: "eu-west-1"})
			for i, w := range c.passes {
				got, err := pass(t, conn)
				if got != w.made {
					t.Errorf("pass %d: %+v, want %+v", i+1, got, w.made)
				}
				if (err != nil) != w.fails || err != nil && !strings.Contains(err.Error(), "AWS did not say which account this is") {
					t.Errorf("pass %d: err = %v, want one that says so: %v", i+1, err, w.fails)
				}
				if err != nil && c.sts.account != "" && !errors.Is(err, errDown) {
					t.Errorf("pass %d: err = %v does not say why", i+1, err)
				}
				if c.sts.asked != w.asked {
					t.Errorf("pass %d: AWS was asked %d times so far, want %d", i+1, c.sts.asked, w.asked)
				}
			}
			if c.sts.unbounded {
				t.Error("a question to STS came without a sensible limit on its time")
			}
		})
	}
}

// The first feed read may come after one that was refused, or be read in part: the account is
// asked for again all the same, and neither error hides the other.
func TestTheFirstFeedReadSettlesTheAccount(t *testing.T) {
	const account = "123456789012"
	for name, tr := range map[string]sdkTransport{
		"the network feed refused":      {ec2: refusedEC2{}, iam: fakeIAM{}, region: "eu-west-1"},
		"the network feed read in part": {ec2: fakeEC2{}, iam: noProfiles{}, region: "eu-west-1"},
	} {
		for fails, want := range map[int]string{1: account, 2: ""} {
			late, told := &lateSTS{fails: fails, account: account}, map[string]bool{}
			tr := tr // a connector that knows nothing yet
			tr.sts = late
			c := New(&tr)
			c.tap = func(_ Feed, account string, _ []byte) { told[account] = true }
			if _, err := c.Collect(context.Background()); !errors.Is(err, errRefused) || errors.Is(err, errDown) != (want == "") {
				t.Errorf("%s, STS failing %d times: err = %v", name, fails, err)
			}
			if len(told) != 1 || !told[want] || late.asked != 2 {
				t.Errorf("%s, STS failing %d times: accounts %v, asked %d times", name, fails, told, late.asked)
			}
		}
	}
}

// Where nothing could be read, there is no asset to be without its account: the feeds' errors
// say what is wrong, and AWS is not asked again.
func TestAPassThatReadNothingSaysOnlyWhy(t *testing.T) {
	refused := &lateSTS{fails: 9}
	events, err := New(&sdkTransport{ec2: refusedEC2{}, iam: refusedIAM{}, sts: refused}).Collect(context.Background())
	if len(events) != 0 || !errors.Is(err, errRefused) || strings.Contains(err.Error(), "which account this is") {
		t.Errorf("%d events, err = %v, want the feeds' errors alone", len(events), err)
	}
	if refused.asked != 1 {
		t.Errorf("AWS was asked %d times, want once", refused.asked)
	}
}

// silentSTS never answers.
type silentSTS struct{}

func (silentSTS) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A pass that is over does not wait for STS.
func TestThePassEndsTheQuestion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&sdkTransport{sts: silentSTS{}}).Account(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the end of the pass", err)
	}
}

type refusedEC2 struct{ fakeEC2 }

func (refusedEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return nil, errRefused
}

type refusedIAM struct{ fakeIAM }

func (refusedIAM) GetAccountAuthorizationDetails(context.Context, *iam.GetAccountAuthorizationDetailsInput, ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	return nil, errRefused
}

// Of a managed policy only the version in force is taken: AWS sends every one it holds, with
// its text, and the past ones grant nothing.
func TestOnlyThePolicyVersionInForceIsRead(t *testing.T) {
	raw, err := (&sdkTransport{iam: versionedIAM{}}).Fetch(context.Background(), FeedIAM)
	if err != nil {
		t.Fatal(err)
	}
	var b iamBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range b.Policies {
		var kept []string
		for _, v := range p.PolicyVersionList {
			if v.IsDefaultVersion {
				v.VersionID += "*"
			}
			kept = append(kept, v.VersionID)
		}
		got[p.PolicyName] = p.DefaultVersionID + "/" + strings.Join(kept, " ")
	}
	want := map[string]string{"both": "v2/v2*", "marked": "/v2*", "named": "v3/v3", "neither": "/v9", "empty": "v1/"}
	for name, versions := range want {
		if kept, ok := got[name]; !ok || kept != versions {
			t.Errorf("%s: kept %q, want %q", name, kept, versions)
		}
	}
	if strings.Contains(string(raw), "iam%3APassRole") {
		t.Error("the text of a past version is still in the feed")
	}
	if n := strings.Count(string(raw), "s3%3AGetObject"); n != 4 {
		t.Errorf("the feed has the text of %d versions in force, want 4", n)
	}
}

type versionedIAM struct{ fakeIAM }

func (versionedIAM) GetAccountAuthorizationDetails(context.Context, *iam.GetAccountAuthorizationDetailsInput, ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	text := func(action string) *string {
		return aws.String(url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"*"}]}`))
	}
	past, now := text("iam:PassRole"), text("s3:GetObject")
	version := func(id string, doc *string, inForce bool) iamtypes.PolicyVersion {
		return iamtypes.PolicyVersion{VersionId: aws.String(id), Document: doc, IsDefaultVersion: inForce}
	}
	policy := func(name string, inForce *string, versions ...iamtypes.PolicyVersion) iamtypes.ManagedPolicyDetail {
		return iamtypes.ManagedPolicyDetail{PolicyName: aws.String(name), Arn: aws.String("arn:aws:iam::123456789012:policy/" + name),
			DefaultVersionId: inForce, PolicyVersionList: versions}
	}
	return &iam.GetAccountAuthorizationDetailsOutput{Policies: []iamtypes.ManagedPolicyDetail{
		policy("both", aws.String("v2"), version("v3", past, false), version("v2", now, true), version("v1", past, false)),
		policy("marked", nil, version("v3", past, false), version("v2", now, true)),
		policy("named", aws.String("v3"), version("v4", past, false), version("v3", now, false)),
		policy("neither", nil, version("v9", now, false), version("v8", past, false)),
		policy("empty", aws.String("v1")),
	}}, nil
}

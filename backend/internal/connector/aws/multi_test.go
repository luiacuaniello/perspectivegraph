package aws

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// stubTransport serves one account's canned bundle, so a fan-out can be exercised
// without credentials - the same argument the fixtures transport exists for. With an err
// as well, the bundle was read in part.
type stubTransport struct {
	account string
	network string
	err     error
}

func (stubTransport) Mode() string                              { return "stub" }
func (s stubTransport) Account(context.Context) (string, error) { return s.account, nil }
func (s stubTransport) Fetch(_ context.Context, f Feed) ([]byte, error) {
	if f != FeedNetwork {
		return nil, nil
	}
	return []byte(s.network), s.err
}

const oneInstance = `{
  "provider": "aws",
  "security_groups": [ { "GroupId": "sg-open", "IpPermissions": [ { "IpRanges": [ { "CidrIp": "0.0.0.0/0" } ] } ] } ],
  "instances": [ { "InstanceId": "i-shared", "SecurityGroups": [ { "GroupId": "sg-open" } ] } ]
}`

// The point of the fan-out: two accounts that each own an i-shared are two machines,
// each filed under the account it actually lives in. Before this they were one node
// with both accounts' edges - a machine that exists in neither.
func TestFanOutKeepsAccountsApart(t *testing.T) {
	m := &multiConnector{accounts: []*Connector{
		New(stubTransport{account: "111111111111", network: oneInstance}),
		New(stubTransport{account: "222222222222", network: oneInstance}),
	}}

	evs, err := m.Collect(context.Background())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	seen := map[string]string{} // node id -> account
	for _, ev := range evs {
		for _, n := range ev.Nodes {
			if n.Label != ontology.LabelVirtualMachine {
				continue
			}
			acct, _ := n.Properties[ontology.PropAccount].(string)
			seen[n.ID] = acct
		}
	}
	if len(seen) != 2 {
		t.Fatalf("expected one machine per account, got %d: %v", len(seen), seen)
	}
	accounts := map[string]bool{}
	for _, a := range seen {
		accounts[a] = true
	}
	if !accounts["111111111111"] || !accounts["222222222222"] {
		t.Errorf("assets were not filed under both accounts: %v", seen)
	}
}

const (
	roleOne   = "arn:aws:iam::111111111111:role/read-only"
	roleTwo   = "arn:aws:iam::222222222222:role/read-only"
	roleThree = "arn:aws:iam::333333333333:role/read-only"
)

// Each account is read with the role given for it: with one role for all, an account would be
// missing and no error would say so.
func TestEachAccountIsReadWithItsRole(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("Action") == "AssumeRole" {
			asked = append(asked, r.FormValue("RoleArn"))
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	signInWith(t, map[string]string{"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_ENDPOINT_URL_STS": srv.URL})
	src, err := NewFromConfig(context.Background(), Config{Mode: "sdk", Region: "eu-west-1", RoleARN: roleOne + "," + roleTwo})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range src.(*multiConnector).accounts {
		_, _ = c.t.(*sdkTransport).ec2.(*ec2.Client).Options().Credentials.Retrieve(context.Background())
	}
	if roles := slices.Compact(asked); !slices.Equal(roles, []string{roleOne, roleTwo}) {
		t.Errorf("AWS was asked for the roles %q, want each account's", roles)
	}
}

// An expired role in one account must cost that account's assets for a pass, not the
// estate's. This is the same rule a failing feed already follows one level down. What an
// account did give before it failed counts too.
func TestOneBadAccountDoesNotSinkTheOthers(t *testing.T) {
	signInWith(t, nil)
	var told []string // the account of each feed handed over
	src, err := NewFromConfig(context.Background(), Config{
		Mode: "sdk", Region: "eu-west-1", RoleARN: strings.Join([]string{roleOne, roleTwo, roleThree}, ","),
		Tap: func(_ Feed, account string, _ []byte) { told = append(told, account) },
	})
	if err != nil {
		t.Fatal(err)
	}
	m := src.(*multiConnector)
	m.accounts[0].t = stubTransport{account: "111111111111", err: context.DeadlineExceeded}
	m.accounts[1].t = stubTransport{account: "222222222222", network: oneInstance}
	m.accounts[2].t = stubTransport{account: "333333333333", network: oneInstance, err: errRefused}

	evs, err := m.Collect(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errRefused) ||
		!strings.Contains(err.Error(), roleOne) || !strings.Contains(err.Error(), roleThree) || strings.Contains(err.Error(), roleTwo) {
		t.Errorf("err = %v, want the failing accounts reported, by their roles", err)
	}
	slices.Sort(told) // the accounts are read at the same time
	if want := []string{"222222222222", "333333333333"}; !slices.Equal(told, want) {
		t.Errorf("the feeds handed over are of the accounts %q, want %q", told, want)
	}
	var machines int
	for _, ev := range evs {
		for _, n := range ev.Nodes {
			if n.Label == ontology.LabelVirtualMachine {
				machines++
			}
		}
	}
	if machines != 2 {
		t.Errorf("got %d machines, want the healthy account's and the one of the account read in part", machines)
	}
}

// slowTransport is an account that has not answered when the time of a pass is over.
type slowTransport struct{ stubTransport }

func (slowTransport) Fetch(ctx context.Context, _ Feed) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// An account that takes all the time a pass has costs the others nothing. Where there are too
// many of them, the next pass begins with the accounts this one did not get to.
func TestASlowAccountDoesNotKeepTheOthersFromBeingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pass := func(m *multiConnector) (read bool, late string) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			evs, err := m.Collect(ctx)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want the time to be over", err)
			}
			return len(evs) > 0, err.Error()
		}
		quick := New(stubTransport{account: "222222222222", network: oneInstance})
		quick.role = roleTwo
		slow := New(slowTransport{stubTransport{account: "111111111111"}})
		slow.role = roleOne

		if read, late := pass(&multiConnector{accounts: []*Connector{slow, quick}}); !read || !strings.Contains(late, roleOne) || strings.Contains(late, roleTwo) {
			t.Errorf("the account after a slow one read = %v, late: %s", read, late)
		}

		m := &multiConnector{accounts: append(slices.Repeat([]*Connector{slow}, accountsAtOnce), quick)}
		for n, want := range []bool{false, true} {
			if read, late := pass(m); read != want || strings.Contains(late, roleTwo) == want {
				t.Errorf("pass %d: the account after %d slow ones read = %v, want %v; late: %s", n+1, accountsAtOnce, read, want, late)
			}
		}
	})
}

// Mode is what an operator reads in GET /connectors. "sdk" alone would not tell them
// whether the second account they configured is actually being pulled.
func TestModeReportsTheAccountCount(t *testing.T) {
	m := &multiConnector{accounts: []*Connector{
		New(stubTransport{account: "1"}), New(stubTransport{account: "2"}),
	}}
	if got := m.Mode(); !strings.Contains(got, "2 accounts") {
		t.Errorf("Mode() = %q, want it to name how many accounts are behind it", got)
	}
}

// The role list is operator input, so its edges matter: a trailing comma must not turn
// into an extra account read with the ambient credentials.
func TestSplitARNs(t *testing.T) {
	got := splitARNs("arn:a, arn:b ,,")
	if len(got) != 2 || got[0] != "arn:a" || got[1] != "arn:b" {
		t.Errorf("splitARNs = %#v, want the two roles trimmed and the blanks dropped", got)
	}
	if len(splitARNs("")) != 0 {
		t.Error("an empty list must stay empty - it means the ambient account, not one blank role")
	}
}

type regionalStub struct {
	stubTransport
	region string
}

func (r regionalStub) Region() string { return r.region }

// A feed the connector read in full is a complete snapshot of what it covers - the
// network feed one account in one region - so an instance terminated since the last pull
// can be retracted. Only when the account is known: two accounts nobody can tell apart
// would retract each other's assets. And a feed that failed declares nothing.
func TestAFeedReadInFullIsASnapshotOfItsAccount(t *testing.T) {
	scopeOf := func(tr transport) string {
		t.Helper()
		evs, _ := New(tr).Collect(context.Background())
		if len(evs) == 0 {
			return "no events"
		}
		if evs[0].Snapshot == nil {
			return ""
		}
		return evs[0].Snapshot.Scope
	}
	if got := scopeOf(regionalStub{stubTransport{account: "111111111111", network: oneInstance}, "eu-west-1"}); got != "aws:111111111111/eu-west-1" {
		t.Errorf("known account and region: scope %q", got)
	}
	if got := scopeOf(regionalStub{stubTransport{network: oneInstance}, "eu-west-1"}); got != "" {
		t.Errorf("unknown account: scope %q, want a partial pull", got)
	}
	if got := scopeOf(stubTransport{account: "111111111111", network: oneInstance}); got != "" {
		t.Errorf("unknown region: scope %q, want a partial pull", got)
	}
	if got := scopeOf(regionalStub{stubTransport{account: "111111111111", err: errors.New("throttled")}, "eu-west-1"}); got != "no events" {
		t.Errorf("failed feed: %q, want nothing collected and nothing declared", got)
	}
}

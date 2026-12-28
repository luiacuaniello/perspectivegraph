package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const planFixture = "../../internal/ingestion/terraform/testdata/web-create.json"

// A Terraform plan is judged on its own in local mode: it carries the state it starts
// from, so no -estate or -aws-region is needed to answer whether it opens a route.
func TestLocalModeJudgesAPlanOnItsOwn(t *testing.T) {
	o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: "diff",
		reports: []reportSpec{{source: "terraform", path: planFixture}}}
	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, p := range v.Paths {
		var names []string
		for _, n := range p.Nodes {
			names = append(names, n.Name)
		}
		routes = append(routes, strings.Join(names, " -> "))
	}
	want := "web-1 -> web-role -> account-admin (effective)"
	found := false
	for _, r := range routes {
		found = found || r == want
	}
	if !found || !v.Analysed {
		t.Errorf("routes = %v, analysed = %v: want %q", routes, v.Analysed, want)
	}
	// The plan names a bucket policy it builds from the bucket's own ARN: the routes found
	// stand, and the verdict says what could not be judged.
	if !strings.Contains(v.Incomplete, "pg-tf-exports") {
		t.Errorf("incomplete = %q", v.Incomplete)
	}
}

// A plan describes what is not deployed: the gate reads it, the ingest webhook does not,
// and -persist, which would write it into the live graph, is refused.
func TestAPlanIsTheGatesAlone(t *testing.T) {
	if _, ok := collectorFor("terraform"); !ok {
		t.Error("the gate must read terraform plans")
	}
	for _, c := range ingestCollectors() {
		if _, change := c.(ingestion.ChangeParser); change {
			t.Errorf("the ingest webhook must not take %s reports", c.Source())
		}
	}
	err := runGate([]string{"-source", "terraform", "-report", planFixture, "-persist", "-slug", "acme/infra", "-sha", "c0ffee"})
	if err == nil || !strings.Contains(err.Error(), "never written into the live graph") {
		t.Errorf("-persist with a plan: err = %v", err)
	}
}

// What only local mode reads is refused without it: ignored, the verdict would be on less than
// the run was given, and the advice to read the account would come back however often it was
// followed.
func TestServerModeRefusesWhatOnlyLocalModeReads(t *testing.T) {
	for _, flags := range [][]string{{"-aws-region", "eu-north-1"}, {"-aws-role", "arn:aws:iam::111122223333:role/read"}, {"-estate", "estate.json"}, {"-reports", "trivy=t.json"}, {"-base-reports", "trivy=b.json"}} {
		err := runGate(append([]string{"-source", "terraform", "-report", planFixture, "-slug", "acme/infra", "-sha", "c0ffee", "-api", "http://127.0.0.1:1"}, flags...))
		if err == nil || !strings.Contains(err.Error(), flags[0]) || !strings.Contains(err.Error(), "local mode (-local)") {
			t.Errorf("%s in server mode: err = %v", flags[0], err)
		}
	}
}

// A plan read against a live estate leaves to the estate what it cannot judge better. The
// instance below sits in a subnet the configuration does not describe; the plan alone
// judges it by its open group, and the account says it is unreachable. The plan only
// attaches a policy to its role, so the account's verdict stands - and the account the
// estate was read from keys the plan's instance, which names none of its own.
func TestLocalModeLetsTheLiveEstateDecideWhatThePlanCannot(t *testing.T) {
	const acct = "111122223333"
	plan := `{
	 "format_version": "1.2",
	 "prior_state": {"values": {"root_module": {"resources": [
	  {"address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group", "name": "web",
	   "values": {"id": "sg-0a1", "name": "web", "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}},
	  {"address": "aws_iam_role.web", "mode": "managed", "type": "aws_iam_role", "name": "web",
	   "values": {"name": "web", "path": "/", "assume_role_policy": "{\"Statement\":[]}"}},
	  {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
	   "values": {"id": "i-0a1", "subnet_id": "subnet-elsewhere", "vpc_security_group_ids": ["sg-0a1"], "iam_instance_profile": "web",
	    "private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "tags": {"Name": "web-1"}}},
	  {"address": "aws_iam_instance_profile.web", "mode": "managed", "type": "aws_iam_instance_profile", "name": "web",
	   "values": {"name": "web", "role": "web"}}
	 ]}}},
	 "planned_values": {"root_module": {"resources": [
	  {"address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group", "name": "web",
	   "values": {"id": "sg-0a1", "name": "web", "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}},
	  {"address": "aws_iam_role.web", "mode": "managed", "type": "aws_iam_role", "name": "web",
	   "values": {"name": "web", "path": "/", "assume_role_policy": "{\"Statement\":[]}"}},
	  {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
	   "values": {"id": "i-0a1", "subnet_id": "subnet-elsewhere", "vpc_security_group_ids": ["sg-0a1"], "iam_instance_profile": "web",
	    "private_ip": "10.0.1.10", "public_ip": "203.0.113.10", "tags": {"Name": "web-1"}}},
	  {"address": "aws_iam_instance_profile.web", "mode": "managed", "type": "aws_iam_instance_profile", "name": "web",
	   "values": {"name": "web", "role": "web"}},
	  {"address": "aws_iam_role_policy_attachment.admin", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "admin",
	   "values": {"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}}
	 ]}},
	 "resource_changes": [{"address": "aws_iam_role_policy_attachment.admin", "change": {"actions": ["create"], "after_unknown": {"id": true}}}],
	 "configuration": {"root_module": {"resources": []}}
	}`
	path := t.TempDir() + "/plan.json"
	if err := os.WriteFile(path, []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: "diff",
		reports: []reportSpec{{source: "terraform", path: path}}}

	alone, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if alone.CriticalPaths == 0 {
		t.Fatal("the plan alone judges web-1 by its open group, and reports the route")
	}

	o.collectAWSFn = func(context.Context) (liveRead, error) {
		return liveRead{events: []ontology.Event{{Source: "cloudnet", Kind: ontology.KindRelationship, Nodes: []ontology.Node{{
			ID: ontology.ScopedID(ontology.LabelVirtualMachine, acct, "i-0a1"), Label: ontology.LabelVirtualMachine, Name: "web-1",
			Properties: map[string]any{ontology.PropAccount: acct, ontology.PropNetworkExposed: false,
				"net_reachability": "SG-open but in a private subnet (no internet-gateway route)"},
		}}}}}, nil
	}
	live, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if live.CriticalPaths != 0 {
		t.Errorf("against the live account: %d path(s), want none - it says web-1 is unreachable", live.CriticalPaths)
	}

	// And when the account says web-1 is reachable, the plan's instance is that instance -
	// keyed with the estate's account - so the policy the plan attaches opens the route.
	o.collectAWSFn = func(context.Context) (liveRead, error) {
		return liveRead{events: []ontology.Event{{Source: "cloudnet", Kind: ontology.KindRelationship, Nodes: []ontology.Node{{
			ID: ontology.ScopedID(ontology.LabelVirtualMachine, acct, "i-0a1"), Label: ontology.LabelVirtualMachine, Name: "web-1",
			Properties: map[string]any{ontology.PropAccount: acct, ontology.PropNetworkExposed: true, ontology.PropInternetExposed: true},
		}}}}}, nil
	}
	open, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if open.CriticalPaths == 0 {
		t.Error("the account says web-1 is reachable: the plan's administrator policy opens the route")
	}
}

// A plan that adds a rule to a security group another configuration manages. The instance
// the rule opens is not in the plan: alone, local mode finds no route and says why it
// cannot call that clean; with the account read live, the plan's network is laid over the
// account's, and the route is found.
func TestLocalModeLaysThePlanOverTheLiveNetwork(t *testing.T) {
	const acct = "111122223333"
	role := `{"address": "aws_iam_role.web", "mode": "managed", "type": "aws_iam_role", "name": "web",
	   "values": {"name": "web", "path": "/", "arn": "arn:aws:iam::` + acct + `:role/web", "assume_role_policy": "{\"Statement\":[]}"}},
	  {"address": "aws_iam_role_policy_attachment.admin", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "admin",
	   "values": {"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}}`
	plan := `{
	 "format_version": "1.2",
	 "prior_state": {"values": {"root_module": {"resources": [` + role + `]}}},
	 "planned_values": {"root_module": {"resources": [` + role + `,
	  {"address": "aws_security_group_rule.ssh", "mode": "managed", "type": "aws_security_group_rule", "name": "ssh",
	   "values": {"type": "ingress", "security_group_id": "sg-0live", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}}
	 ]}},
	 "resource_changes": [{"address": "aws_security_group_rule.ssh", "change": {"actions": ["create"], "after_unknown": {"id": true}}}],
	 "configuration": {"root_module": {"resources": []}}
	}`
	path := t.TempDir() + "/plan.json"
	if err := os.WriteFile(path, []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: "diff",
		reports: []reportSpec{{source: "terraform", path: path}}}

	alone, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	printGateVerdict(&buf, alone, localSlug, localSHA, 0)
	if alone.CriticalPaths != 0 || !strings.Contains(buf.String(), "UNKNOWN") ||
		!strings.Contains(buf.String(), "security group sg-0live is opened to the internet on tcp/22") ||
		!strings.Contains(buf.String(), "Read the account as well (-aws-region)") {
		t.Errorf("the plan alone: %d path(s)\n%s", alone.CriticalPaths, buf.String())
	}

	network := []byte(`{"provider": "aws",
	 "security_groups": [{"GroupId": "sg-0live", "GroupName": "shared-web", "IpPermissions": []}],
	 "instances": [{"InstanceId": "i-0live", "SubnetId": "subnet-0live", "SecurityGroups": [{"GroupId": "sg-0live"}],
	  "Tags": [{"Key": "Name", "Value": "web-1"}], "IamInstanceProfile": {"Arn": "arn:aws:iam::` + acct + `:instance-profile/web"},
	  "PrivateIpAddress": "10.0.1.10", "PublicIpAddress": "203.0.113.10"}],
	 "subnets": [{"SubnetId": "subnet-0live", "RouteTableId": "rtb-0live"}],
	 "route_tables": [{"RouteTableId": "rtb-0live", "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0live"}]}],
	 "instance_profiles": [{"Arn": "arn:aws:iam::` + acct + `:instance-profile/web", "Roles": [{"Arn": "arn:aws:iam::` + acct + `:role/web", "RoleName": "web"}]}]}`)
	events, err := cloudnet.New().Parse(bytes.NewReader(network), ingestion.Options{Account: acct})
	if err != nil {
		t.Fatal(err)
	}
	o.collectAWSFn = func(context.Context) (liveRead, error) {
		return liveRead{events: events, feeds: map[string]map[string][]byte{acct: {"cloudnet": network}}}, nil
	}
	live, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if live.CriticalPaths == 0 || live.Incomplete != "" {
		t.Errorf("against the account: %d path(s), incomplete %q - web-1 uses the group the rule opens", live.CriticalPaths, live.Incomplete)
	}

	// Beside a file that is mostly of another account, the plan still lands in the one read.
	var others []ontology.Node
	for i := range 20 {
		arn := fmt.Sprintf("arn:aws:iam::999988887777:role/r%d", i)
		others = append(others, ontology.Node{ID: ontology.NewID(ontology.LabelIAMRole, arn), Label: ontology.LabelIAMRole, Name: arn, Properties: map[string]any{ontology.PropAccount: "999988887777"}})
	}
	o.estate = writeEstate(t, []ontology.Event{{Source: "iam", Kind: ontology.KindAsset, Nodes: others}})
	if both, err := localVerdict(context.Background(), o); err != nil || both.CriticalPaths != live.CriticalPaths || both.Incomplete != "" {
		t.Errorf("against the account and a file of another: %d path(s), incomplete %q, err %v: want what the account alone says", both.CriticalPaths, both.Incomplete, err)
	}
}

// A plan is of the account its own resources are in, whatever the estate it is compared with
// holds most of, and is laid over that account's network, never another's. Where the account
// read live is another, what the plan's holds was not read, and no verdict on the plan alone is
// clean for having read something.
func TestAPlanLandsInItsOwnAccount(t *testing.T) {
	const own, other = "111122223333", "999988887777"
	resource := func(typ, name, values string) string {
		return fmt.Sprintf(`{"address": "%s.%s", "mode": "managed", "type": "%s", "name": "%s", "values": %s}`, typ, name, typ, name, values)
	}
	arn := func(account string) string { return `, "arn": "arn:aws:iam::` + account + `:role/job"` }
	// The plan manages a role of its own, whose ARN says the account - or none, or has every
	// resource new - and opens a group, or gives a role, that another configuration holds.
	plan := func(jobARN, typ, values string) string {
		job := resource("aws_iam_role", "job", `{"name": "job", "path": "/", "assume_role_policy": "{\"Statement\":[]}"`+jobARN+`}`)
		path := t.TempDir() + "/plan.json"
		doc := `{"format_version": "1.2", "prior_state": {"values": {"root_module": {"resources": [` + job + `]}}},
		  "planned_values": {"root_module": {"resources": [` + job + `,` + resource(typ, "x", values) + `]}},
		  "resource_changes": [{"address": "` + typ + `.x", "change": {"actions": ["create"], "after_unknown": {"id": true}}}], "configuration": {"root_module": {"resources": []}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ssh := func(jobARN string) string {
		return plan(jobARN, "aws_security_group_rule", `{"type": "ingress", "security_group_id": "sg-0live", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}`)
	}
	admin := plan(arn(own), "aws_iam_role_policy_attachment", `{"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}`)

	// web-1 runs as the role web: an administrator of account of, reached once the group is
	// open, or already open and given the account by the plan.
	network := func(of string, open bool) []byte {
		rules := "[]"
		if open {
			rules = `[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]`
		}
		return []byte(`{"provider": "aws", "security_groups": [{"GroupId": "sg-0live", "GroupName": "web", "IpPermissions": ` + rules + `}],
		 "instances": [{"InstanceId": "i-0live", "SubnetId": "subnet-0live", "SecurityGroups": [{"GroupId": "sg-0live"}], "Tags": [{"Key": "Name", "Value": "web-1"}],
		  "IamInstanceProfile": {"Arn": "arn:aws:iam::` + of + `:instance-profile/web"}, "PrivateIpAddress": "10.0.1.10", "PublicIpAddress": "203.0.113.10"}],
		 "subnets": [{"SubnetId": "subnet-0live", "RouteTableId": "rtb-0live"}],
		 "route_tables": [{"RouteTableId": "rtb-0live", "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0live"}]}],
		 "instance_profiles": [{"Arn": "arn:aws:iam::` + of + `:instance-profile/web", "Roles": [{"Arn": "arn:aws:iam::` + of + `:role/web", "RoleName": "web"}]}]}`)
	}
	events := func(of string, net []byte, administrator bool) []ontology.Event {
		attached := ""
		if administrator {
			attached = `, "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]`
		}
		roles := `{"RoleDetailList": [{"RoleName": "web", "Arn": "arn:aws:iam::` + of + `:role/web"` + attached + `}], "Policies": [{"Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
		  "PolicyVersionList": [{"IsDefaultVersion": true, "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}]}`
		var out []ontology.Event
		for _, f := range []struct {
			c   ingestion.Collector
			raw []byte
		}{{cloudnet.New(), net}, {iam.New(), []byte(roles)}} {
			evs, err := f.c.Parse(bytes.NewReader(f.raw), ingestion.Options{Account: of})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, evs...)
		}
		return out
	}
	var others []ontology.Node
	for i := range 20 {
		arn := fmt.Sprintf("arn:aws:iam::%s:role/r%d", other, i)
		others = append(others, ontology.Node{ID: ontology.NewID(ontology.LabelIAMRole, arn), Label: ontology.LabelIAMRole, Name: arn, Properties: map[string]any{ontology.PropAccount: other}})
	}
	organisation := writeEstate(t, append(events(own, network(own, true), false), ontology.Event{Source: "iam", Kind: ontology.KindAsset, Nodes: others}))

	const elsewhere = "the account read live is " + other + ", and the plan changes " + own
	const readIt = "Read the account the plan changes (-aws-role takes a read-only role in it), or give -account if it is the one read"
	for _, c := range []struct {
		name, plan, estate string
		// read is the account read live, "" for none and "?" for one that could not say which.
		read, account string
		routes        bool
		want          string
	}{
		{name: "the estate holds more of another account", plan: admin, estate: organisation, routes: true},
		{name: "the plan's account read", plan: ssh(arn(own)), read: own, routes: true},
		{name: "another account read", plan: ssh(arn(own)), read: other, want: elsewhere},
		{name: "another account read, said to be the plan's", plan: ssh(arn(own)), read: other, account: other, routes: true},
		{name: "the plan said to be of an account that was not read", plan: ssh(""), read: other, account: own, want: elsewhere},
		{name: "a plan that names no account", plan: ssh(""), read: other, routes: true},
		{name: "a read that could not say its account", plan: ssh(arn(own)), read: "?", routes: true},
	} {
		for _, attribution := range []string{"diff", "commit"} {
			o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: attribution, estate: c.estate, account: c.account, reports: []reportSpec{{source: "terraform", path: c.plan}}}
			if c.read != "" {
				of := strings.Replace(c.read, "?", own, 1)
				net := network(of, false)
				o.collectAWSFn = func(context.Context) (liveRead, error) {
					return liveRead{events: events(of, net, true), feeds: map[string]map[string][]byte{strings.Trim(c.read, "?"): {"cloudnet": net}}}, nil
				}
			}
			v, err := localVerdict(context.Background(), o)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			var buf bytes.Buffer
			printGateVerdict(&buf, v, localSlug, localSHA, 0)
			out := buf.String()
			if (v.CriticalPaths > 0) != c.routes || strings.Contains(v.Incomplete, "read live is") != (c.want != "") || !strings.Contains(v.Incomplete, c.want) {
				t.Errorf("%s, %s: want routes %v and %q, got\n%s", c.name, attribution, c.routes, c.want, out)
			}
			if c.want != "" && (!strings.Contains(out, "UNKNOWN") || !strings.Contains(out, readIt) || strings.Contains(out, "by hand") || strings.Contains(out, "Fix the estate access")) {
				t.Errorf("%s, %s: want the advice to read the plan's account, got\n%s", c.name, attribution, out)
			}
		}
	}
	// A failed read is one more thing to put right.
	both := gateVerdict{Analysed: true, Incomplete: "x; " + elsewhere, local: true, readLive: true, unread: "x; " + elsewhere, other: elsewhere}
	if _, advice := both.unsettled(); advice != readIt+"; fix the estate access and run it again" {
		t.Errorf("a read in part, of another account: %q", advice)
	}
}

// The account an estate is of is the one read live, whatever else the estate file holds, and
// where none was, or it did not say, or several were, the one most of the assets are of. What a
// report changes is another account only where both say theirs.
func TestTheAccountAnEstateIsOf(t *testing.T) {
	const own, other = "111122223333", "999988887777"
	asset := func(id, account string) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelIAMRole, Name: id, Properties: map[string]any{ontology.PropAccount: account}}
	}
	mostOfOther := []ontology.Event{{Nodes: []ontology.Node{asset("a", own), asset("b", other), asset("c", other), {ID: "d", Label: ontology.LabelIAMRole, Name: "d"}}}}
	feeds := func(accounts ...string) map[string]map[string][]byte {
		out := map[string]map[string][]byte{}
		for _, a := range accounts {
			out[a] = map[string][]byte{"cloudnet": []byte("{}")}
		}
		return out
	}
	for _, c := range []struct {
		name           string
		read           map[string]map[string][]byte
		account, notOf string // and what is said of a plan of own
	}{
		{"nothing read", nil, other, ""},
		{"one read", feeds(own), own, ""},
		{"another read", feeds(other), other, "the account read live is " + other + ", and the plan changes " + own},
		{"one that did not say which", feeds(""), other, ""},
		{"two read", feeds(own, "444455556666"), other, ""},
	} {
		e := estate{events: mostOfOther, feeds: c.read}
		if got := e.account(); got != c.account {
			t.Errorf("%s: the estate is of %q, want %q", c.name, got, c.account)
		}
		if got := e.notOf([]ingestion.Change{{}, {Account: own}}); got != c.notOf {
			t.Errorf("%s: of a plan of %s it says %q, want %q", c.name, own, got, c.notOf)
		}
		if got := e.notOf([]ingestion.Change{{}}); got != "" {
			t.Errorf("%s: of a plan that names no account it says %q", c.name, got)
		}
	}
}

// With several accounts read, a plan told to be of one is laid over that one's network, and one
// nobody says the account of over none: which it is of only the plan can say, once read.
func TestTheLiveFeedsHandedToAPlanSayWhoseTheyAre(t *testing.T) {
	feeds := func(tag string) map[string][]byte { return map[string][]byte{"cloudnet": []byte(tag)} }
	one := localOpts{liveFeeds: map[string]map[string][]byte{"111122223333": feeds("a")}}
	two := localOpts{liveFeeds: map[string]map[string][]byte{"111122223333": feeds("a"), "444455556666": feeds("b")}}
	for _, c := range []struct {
		o                 localOpts
		account, of, feed string
	}{
		{one, "", "111122223333", "a"}, {one, "444455556666", "111122223333", "a"},
		{two, "444455556666", "444455556666", "b"}, {two, "", "", ""},
	} {
		if of, got := c.o.liveFor(c.account); of != c.of || string(got["cloudnet"]) != c.feed {
			t.Errorf("a plan of %q among %d read: feeds %q of %q, want %q of %q", c.account, len(c.o.liveFeeds), got["cloudnet"], of, c.feed, c.of)
		}
	}
}

// The connector writes an empty feed of the APIs for a Region that has none, and no feed when
// it could not read them: a function the plan lets any API call is then called by none.
func TestARegionReadWithoutAPIsHoldsNone(t *testing.T) {
	const acct = "111122223333"
	held := `{"address": "aws_iam_role.fn", "mode": "managed", "type": "aws_iam_role", "name": "fn",
	   "values": {"name": "fn", "path": "/", "arn": "arn:aws:iam::` + acct + `:role/fn", "assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}"}},
	  {"address": "aws_lambda_function.orders", "mode": "managed", "type": "aws_lambda_function", "name": "orders",
	   "values": {"function_name": "orders", "arn": "arn:aws:lambda:eu-north-1:` + acct + `:function:orders", "role": "arn:aws:iam::` + acct + `:role/fn"}}`
	const admin = `,
	  {"address": "aws_iam_role_policy_attachment.admin", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "admin",
	   "values": {"role": "fn", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}}`
	planned := func(prior, change string) string {
		path := t.TempDir() + "/plan.json"
		if err := os.WriteFile(path, []byte(`{"format_version": "1.2",
	 "prior_state": {"values": {"root_module": {"resources": [`+prior+`]}}},
	 "planned_values": {"root_module": {"resources": [`+held+admin+`,
	  {"address": "aws_lambda_permission.api", "mode": "managed", "type": "aws_lambda_permission", "name": "api",
	   "values": {"function_name": "orders", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com"}}]}},
	 "resource_changes": [{"address": "aws_lambda_permission.api", "change": {"actions": ["create"], "after_unknown": {"id": true}}}`+change+`],
	 "configuration": {"root_module": {"resources": []}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := planned(held+admin, "")
	// It gives the function's role administrator access too.
	more := planned(held, `, {"address": "aws_iam_role_policy_attachment.admin", "change": {"actions": ["create"], "after_unknown": {"id": true}}}`)
	network := []byte(`{"provider": "aws", "security_groups": [{"GroupId": "sg-0other", "GroupName": "other", "IpPermissions": []}]}`)
	events, err := cloudnet.New().Parse(bytes.NewReader(network), ingestion.Options{Account: acct})
	if err != nil {
		t.Fatal(err)
	}
	const anyAPI = "function orders: the plan lets any API call it, so whether one it does not hold asks for nothing is not known"
	calls := []byte(`{"account": "` + acct + `", "region": "eu-north-1", "http_apis": [{"apiId": "http1", "name": "orders-http", "protocolType": "HTTP", "stages": ["$default"], "autoDeploy": ["$default"],
	  "routes": [{"routeKey": "GET /orders", "authorizationType": "NONE", "target": "integrations/i1"}],
	  "integrations": [{"integrationId": "i1", "integrationType": "AWS_PROXY", "integrationUri": "arn:aws:lambda:eu-north-1:` + acct + `:function:orders"}]}]}`)
	none := func(region string) map[string][]byte {
		return map[string][]byte{"cloudnet": network, "apigateway": fmt.Appendf(nil, `{"account": %q, "region": %q}`, acct, region)}
	}
	for _, c := range []struct {
		name, path, region string
		feeds              map[string][]byte
		err                error
		unknown            bool
		paths              int
	}{
		{"the Region has none", path, "eu-north-1", none("eu-north-1"), nil, false, 0},
		{"they were not read", path, "eu-north-1", map[string][]byte{"cloudnet": network}, errors.New("fetch apigateway: AccessDenied"), true, 0},
		{"another Region has none", path, "eu-west-1", none("eu-west-1"), nil, true, 0},
		{"the Region has none, and the role is given more", more, "eu-north-1", none("eu-north-1"), nil, false, 0},
		{"the same, where the Region has one that leads to the function", more, "eu-north-1", map[string][]byte{"cloudnet": network, "apigateway": calls}, nil, false, 1},
	} {
		o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: "diff", awsRegion: c.region,
			reports: []reportSpec{{source: "terraform", path: c.path}}}
		o.collectAWSFn = func(context.Context) (liveRead, error) {
			return liveRead{events: events, feeds: map[string]map[string][]byte{acct: c.feeds}}, c.err
		}
		v, err := localVerdict(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		if v.CriticalPaths != c.paths || strings.Contains(v.Incomplete, anyAPI) != c.unknown || (v.Incomplete != "") != c.unknown {
			t.Errorf("%s: %d path(s), incomplete %q; want %d, and the function listed: %v", c.name, v.CriticalPaths, v.Incomplete, c.paths, c.unknown)
		}
	}
}

// The advice on an unknown verdict names what settles what is outside the plan: a live read
// (-aws-region) for what the account holds, where the account was not read already; describing
// them in the configuration for a network interface the plan does not describe, or an instance
// outside it, which a live read does not settle. Server mode has only the notes its reason
// shows to go by, and those beyond them may be either; the account is read by local mode.
func TestTheAdviceOnAnUnknownVerdictNamesWhatSettlesIt(t *testing.T) {
	const (
		group    = "security group sg-0a1 is opened to the internet on tcp/22, and what the plan does not describe - an instance, a load balancer - may use it"
		iface    = "aws_eip.e: the network interface eni-0123456789abcdef0 it is bound to is outside the plan, so the instance it is an address of, if any, is not known"
		live     = "ead the account as well (-aws-region)"
		describe = " live read settles neither the network interfaces nor the instances listed above: describe the interfaces with a data source read while planning, and manage the instances in the configuration"
		byHand   = "Check by hand what is listed above"
		bucket   = "bucket exports: the plan takes its Block Public Access away (block_public_policy), and its policy is not in the plan"
		rest     = "; check the rest by hand"
		shared   = "the role that service account shop/web leads to, so what it may do is not known"
		later    = "aws_iam_role_policy.app: its policy is built from a value known only once it is applied"
		locally  = "Judge the plan in local mode with the account read (-local -aws-region)"
		account  = "; if its resources are all new, say which account it is of (-account)"
	)
	for _, c := range []struct {
		name      string
		unknown   []string // what is known only after apply
		notes     []string // and what is outside the plan
		readLive  bool
		server    string // the reason alone, as server mode has it
		unnamed   bool   // and whether -account was left out
		want, not []string
	}{
		{name: "a group", notes: []string{group}, want: []string{"R" + live}, not: []string{describe, rest}},
		{name: "an interface", notes: []string{iface}, want: []string{"A" + describe}, not: []string{live}},
		{name: "both", notes: []string{iface, group}, want: []string{"R" + live, "; a" + describe}},
		{name: "a group, the account read", notes: []string{group}, readLive: true, want: []string{byHand}, not: []string{live, describe}},
		{name: "an interface, the account read", notes: []string{iface}, readLive: true, want: []string{"A" + describe}, not: []string{live, rest}},
		{name: "a value known after apply", unknown: []string{later}, want: []string{"Part of the change is known only after apply - " + later, "Plan again once what it refers to exists, or"}, not: []string{live, describe, byHand, rest}},
		{name: "that and a group", unknown: []string{later}, notes: []string{group}, want: []string{"R" + live, "; plan again once what it refers to exists, or"}, not: []string{describe, rest}},
		{name: "that and a bucket", unknown: []string{later}, notes: []string{bucket}, want: []string{"Plan again once what it refers to exists" + rest}, not: []string{live, describe}},
		{name: "a bucket", notes: []string{bucket}, want: []string{byHand}, not: []string{live, describe, rest}},
		{name: "a bucket and a group", notes: []string{bucket, group}, want: []string{"R" + live, rest}, not: []string{describe}},
		{name: "a bucket and an interface", notes: []string{bucket, iface}, want: []string{"A" + describe, rest}, not: []string{live}},
		{name: "a group and an interface, the account read", notes: []string{group, iface}, readLive: true, want: []string{"A" + describe, rest}, not: []string{live}},
		{name: "server mode, an interface", server: "outside the plan - " + iface, unnamed: true, want: []string{"A" + describe}, not: []string{live, locally, account}},
		{name: "server mode, a group, no account given", server: "outside the plan - " + group, unnamed: true, want: []string{locally, account}, not: []string{live, describe, rest}},
		{name: "server mode, a group", server: "outside the plan - " + group, want: []string{locally}, not: []string{live, describe, rest, account}},
		{name: "server mode, a link to what no feed describes", server: "described by no feed - " + shared, want: []string{"Part of what the change reaches is described by no feed - the role", "Connect the feed that describes what is missing to the engine"},
			not: []string{live, locally, describe, "by hand"}},
		{name: "server mode, that and a group", server: "outside the plan - " + group + "; described by no feed - " + shared,
			want: []string{"Part of the change is outside the plan - ", locally, "; connect the feed that describes"}, not: []string{rest, describe}},
		{name: "server mode, that and a bucket", server: "outside the plan - " + bucket + "; described by no feed - " + shared, want: []string{"Connect the feed that describes", rest}, not: []string{locally, describe}},
		{name: "server mode, an estate read in part", server: "the last read of cloudnet failed", want: []string{"The estate was read only in part, so", "the last read of cloudnet failed", "Fix the estate access and run it again."}, not: []string{live, locally, "by hand", "Part of"}},
		{name: "server mode, more than it shows", server: "outside the plan - " + iface + "; " + iface + "; " + iface + "; and 2 more",
			want: []string{locally, "; a" + describe}, not: []string{live}},
	} {
		v := gateVerdict{Analysed: true, Incomplete: c.server, local: c.server == "", outside: c.notes, readLive: c.readLive, unnamed: c.unnamed}
		if c.server == "" {
			v.Incomplete = impact.IncompleteReason(c.unknown, c.notes, nil)
		}
		var buf bytes.Buffer
		printGateVerdict(&buf, v, localSlug, localSHA, 0)
		for _, w := range c.want {
			if !strings.Contains(buf.String(), w) {
				t.Errorf("%s: want %q in\n%s", c.name, w, buf.String())
			}
		}
		for _, n := range c.not {
			if strings.Contains(buf.String(), n) {
				t.Errorf("%s: want no %q in\n%s", c.name, n, buf.String())
			}
		}
	}

	// A plan that holds no asset of its own, a rule of somebody else's group say, says why too:
	// the scan did run, and no secret is wrong.
	var none bytes.Buffer
	printGateVerdict(&none, gateVerdict{Incomplete: impact.IncompleteReason(nil, []string{group}, nil), local: true, outside: []string{group}}, localSlug, localSHA, 0)
	if out := none.String(); !strings.HasPrefix(out, "UNKNOWN") || !strings.Contains(out, group) || !strings.Contains(out, live) || strings.Contains(out, "HMAC") {
		t.Errorf("a plan without an asset: want its note and the advice for it, got\n%s", out)
	}
	// So does one that holds only what is known once applied, or only a link to what no feed
	// describes, whoever judged it.
	for _, v := range []gateVerdict{{Incomplete: impact.IncompleteReason([]string{later}, nil, nil)}, {Incomplete: impact.IncompleteReason(nil, nil, []string{shared})}} {
		for _, as := range []gateVerdict{{local: true}, {Attribution: "diff"}, {Attribution: "commit"}} {
			v.local, v.Attribution = as.local, as.Attribution
			none.Reset()
			printGateVerdict(&none, v, localSlug, localSHA, 0)
			if out := none.String(); !strings.HasPrefix(out, "UNKNOWN") || !strings.Contains(out, v.Incomplete) || strings.Contains(out, "nothing to judge") || strings.Contains(out, "HMAC") || strings.Contains(out, "read only in part") {
				t.Errorf("a change without an asset (local %v, attribution %q): want %q, got\n%s", v.local, v.Attribution, v.Incomplete, out)
			}
		}
	}
	// And where nothing of it is unknown either, that there was nothing to judge.
	// Local mode read it, and so did the engine, where it compared it; the per-commit rule
	// goes by what reached the graph.
	for _, v := range []gateVerdict{{local: true, reported: true}, {Attribution: "diff"}, {Attribution: "commit"}} {
		none.Reset()
		printGateVerdict(&none, v, localSlug, localSHA, 0)
		read := v.Attribution != "commit"
		if out := none.String(); !strings.HasPrefix(out, "UNKNOWN") || strings.Contains(out, "nothing to judge") != read || strings.Contains(out, "HMAC") == read {
			t.Errorf("a plan with nothing the gate places in the graph (local %v, attribution %q): got\n%s", v.local, v.Attribution, out)
		}
	}
	// Local mode without a report read none: a step that lost its -report is told so.
	none.Reset()
	printGateVerdict(&none, gateVerdict{local: true, Attribution: "diff"}, localSlug, localSHA, 0)
	if out := none.String(); !strings.HasPrefix(out, "UNKNOWN") || !strings.Contains(out, "No report was given") || !strings.Contains(out, "with -report") || strings.Contains(out, "was read") {
		t.Errorf("local mode without a report: got\n%s", out)
	}

	// A manifest is no plan, and what the graph misses is added to the estate.
	none.Reset()
	printGateVerdict(&none, gateVerdict{Analysed: true, Incomplete: impact.IncompleteReason(nil, nil, []string{shared}), local: true}, localSlug, localSHA, 0)
	if out := none.String(); !strings.Contains(out, "described by no feed - "+shared) || !strings.Contains(out, "Add the feed that describes what is missing to the estate (-estate)") || strings.Contains(out, "plan") {
		t.Errorf("a link to what no feed describes, in local mode: got\n%s", out)
	}

	// And local mode goes by all the notes, not the three of each kind its reason shows, and
	// by whether it read the account - by either path it takes (-attribution). Four Elastic
	// IPs, each bound to a network interface the plan does not describe: a live read settles
	// none of them, whether it ran or not. A rule added to a group the plan does not describe,
	// which the account read does not hold either: read already, there is nothing to add.
	role := `{"address": "aws_iam_role.web", "mode": "managed", "type": "aws_iam_role", "name": "web",
	   "values": {"name": "web", "path": "/", "arn": "arn:aws:iam::111122223333:role/web", "assume_role_policy": "{\"Statement\":[]}"}}`
	var eips, changes []string
	for i := 1; i <= 4; i++ {
		eips = append(eips, fmt.Sprintf(`{"address": "aws_eip.e%d", "mode": "managed", "type": "aws_eip", "name": "e%d",
		  "values": {"domain": "vpc", "network_interface": "eni-0%016d"}}`, i, i, i))
		changes = append(changes, fmt.Sprintf(`{"address": "aws_eip.e%d", "change": {"actions": ["create"], "after_unknown": {"id": true, "public_ip": true}}}`, i))
	}
	rule := `{"address": "aws_security_group_rule.ssh", "mode": "managed", "type": "aws_security_group_rule", "name": "ssh",
	   "values": {"type": "ingress", "security_group_id": "sg-0live", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}}`
	planOf := func(resources, changes []string) string {
		path := t.TempDir() + "/plan.json"
		plan := `{"format_version": "1.2",
		 "prior_state": {"values": {"root_module": {"resources": [` + role + `]}}},
		 "planned_values": {"root_module": {"resources": [` + strings.Join(append([]string{role}, resources...), ",") + `]}},
		 "resource_changes": [` + strings.Join(changes, ",") + `],
		 "configuration": {"root_module": {"resources": []}}}`
		if err := os.WriteFile(path, []byte(plan), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	network := []byte(`{"provider": "aws", "security_groups": [{"GroupId": "sg-0other", "GroupName": "other", "IpPermissions": []}]}`)
	events, err := cloudnet.New().Parse(bytes.NewReader(network), ingestion.Options{Account: "111122223333"})
	if err != nil {
		t.Fatal(err)
	}
	ssh := planOf([]string{rule}, []string{`{"address": "aws_security_group_rule.ssh", "change": {"actions": ["create"], "after_unknown": {"id": true}}}`})
	refused := errors.New("fetch cloudnet: load balancers not read: describe load balancers: AccessDenied")
	for _, c := range []struct {
		name      string
		path      string
		read      bool
		err       error // of the read, which came back with the rest
		want, not []string
	}{
		{"four interfaces", planOf(eips, changes), false, nil, []string{"and 1 more", "A" + describe}, []string{live}},
		{"four interfaces, the account read", planOf(eips, changes), true, nil, []string{"and 1 more", "A" + describe}, []string{live}},
		{"a group", ssh, false, nil, []string{"sg-0live", "R" + live}, []string{describe}},
		{"a group the account read does not hold", ssh, true, nil, []string{"sg-0live", byHand}, []string{live, describe, "read only in part"}},
		{"a group the account read in part does not hold", ssh, true, refused,
			[]string{"The estate was read only in part: " + refused.Error() + "\n", "Part of the change is outside the plan - ", "sg-0live", "Fix the estate access and run it again" + rest}, []string{live, describe}},
		{"nothing outside the plan, the account read in part", planOf(nil, nil), true, refused,
			[]string{"The estate was read only in part, so \"no attack path\" cannot be trusted:\n  " + refused.Error() + "\n", "Fix the estate access and run it again."}, []string{"Part of the change", byHand}},
	} {
		for _, attribution := range []string{"diff", "commit"} {
			o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: attribution, account: "111122223333",
				reports: []reportSpec{{source: "terraform", path: c.path}}}
			if c.read {
				o.collectAWSFn = func(context.Context) (liveRead, error) {
					return liveRead{events: events, feeds: map[string]map[string][]byte{"111122223333": {"cloudnet": network}}}, c.err
				}
			}
			v, err := localVerdict(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			printGateVerdict(&buf, v, localSlug, localSHA, 0)
			out := buf.String()
			if !strings.Contains(out, "UNKNOWN") {
				t.Errorf("%s, %s: want UNKNOWN in\n%s", c.name, attribution, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("%s, %s: want %q in\n%s", c.name, attribution, w, out)
				}
			}
			for _, n := range c.not {
				if strings.Contains(out, n) {
					t.Errorf("%s, %s: want no %q in\n%s", c.name, attribution, n, out)
				}
			}
		}
	}
}

// A plan Terraform stopped making holds only what it had planned until then: it is an
// error, by either path local mode takes, and never a verdict on the part that is there.
func TestLocalModeRefusesAPlanTerraformStoppedMaking(t *testing.T) {
	path := t.TempDir() + "/plan.json"
	if err := os.WriteFile(path, []byte(`{"format_version": "1.2", "planned_values": {"root_module": {}}, "resource_changes": [], "errored": true, "complete": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, attribution := range []string{"diff", "commit"} {
		o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: attribution, reports: []reportSpec{{source: "terraform", path: path}}}
		if v, err := localVerdict(context.Background(), o); err == nil || !strings.Contains(err.Error(), "stopped with an error") {
			t.Errorf("%s: err = %v, verdict %+v", attribution, err, v)
		}
	}
}

// Both rules say the same of what a plan names and does not describe, and of a route it
// opens in place: the state it starts from is not laid over the one it leads to.
func TestBothRulesJudgeWhatAPlanOpensInPlace(t *testing.T) {
	const account = "111122223333"
	resource := func(typ, name, values string) string {
		return fmt.Sprintf(`{"address": "%s.%s", "mode": "managed", "type": "%s", "name": "%s", "values": %s}`, typ, name, typ, name, values)
	}
	same := []string{
		resource("aws_iam_role", "web", `{"name": "web", "path": "/", "arn": "arn:aws:iam::`+account+`:role/web", "assume_role_policy": "{\"Statement\":[]}"}`),
		resource("aws_iam_role_policy_attachment", "admin", `{"role": "web", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}`),
		resource("aws_iam_instance_profile", "web", `{"name": "web", "role": "web", "arn": "arn:aws:iam::`+account+`:instance-profile/web"}`),
	}
	group := func(cidr string) string {
		return resource("aws_security_group", "web", `{"id": "sg-0a1", "name": "web", "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["`+cidr+`"]}]}`)
	}
	instance := func(group string) string {
		return resource("aws_instance", "web", `{"id": "i-0web", "tags": {"Name": "web-1"}, "subnet_id": "subnet-0a1", "associate_public_ip_address": true, "public_ip": "203.0.113.5",
		  "private_ip": "10.0.0.5", "vpc_security_group_ids": ["`+group+`"], "iam_instance_profile": "web"}`)
	}
	plan := func(prior, planned []string, changed string) string {
		path := t.TempDir() + "/plan.json"
		doc := `{"format_version": "1.2", "prior_state": {"values": {"root_module": {"resources": [` + strings.Join(append(prior, same...), ",") + `]}}},
		  "planned_values": {"root_module": {"resources": [` + strings.Join(append(planned, same...), ",") + `]}},
		  "resource_changes": [{"address": "` + changed + `", "change": {"actions": ["update"], "after_unknown": {}}}], "configuration": {"root_module": {"resources": []}}}`
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// A load balancer of the configuration, in front of what another one holds: no scan is
	// missing, and what it leads to is unknown where the plan is what leads it there.
	const edge = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":loadbalancer/app/edge/0abc"
	const targets = "arn:aws:elasticloadbalancing:eu-north-1:" + account + ":targetgroup/web/0def"
	front := func(owner, target string) []string {
		return []string{group("0.0.0.0/0"),
			resource("aws_lb", "edge", `{"id": "`+edge+`", "arn": "`+edge+`", "name": "edge", "internal": false, "load_balancer_type": "application", "security_groups": ["sg-0a1"],
			  "subnets": ["subnet-0a1"], "tags": {"owner": "`+owner+`"}}`),
			resource("aws_lb_target_group", "web", `{"id": "`+targets+`", "arn": "`+targets+`", "name": "web", "target_type": "instance", "protocol": "HTTP", "port": 22}`),
			resource("aws_lb_listener", "http", `{"id": "l-1", "arn": "l-1", "load_balancer_arn": "`+edge+`", "protocol": "HTTP", "port": 22, "default_action": [{"type": "forward", "target_group_arn": "`+targets+`"}]}`),
			resource("aws_lb_target_group_attachment", "web", `{"id": "tga-1", "target_group_arn": "`+targets+`", "target_id": "`+target+`", "port": 22}`)}
	}
	for _, c := range []struct {
		name, plan string
		routes     int
		incomplete string
	}{
		{"a load balancer in front of an instance held elsewhere, given a tag", plan(front("web", "i-0else"), front("platform", "i-0else"), "aws_lb.edge"), 0, ""},
		{"a load balancer led to another instance held elsewhere", plan(front("web", "i-0else"), front("web", "i-0other"), "aws_lb_target_group_attachment.web"), 0, "i-0other"},
		{"a group opened in place", plan([]string{group("10.0.0.0/8"), instance("sg-0a1")}, []string{group("0.0.0.0/0"), instance("sg-0a1")}, "aws_security_group.web"), 1,
			"security group sg-0a1 is opened to the internet"}, // what else is in it is not in the plan
		{"an instance moved to a group held elsewhere", plan([]string{group("10.0.0.0/8"), instance("sg-0a1")}, []string{group("10.0.0.0/8"), instance("sg-0else")}, "aws_instance.web"), 0, "sg-0else"},
		{"nothing opened", plan([]string{group("10.0.0.0/8"), instance("sg-0a1")}, []string{group("172.16.0.0/12"), instance("sg-0a1")}, "aws_security_group.web"), 0, ""},
	} {
		for _, attribution := range []string{"diff", "commit"} {
			v, err := localVerdict(context.Background(), localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: attribution, account: account,
				reports: []reportSpec{{source: "terraform", path: c.plan}}})
			if err != nil {
				t.Errorf("%s, %s: %v", c.name, attribution, err)
				continue
			}
			if v.CriticalPaths != c.routes || !strings.Contains(v.Incomplete, c.incomplete) || (v.Incomplete == "") != (c.incomplete == "") {
				t.Errorf("%s, %s: %d routes, incomplete %q: want %d, %q", c.name, attribution, v.CriticalPaths, v.Incomplete, c.routes, c.incomplete)
			}
		}
	}
}

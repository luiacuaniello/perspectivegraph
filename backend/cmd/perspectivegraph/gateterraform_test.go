package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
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
}

// The live network a plan is laid over is its account's, never another's: with one read
// and no account named on either side it is that one; with several, only the plan's own.
func TestTheLiveNetworkIsThePlansAccounts(t *testing.T) {
	feeds := func(tag string) map[string][]byte { return map[string][]byte{"cloudnet": []byte(tag)} }
	one := localOpts{liveFeeds: map[string]map[string][]byte{"111122223333": feeds("a")}}
	if one.feedsFor("") == nil || one.feedsFor("111122223333") == nil {
		t.Error("the only account read is the plan's when the plan names none, or the same")
	}
	if one.feedsFor("444455556666") != nil {
		t.Error("a plan of another account must not be laid over this one")
	}
	unnamed := localOpts{liveFeeds: map[string]map[string][]byte{"": feeds("a")}}
	if unnamed.feedsFor("444455556666") == nil {
		t.Error("a read that could not name its account is the plan's")
	}
	two := localOpts{liveFeeds: map[string]map[string][]byte{"111122223333": feeds("a"), "444455556666": feeds("b")}}
	if string(two.feedsFor("444455556666")["cloudnet"]) != "b" || two.feedsFor("") != nil {
		t.Error("with several accounts read, only the plan's own")
	}
}

// The advice on an unknown verdict names what settles what is outside the plan: a live read
// (-aws-region) for what the account holds, where the account was not read already; describing
// them in the configuration for a network interface the plan does not describe, or an instance
// outside it, which a live read does not settle. Server mode has only the notes its reason
// shows to go by, and those beyond them may be either.
func TestTheAdviceOnAnUnknownVerdictNamesWhatSettlesIt(t *testing.T) {
	const (
		group    = "security group sg-0a1 is opened to the internet on tcp/22, and what the plan does not describe - an instance, a load balancer - may use it"
		iface    = "aws_eip.e: the network interface eni-0123456789abcdef0 it is bound to is outside the plan, so the instance it is an address of, if any, is not known"
		live     = "ead the account as well (-aws-region)"
		describe = " live read settles neither the network interfaces nor the instances listed above: describe the interfaces with a data source read while planning, and manage the instances in the configuration"
		byHand   = "Check by hand what is listed above"
	)
	for _, c := range []struct {
		name      string
		notes     []string
		readLive  bool
		server    string // the reason alone, as server mode has it
		want, not []string
	}{
		{name: "a group", notes: []string{group}, want: []string{"R" + live}, not: []string{describe}},
		{name: "an interface", notes: []string{iface}, want: []string{"A" + describe}, not: []string{live}},
		{name: "both", notes: []string{iface, group}, want: []string{"R" + live, "; a" + describe}},
		{name: "a group, the account read", notes: []string{group}, readLive: true, want: []string{byHand}, not: []string{live, describe}},
		{name: "an interface, the account read", notes: []string{iface}, readLive: true, want: []string{"A" + describe}, not: []string{live}},
		{name: "server mode, an interface", server: "outside the plan - " + iface, want: []string{"A" + describe}, not: []string{live}},
		{name: "server mode, more than it shows", server: "outside the plan - " + iface + "; " + iface + "; " + iface + "; and 2 more",
			want: []string{"R" + live, "; a" + describe}},
	} {
		v := gateVerdict{Analysed: true, Incomplete: c.server, outside: c.notes, readLive: c.readLive}
		if c.server == "" {
			v.Incomplete = impact.IncompleteReason(nil, c.notes)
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
	for _, c := range []struct {
		name      string
		path      string
		read      bool
		want, not []string
	}{
		{"four interfaces", planOf(eips, changes), false, []string{"and 1 more", "A" + describe}, []string{live}},
		{"four interfaces, the account read", planOf(eips, changes), true, []string{"and 1 more", "A" + describe}, []string{live}},
		{"a group", planOf([]string{rule}, []string{`{"address": "aws_security_group_rule.ssh", "change": {"actions": ["create"], "after_unknown": {"id": true}}}`}),
			false, []string{"sg-0live", "R" + live}, []string{describe}},
		{"a group the account read does not hold", planOf([]string{rule}, []string{`{"address": "aws_security_group_rule.ssh", "change": {"actions": ["create"], "after_unknown": {"id": true}}}`}),
			true, []string{"sg-0live", byHand}, []string{live, describe}},
	} {
		for _, attribution := range []string{"diff", "commit"} {
			o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, attribution: attribution, account: "111122223333",
				reports: []reportSpec{{source: "terraform", path: c.path}}}
			if c.read {
				o.collectAWSFn = func(context.Context) (liveRead, error) {
					return liveRead{events: events, feeds: map[string]map[string][]byte{"111122223333": {"cloudnet": network}}}, nil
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

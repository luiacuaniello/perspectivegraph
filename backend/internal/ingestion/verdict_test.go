package ingestion_test

import (
	"context"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/dataclass"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/sso"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/supplychain"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// What a report said of an asset is taken back by the source's next one when it no longer
// holds, and not by one that does not say: an exposure, a public trust, an admin role and a
// classification used to stay for as long as the asset did.
func TestAVerdictIsTakenBackByTheNextReportThatGivesOne(t *testing.T) {
	service := func(spec string) string {
		return `{"items":[{"kind":"Service","metadata":{"name":"web"}` + spec + `}]}`
	}
	const binding = `{"kind":"ClusterRoleBinding","metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"ops"},"subjects":[{"kind":"ServiceAccount","name":"ci"}]}`
	role := func(rules string) string {
		return `{"items":[` + binding + `,{"kind":"ClusterRole","metadata":{"name":"ops"},"rules":[` + rules + `]}]}`
	}
	export := func(resource, record string) string {
		return `{"account_id":"123456789012","region":"eu-west-1","policies":[{"resource":"` + resource + `","resources":[` + record + `]}]}`
	}
	const arn = "arn:aws:iam::123456789012:role/deployer"
	trust := func(document string) string {
		return `{"RoleDetailList":[{"RoleName":"deployer","Arn":"` + arn + `"` + document + `}]}`
	}
	statement := func(principal, more string) string {
		return `,"AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"` + more + `}]}`
	}
	exposed, held := ontology.Node.InternetExposed, ontology.Node.HeldByAttacker
	jewel := func(n ontology.Node) bool { return n.Bool(ontology.PropCrownJewel) }
	is := func(prop string) func(ontology.Node) bool { return func(n ontology.Node) bool { return n.Bool(prop) } }

	for _, tc := range []struct {
		name      string
		collector ingestion.Collector
		asset     string // the node's name
		holds     func(ontology.Node) bool
		// yes says it of the asset, silent describes the asset and does not say, no takes it back.
		yes, silent, no string
	}{
		{"a Service on a load balancer", k8s.New(), "web", exposed,
			service(`,"spec":{"type":"LoadBalancer"}`), service(``), service(`,"spec":{"type":"ClusterIP"}`)},
		{"a cluster's admin role", k8s.New(), "ops", jewel,
			role(`{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}`), `{"items":[` + binding + `]}`, role(`{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}`)},
		{"what a cluster's admin role may do", k8s.New(), "ops", is("admin"),
			role(`{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}`), `{"items":[` + binding + `]}`, role(`{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}`)},
		{"a trust open to everyone", iam.New(), "deployer", exposed,
			trust(statement(`"*"`, ``)), trust(``), trust(statement(`{"Service":"ec2.amazonaws.com"}`, ``))},
		{"a role anyone holds", iam.New(), "deployer", held,
			trust(statement(`"*"`, ``)), trust(``), trust(statement(`"*"`, `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`))},
		{"what a role may do, read in full", iam.New(), "deployer", is(ontology.PropPoliciesRead),
			trust(``), "", trust(`,"AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::123456789012:policy/unread"}]`)},
		{"an instance's public address", custodian.New(), "i-1", exposed,
			export("aws.ec2", `{"InstanceId":"i-1","PublicIpAddress":"203.0.113.9","NetworkInterfaces":[{}]}`),
			export("aws.ec2", `{"InstanceId":"i-1"}`), export("aws.ec2", `{"InstanceId":"i-1","NetworkInterfaces":[{}]}`)},
		{"the public address of an instance's second interface", custodian.New(), "i-1", exposed,
			export("aws.ec2", `{"InstanceId":"i-1","NetworkInterfaces":[{},{"Association":{"PublicIp":"203.0.113.9"}}]}`),
			export("aws.ec2", `{"InstanceId":"i-1"}`), export("aws.ec2", `{"InstanceId":"i-1","NetworkInterfaces":[{},{}]}`)},
		{"a public database", custodian.New(), "orders", exposed,
			export("aws.rds", `{"DBInstanceIdentifier":"orders","PubliclyAccessible":true}`),
			export("aws.rds", `{"DBInstanceIdentifier":"orders"}`), export("aws.rds", `{"DBInstanceIdentifier":"orders","PubliclyAccessible":false}`)},
		{"an internet-facing load balancer", custodian.New(), "front", exposed,
			export("aws.app-elb", `{"LoadBalancerName":"front","Scheme":"internet-facing"}`),
			export("aws.app-elb", `{"LoadBalancerName":"front"}`), export("aws.app-elb", `{"LoadBalancerName":"front","Scheme":"internal"}`)},
		{"an account's admin role", custodian.New(), "deployer", jewel,
			export("aws.iam-role", `{"RoleName":"deployer","Arn":"`+arn+`","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess"}]}`),
			export("aws.iam-role", `{"RoleName":"deployer","Arn":"`+arn+`"}`), export("aws.iam-role", `{"RoleName":"deployer","Arn":"`+arn+`","AttachedManagedPolicies":[]}`)},
		{"a sign-in page on the internet", sso.New(), "okta (SSO)", exposed,
			`{"provider":"okta"}`, "", `{"provider":"okta","internet_login":false}`},
		{"a classifier's finding", dataclass.New(), "exports", jewel,
			`{"source":"macie","records":[{"asset":"exports","kind":"pii"}]}`, "", `{"source":"macie","records":[{"asset":"exports","kind":"public"}]}`},
		{"a build level", supplychain.New(), "app:1", func(n ontology.Node) bool { return n.Properties[ontology.PropSLSALevel] == 3 },
			`{"image":"app:1","slsa_level":3}`, `{"image":"app:1"}`, `{"image":"app:1","slsa_level":0}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, store := context.Background(), memory.New()
			norm := normalizerFor(t, ctx, store)
			after := func(report string) bool {
				t.Helper()
				if report != "" {
					events, err := tc.collector.Parse(strings.NewReader(report), ingestion.Options{})
					if err != nil {
						t.Fatal(err)
					}
					for _, ev := range events {
						if err := norm.Handle(ctx, ev); err != nil {
							t.Fatal(err)
						}
					}
				}
				snap, err := store.Snapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, n := range snap.Nodes {
					if n.Name == tc.asset {
						return tc.holds(n)
					}
				}
				t.Fatalf("no %s in %v", tc.asset, snap.Nodes)
				return false
			}
			if !after(tc.yes) {
				t.Fatal("the first report does not say it")
			}
			if !after(tc.silent) {
				t.Error("a report that does not say took it back")
			}
			if after(tc.no) {
				t.Error("it still holds after a report that says it does not")
			}
			if !after(tc.yes) {
				t.Error("it cannot be said again")
			}
		})
	}
}

// Whether a user's credentials count as leaked is a setting, and holds from the next report.
func TestSeedingIAMUsersIsTakenBackToo(t *testing.T) {
	ctx, store := context.Background(), memory.New()
	norm := normalizerFor(t, ctx, store)
	defer iam.SetSeedIAMUsers(false)
	for _, seeded := range []bool{true, false} {
		iam.SetSeedIAMUsers(seeded)
		events, err := iam.New().Parse(strings.NewReader(`{"UserDetailList":[{"UserName":"ci","Arn":"arn:aws:iam::123456789012:user/ci"}]}`), ingestion.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if err := norm.Handle(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n := snap.NodeByID()[ontology.NewID(ontology.LabelUser, "arn:aws:iam::123456789012:user/ci")]; n.IsSeed() != seeded {
			t.Errorf("with SEED_IAM_USERS=%v the user is a starting point: %v", seeded, n.IsSeed())
		}
	}
}

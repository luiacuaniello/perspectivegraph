package aws

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigwtypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	apigwv2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apigwv2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// What the merge gate reads of the feeds besides what the collectors do, and what a feed
// that could not be read whole says of itself.

// gateEC2 is an account with a subnet associated with nothing of its own, and an instance
// with a second private address, on which a task runs that has an interface of its own.
type gateEC2 struct{ fakeEC2 }

func (gateEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{{
		InstanceId: aws.String("i-two"), SubnetId: aws.String("subnet-bare"), PrivateIpAddress: aws.String("10.0.0.10"),
		SecurityGroups: []ec2types.GroupIdentifier{{GroupId: aws.String("sg-db")}},
		NetworkInterfaces: []ec2types.InstanceNetworkInterface{{PrivateIpAddresses: []ec2types.InstancePrivateIpAddress{
			{PrivateIpAddress: aws.String("10.0.0.10")}, {PrivateIpAddress: aws.String("10.0.0.11")}}},
			{Description: aws.String("arn:aws:ecs:eu-west-1:123456789012:attachment/1a2b"), PrivateIpAddresses: []ec2types.InstancePrivateIpAddress{{PrivateIpAddress: aws.String("10.0.0.12")}}}},
	}}}}}, nil
}

func (gateEC2) DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return &ec2.DescribeRouteTablesOutput{RouteTables: []ec2types.RouteTable{
		{RouteTableId: aws.String("rt-main"), VpcId: aws.String("vpc-1"), Associations: []ec2types.RouteTableAssociation{{Main: aws.Bool(true)}}},
		{RouteTableId: aws.String("rt-own"), VpcId: aws.String("vpc-1"), Associations: []ec2types.RouteTableAssociation{{SubnetId: aws.String("subnet-pub")}}},
	}}, nil
}

func (gateEC2) DescribeNetworkAcls(context.Context, *ec2.DescribeNetworkAclsInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	return &ec2.DescribeNetworkAclsOutput{NetworkAcls: []ec2types.NetworkAcl{
		{NetworkAclId: aws.String("acl-default"), VpcId: aws.String("vpc-1"), IsDefault: aws.Bool(true),
			Associations: []ec2types.NetworkAclAssociation{{SubnetId: aws.String("subnet-bare")}}},
		{NetworkAclId: aws.String("acl-own"), VpcId: aws.String("vpc-1"), Associations: []ec2types.NetworkAclAssociation{{SubnetId: aws.String("subnet-pub")}}},
	}}, nil
}

func (gateEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{
		{SubnetId: aws.String("subnet-bare"), VpcId: aws.String("vpc-1")}, {SubnetId: aws.String("subnet-pub"), VpcId: aws.String("vpc-1")}}}, nil
}

// idleELB is fakeELB with a target group no load balancer forwards to, that has a target.
type idleELB struct{ fakeELB }

func (e idleELB) DescribeTargetGroups(ctx context.Context, in *elb.DescribeTargetGroupsInput, opts ...func(*elb.Options)) (*elb.DescribeTargetGroupsOutput, error) {
	out, err := e.fakeELB.DescribeTargetGroups(ctx, in, opts...)
	out.TargetGroups = append(out.TargetGroups, elbtypes.TargetGroup{TargetGroupArn: aws.String(tgArn + "idle/1"), TargetType: elbtypes.TargetTypeEnumInstance,
		Protocol: elbtypes.ProtocolEnumHttp, Port: aws.Int32(8080)})
	return out, err
}

func (e idleELB) DescribeTargetHealth(ctx context.Context, in *elb.DescribeTargetHealthInput, opts ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error) {
	if aws.ToString(in.TargetGroupArn) == tgArn+"idle/1" {
		return &elb.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbtypes.TargetHealthDescription{{Target: &elbtypes.TargetDescription{Id: aws.String("i-two")}}}}, nil
	}
	return e.fakeELB.DescribeTargetHealth(ctx, in, opts...)
}

// The network feed says what a plan can leave a subnet to - the main route table and the
// default network ACL of its VPC - and point a load balancer at: a target group none uses
// yet, an instance by an address that is not its first.
func TestSDKSaysWhatAPlanMayLeaveOrPointTo(t *testing.T) {
	raw, err := (&sdkTransport{ec2: gateEC2{}, iam: fakeIAM{}, elb: idleELB{}}).Fetch(context.Background(), FeedNetwork)
	if err != nil {
		t.Fatal(err)
	}
	var b networkBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if want := []vpcJSON{{VpcID: "vpc-1", MainRouteTableID: "rt-main", DefaultNetworkACLID: "acl-default"}}; !slices.Equal(b.VPCs, want) {
		t.Errorf("VPCs = %+v, want %+v", b.VPCs, want)
	}
	if want := []subnetJSON{{SubnetID: "subnet-bare", RouteTableID: "rt-main", NetworkACLID: "acl-default", VpcID: "vpc-1", OnMainTable: true},
		{SubnetID: "subnet-pub", RouteTableID: "rt-own", NetworkACLID: "acl-own", VpcID: "vpc-1"}}; !slices.Equal(b.Subnets, want) {
		t.Errorf("subnets = %+v, want %+v", b.Subnets, want)
	}
	if len(b.Instances) != 1 || len(b.Instances[0].NetworkInterfaces) != 1 ||
		!slices.Equal(b.Instances[0].NetworkInterfaces[0].PrivateIPAddresses, []niPrivateIPJSON{{PrivateIPAddress: "10.0.0.11"}}) {
		t.Errorf("instances = %+v, want i-two with its second private address", b.Instances)
	}
	var idle []string
	for _, g := range b.TargetGroups {
		for _, target := range g.Targets {
			idle = append(idle, g.TargetGroupArn+" "+target.ID)
		}
	}
	if want := []string{tgArn + "idle/1 i-two"}; !slices.Equal(idle, want) {
		t.Errorf("target groups no load balancer uses = %v, want %v", idle, want)
	}
}

// errRefused is what a client answers to a read the role does not allow.
var errRefused = errors.New("AccessDenied")

type noProfiles struct{ fakeIAM }

func (noProfiles) ListInstanceProfiles(context.Context, *iam.ListInstanceProfilesInput, ...func(*iam.Options)) (*iam.ListInstanceProfilesOutput, error) {
	return nil, errRefused
}

type noClusters struct{ fakeECS }

func (noClusters) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return nil, errRefused
}

type noBalancers struct{ fakeELB }

func (noBalancers) DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return nil, errRefused
}

type noTags struct{ fakeLambda }

func (noTags) ListTags(context.Context, *lambda.ListTagsInput, ...func(*lambda.Options)) (*lambda.ListTagsOutput, error) {
	return nil, errRefused
}

// goneTags is an account whose functions are deleted between their listing and the read of
// their tags.
type goneTags struct{ fakeLambda }

func (goneTags) ListTags(context.Context, *lambda.ListTagsInput, ...func(*lambda.Options)) (*lambda.ListTagsOutput, error) {
	return nil, &lambdatypes.ResourceNotFoundException{}
}

// failed is what a client answers when something other than the role's permissions is why.
type failed struct {
	error
	code string
}

func (f failed) ErrorCode() string { return f.code }
func (f failed) Unwrap() error     { return f.error }

type failingPods struct {
	fakeEKS
	code string
}

func (f failingPods) ListPodIdentityAssociations(context.Context, *eks.ListPodIdentityAssociationsInput, ...func(*eks.Options)) (*eks.ListPodIdentityAssociationsOutput, error) {
	return nil, failed{errRefused, f.code}
}

type noPods struct{ fakeEKS }

func (noPods) ListPodIdentityAssociations(context.Context, *eks.ListPodIdentityAssociationsInput, ...func(*eks.Options)) (*eks.ListPodIdentityAssociationsOutput, error) {
	return nil, errRefused
}

// A read the role does not allow costs what it would have said, and the pull says so: what
// it did read is used, and none of it is a whole snapshot, to retract the rest by. It names
// the scope it is a part of, for the next one read in full to take its place.
func TestAFeedReadInPartSaysSoAndRetractsNothing(t *testing.T) {
	whole := func() *sdkTransport {
		return &sdkTransport{ec2: fakeEC2{}, iam: fakeIAM{}, ecs: fakeECS{}, elb: fakeELB{}, lambda: fakeLambda{}, eks: fakeEKS{}, sts: fakeSTS{account: "123456789012"}, region: "eu-west-1"}
	}
	scopes := map[string]string{"cloudnet": "aws:123456789012/eu-west-1", "iam": "aws:123456789012",
		"eks": "aws:123456789012/eu-west-1/eks", "lambda": "aws:123456789012/eu-west-1/lambda"}
	for _, c := range []struct {
		name, source, says string
		refuse             func(*sdkTransport)
	}{
		{"nothing refused", "", "", func(*sdkTransport) {}},
		{"instance profiles", "cloudnet", "instance profiles not read", func(s *sdkTransport) { s.iam = noProfiles{} }},
		{"ECS services", "cloudnet", "ECS services not read", func(s *sdkTransport) { s.ecs = noClusters{} }},
		{"load balancers", "cloudnet", "load balancers not read", func(s *sdkTransport) { s.elb = noBalancers{} }},
		{"a function's tags", "lambda", "tags of open not read", func(s *sdkTransport) { s.lambda = noTags{} }},
		{"the tags of a function that is gone", "", "", func(s *sdkTransport) { s.lambda = goneTags{} }},
		{"Pod Identity associations", "eks", "pod identity associations of eks cluster prod-eu", func(s *sdkTransport) { s.eks = noPods{} }},
		{"Pod Identity associations the service fails to give", "eks", "pod identity associations of eks cluster prod-eu", func(s *sdkTransport) { s.eks = failingPods{code: "ServerException"} }},
		{"Pod Identity associations STS gives no session to read", "eks", "pod identity associations of eks cluster prod-eu", func(s *sdkTransport) { s.eks = failingPods{code: "AccessDenied"} }},
		// SecurityAudit has these only since November 2026: the log says it, and the pull goes on.
		{"Pod Identity associations the role may not read", "eks", "", func(s *sdkTransport) { s.eks = fakeEKS{denyPodIdentity: true} }},
	} {
		tr := whole()
		c.refuse(tr)
		events, err := New(tr).Collect(context.Background())
		if (err != nil) != (c.says != "") || err != nil && (!strings.Contains(err.Error(), c.says) || !errors.Is(err, errRefused)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.says)
		}
		read := map[string]bool{} // by source, whether it is a whole snapshot
		var instance bool
		for _, ev := range events {
			read[ev.Source] = ev.Snapshot != nil
			if ev.Snapshot != nil && (ev.Snapshot.Scope != scopes[ev.Source] || ev.PartialOf != "") || ev.Snapshot == nil && ev.PartialOf != scopes[ev.Source] {
				t.Errorf("%s: the %s feed is %+v and a part of %q, want one of them for %q", c.name, ev.Source, ev.Snapshot, ev.PartialOf, scopes[ev.Source])
			}
			for _, n := range ev.Nodes {
				instance = instance || n.Label == ontology.LabelVirtualMachine && n.Name == "web-tier"
			}
		}
		if !instance {
			t.Errorf("%s: what was read is lost", c.name)
		}
		for source, snapshot := range read {
			if snapshot != (source != c.source) {
				t.Errorf("%s: the %s feed is a whole snapshot: %v", c.name, source, snapshot)
			}
		}
		if _, ok := read[c.source]; c.source != "" && !ok {
			t.Errorf("%s: no events of the %s feed among %v", c.name, c.source, read)
		}
	}
}

// These have nothing in the Region.
type (
	noFunctions   struct{ fakeLambda }
	noEKSClusters struct{ fakeEKS }
	noRestAPIs    struct{ fakeAPIGW }
	noHTTPAPIs    struct{ fakeAPIGWv2 }
)

func (noFunctions) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return &lambda.ListFunctionsOutput{}, nil
}

func (noEKSClusters) ListClusters(context.Context, *eks.ListClustersInput, ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	return &eks.ListClustersOutput{}, nil
}

func (noRestAPIs) GetRestApis(context.Context, *apigw.GetRestApisInput, ...func(*apigw.Options)) (*apigw.GetRestApisOutput, error) {
	return &apigw.GetRestApisOutput{}, nil
}

func (noHTTPAPIs) GetApis(context.Context, *apigwv2.GetApisInput, ...func(*apigwv2.Options)) (*apigwv2.GetApisOutput, error) {
	return &apigwv2.GetApisOutput{}, nil
}

// A list that was read and holds nothing is a complete answer. The last function, cluster or
// API of a Region leaves the graph with the pass that finds it gone, as any other does.
func TestTheLastOfAKindIsRetracted(t *testing.T) {
	ctx, store := context.Background(), memory.New()
	taken := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	pass := func(at time.Time, tr *sdkTransport) (left []string) {
		t.Helper()
		tr.sts, tr.region = fakeSTS{account: "123456789012"}, "eu-west-1"
		events, err := New(tr).Collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.Snapshot == nil {
				t.Fatalf("the %s feed is no complete snapshot", ev.Source)
			}
			ev.Snapshot.Taken = at
			if err := graph.ApplyEvent(ctx, store, ev); err != nil {
				t.Fatal(err)
			}
		}
		for _, ev := range events {
			if _, err := store.Sweep(ctx, ev.Source, ev.Snapshot.Scope, at); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range snap.Nodes {
			left = append(left, n.Name)
		}
		return left
	}
	if had := pass(taken, &sdkTransport{ec2: fakeEC2{}, iam: fakeIAM{}, lambda: fakeLambda{}, eks: fakeEKS{}, apigw: fakeAPIGW{}, apigwV2: fakeAPIGWv2{}}); !slices.Contains(had, "open") ||
		!slices.Contains(had, "prod/payments") || !slices.Contains(had, "shop") {
		t.Fatalf("the first pass left %q, want a function, a service account and an API among them", had)
	}
	left := pass(taken.Add(15*time.Minute), &sdkTransport{ec2: fakeEC2{}, iam: fakeIAM{}, lambda: noFunctions{}, eks: noEKSClusters{}, apigw: noRestAPIs{}, apigwV2: noHTTPAPIs{}})
	for _, name := range []string{"open", "iam-only", "prod/payments", "orders", "shop"} {
		if slices.Contains(left, name) {
			t.Errorf("%s is still in the graph after a pass that found no such thing in the account", name)
		}
	}
	if !slices.Contains(left, "web-tier") {
		t.Errorf("the pass left %q, want the instance still there", left)
	}
}

// splitEKS has two clusters, and refuses the access entries of the first.
type splitEKS struct{ fakeEKS }

func (splitEKS) ListClusters(context.Context, *eks.ListClustersInput, ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	return &eks.ListClustersOutput{Clusters: []string{"legacy", "prod-eu"}}, nil
}

func (e splitEKS) ListAccessEntries(ctx context.Context, in *eks.ListAccessEntriesInput, opts ...func(*eks.Options)) (*eks.ListAccessEntriesOutput, error) {
	if aws.ToString(in.ClusterName) == "legacy" {
		return nil, errRefused
	}
	return e.fakeEKS.ListAccessEntries(ctx, in, opts...)
}

// A cluster whose access entries do not come costs its own, not the other clusters'.
func TestOneClusterDoesNotCostTheOthers(t *testing.T) {
	raw, err := (&sdkTransport{eks: splitEKS{}}).Fetch(context.Background(), FeedEKS)
	if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "access entries of eks cluster legacy") {
		t.Errorf("err = %v, want the access entries of legacy refused", err)
	}
	for _, principal := range []string{"role/ci-deployer", "role/viewer"} {
		if !strings.Contains(string(raw), principal) {
			t.Errorf("%s of prod-eu is lost: %s", principal, raw)
		}
	}
}

// namedEC2 says which VPC everything is in, and the default group of each.
type namedEC2 struct{ gateEC2 }

func (namedEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	group := func(id, name, vpc string) ec2types.SecurityGroup {
		return ec2types.SecurityGroup{GroupId: aws.String(id), GroupName: aws.String(name), VpcId: aws.String(vpc)}
	}
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{
		group("sg-other", "default", "vpc-2"), group("sg-default", "default", "vpc-1"), group("sg-web", "web", "vpc-1")}}, nil
}

func (namedEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	nic := func(vpc, ip string) ec2types.InstanceNetworkInterface {
		return ec2types.InstanceNetworkInterface{VpcId: aws.String(vpc), PrivateIpAddresses: []ec2types.InstancePrivateIpAddress{{PrivateIpAddress: aws.String(ip)}}}
	}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{{
		InstanceId: aws.String("i-two"), VpcId: aws.String("vpc-1"), SubnetId: aws.String("subnet-bare"), PrivateIpAddress: aws.String("10.0.0.10"),
		NetworkInterfaces: []ec2types.InstanceNetworkInterface{nic("vpc-1", "10.0.0.11"), nic("vpc-2", "10.1.0.11"),
			{VpcId: aws.String("vpc-2"), Ipv6Addresses: []ec2types.InstanceIpv6Address{{Ipv6Address: aws.String("2001:db8::11")}}}}}}}}}, nil
}

func (namedEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: aws.String("subnet-bare"), VpcId: aws.String("vpc-1"), CidrBlock: aws.String("10.0.0.0/24")}}}, nil
}

// anyECS has a service of each network mode: in awsvpc mode one that names no group, one
// that names its own and one in a subnet that is not listed, and, with no network of their
// own, one behind a load balancer, one in Cloud Map, twice, and one nothing leads to.
type anyECS struct{ fakeECS }

const (
	inCloudMap = "arn:aws:servicediscovery:eu-west-1:123456789012:service/srv-1"
	inAnother  = "arn:aws:servicediscovery:eu-west-1:123456789012:service/srv-2"
)

func (anyECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	service := func(name string) ecstypes.Service {
		return ecstypes.Service{ServiceArn: aws.String("arn:aws:ecs:eu-west-1:123456789012:service/prod/" + name), ServiceName: aws.String(name),
			TaskDefinition: aws.String("arn:aws:ecs:eu-west-1:123456789012:task-definition/app:1")}
	}
	in := func(subnet string, groups ...string) *ecstypes.NetworkConfiguration {
		return &ecstypes.NetworkConfiguration{AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{Subnets: []string{subnet}, SecurityGroups: groups}}
	}
	plain, grouped, astray := service("plain"), service("grouped"), service("astray")
	plain.NetworkConfiguration, grouped.NetworkConfiguration, astray.NetworkConfiguration = in("subnet-bare"), in("subnet-bare", "sg-web"), in("subnet-gone")
	behind, discovered, alone := service("behind"), service("discovered"), service("alone")
	behind.LoadBalancers = []ecstypes.LoadBalancer{{TargetGroupArn: aws.String(tgArn + "workers/1")}}
	discovered.ServiceRegistries = []ecstypes.ServiceRegistry{{RegistryArn: aws.String(inCloudMap)}, {RegistryArn: aws.String(inAnother)}}
	return &ecs.DescribeServicesOutput{Services: []ecstypes.Service{plain, grouped, astray, behind, discovered, alone}}, nil
}

// The network feed says which VPC a thing is in, where two can hand out the same address,
// the group a service that names none is in, and the services with no network of their own
// that a load balancer or Cloud Map leads to.
func TestSDKTellsVPCsApartAndReadsServicesOfEveryMode(t *testing.T) {
	raw, err := (&sdkTransport{ec2: namedEC2{}, iam: fakeIAM{}, elb: fakeELB{}, ecs: anyECS{}}).Fetch(context.Background(), FeedNetwork)
	if err != nil {
		t.Fatal(err)
	}
	var b networkBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Subnets) != 1 || b.Subnets[0].VpcID != "vpc-1" || b.Subnets[0].CidrBlock != "10.0.0.0/24" {
		t.Errorf("subnets = %+v, want subnet-bare in vpc-1 with its addresses", b.Subnets)
	}
	if len(b.Instances) != 1 || b.Instances[0].VpcID != "vpc-1" {
		t.Fatalf("instances = %+v, want i-two in vpc-1", b.Instances)
	}
	var vpcs []string
	for _, ni := range b.Instances[0].NetworkInterfaces {
		vpcs = append(vpcs, ni.VpcID)
	}
	if want := []string{"", "vpc-2", "vpc-2"}; !slices.Equal(vpcs, want) {
		t.Errorf("the VPCs of its interfaces = %q, want %q: said where it is another", vpcs, want)
	}
	services := map[string]ecsServiceJSON{}
	for _, s := range b.ECSServices {
		services[s.ServiceName] = s
	}
	for name, want := range map[string][]string{"plain": {"sg-default"}, "grouped": {"sg-web"}, "astray": nil} {
		if got := services[name].SecurityGroups; !slices.Equal(got, want) {
			t.Errorf("service %s is in %q, want %q: the groups it names, and the default one of its VPC where it names none", name, got, want)
		}
	}
	if s := services["behind"]; !slices.Equal(s.TargetGroups, []string{tgArn + "workers/1"}) || s.TaskRoleArn == "" || len(s.SecurityGroups)+len(s.Subnets) != 0 {
		t.Errorf("behind = %+v, want its target group and its role, and no network", s)
	}
	if s := services["discovered"]; !slices.Equal(s.Registries, []string{inCloudMap, inAnother}) || s.TaskRoleArn == "" {
		t.Errorf("discovered = %+v, want its Cloud Map services and its role", s)
	}
	if s, read := services["alone"]; read {
		t.Errorf("a service nothing leads to is read: %+v", s)
	}
}

// variedAPIGW is fakeAPIGW with a function named by a variable of the stage.
type variedAPIGW struct{ fakeAPIGW }

func (variedAPIGW) GetResources(context.Context, *apigw.GetResourcesInput, ...func(*apigw.Options)) (*apigw.GetResourcesOutput, error) {
	return &apigw.GetResourcesOutput{Items: []apigwtypes.Resource{{Path: aws.String("/"), ResourceMethods: map[string]apigwtypes.Method{
		"GET": {AuthorizationType: aws.String("NONE"), MethodIntegration: &apigwtypes.Integration{Type: apigwtypes.IntegrationTypeAwsProxy,
			Uri: aws.String("arn:aws:apigateway:eu-west-1:lambda:path/2015-03-31/functions/" + fnArn + "${stageVariables.fn}/invocations")}}}}}}, nil
}

func (variedAPIGW) GetStages(context.Context, *apigw.GetStagesInput, ...func(*apigw.Options)) (*apigw.GetStagesOutput, error) {
	return &apigw.GetStagesOutput{Item: []apigwtypes.Stage{
		{StageName: aws.String("prod"), Variables: map[string]string{"fn": "orders", "db_password": "hunter2"}},
		{StageName: aws.String("dev"), Variables: map[string]string{"db_password": "hunter2"}}}}, nil
}

// variedAPIGWv2 is an HTTP API that calls a function named by a variable and a service of
// Cloud Map, with a stage that serves a change at once and one that does not.
type variedAPIGWv2 struct{ fakeAPIGWv2 }

func (variedAPIGWv2) GetIntegrations(context.Context, *apigwv2.GetIntegrationsInput, ...func(*apigwv2.Options)) (*apigwv2.GetIntegrationsOutput, error) {
	return &apigwv2.GetIntegrationsOutput{Items: []apigwv2types.Integration{
		{IntegrationId: aws.String("i1"), IntegrationType: apigwv2types.IntegrationTypeAwsProxy, IntegrationUri: aws.String(fnArn + "${stageVariables.fn}")},
		{IntegrationId: aws.String("i2"), IntegrationType: apigwv2types.IntegrationTypeHttpProxy, ConnectionType: apigwv2types.ConnectionTypeVpcLink, IntegrationUri: aws.String(inCloudMap + "?stage=prod")},
	}}, nil
}

func (variedAPIGWv2) GetStages(context.Context, *apigwv2.GetStagesInput, ...func(*apigwv2.Options)) (*apigwv2.GetStagesOutput, error) {
	return &apigwv2.GetStagesOutput{Items: []apigwv2types.Stage{
		{StageName: aws.String("$default"), AutoDeploy: aws.Bool(true), StageVariables: map[string]string{"fn": "items", "token": "hunter2"}},
		{StageName: aws.String("held"), AutoDeploy: aws.Bool(false)}}}, nil
}

// The API feed says which function a stage's variables name, and of the variables no more
// than that; which stages serve a change at once; and which ECS services a private
// integration's Cloud Map service leads to - or that they could not be read.
func TestSDKSaysWhatTheStagesOfAnAPIServe(t *testing.T) {
	read := func(services ecsAPI) (apiGatewayBundle, string, error) {
		raw, err := (&sdkTransport{apigw: variedAPIGW{}, apigwV2: variedAPIGWv2{}, ecs: services, region: "eu-west-1"}).Fetch(context.Background(), FeedAPIGateway)
		var b apiGatewayBundle
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		return b, string(raw), err
	}
	b, raw, err := read(anyECS{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (stageVariables{"prod": {"fn": "orders"}}); !reflect.DeepEqual(b.RestAPIs[0].StageVariables, want) {
		t.Errorf("REST API's variables = %v, want %v", b.RestAPIs[0].StageVariables, want)
	}
	if want := (stageVariables{"$default": {"fn": "items"}}); !reflect.DeepEqual(b.HTTPAPIs[0].StageVariables, want) {
		t.Errorf("HTTP API's variables = %v, want %v", b.HTTPAPIs[0].StageVariables, want)
	}
	if strings.Contains(raw, "hunter2") {
		t.Error("a variable no integration names is in the feed")
	}
	if got := b.HTTPAPIs[0].AutoDeploy; !slices.Equal(got, []string{"$default"}) {
		t.Errorf("stages that serve a change at once = %q", got)
	}
	if want := map[string][]string{inCloudMap: {"arn:aws:ecs:eu-west-1:123456789012:service/prod/discovered"}}; !reflect.DeepEqual(b.Registered, want) {
		t.Errorf("registered = %v, want %v", b.Registered, want)
	}

	// An API that calls no service of Cloud Map needs none of ECS, which the role may not read.
	if _, err := (&sdkTransport{apigwV2: fakeAPIGWv2{}, ecs: noClusters{}, region: "eu-west-1"}).Fetch(context.Background(), FeedAPIGateway); err != nil {
		t.Errorf("an API with nothing in Cloud Map: err = %v", err)
	}

	b, _, err = read(noClusters{})
	if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "the ECS services private integrations lead to not read") {
		t.Errorf("err = %v, want the ECS services not read", err)
	}
	if len(b.RestAPIs) != 1 || len(b.HTTPAPIs) != 1 || len(b.Registered) != 0 {
		t.Errorf("what was read is lost with what was not: %+v", b)
	}
}

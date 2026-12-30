package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// fakeLambda has four functions: one with an open URL and the policy that opens it, one
// whose URL asks for IAM credentials, one with a URL without auth but no policy at all, and
// one whose URL was created in 2026 with the URL grant alone, which Lambda refuses.
type fakeLambda struct{}

const fnArn = "arn:aws:lambda:eu-west-1:123456789012:function:"

func (fakeLambda) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	fn := func(name string) lambdatypes.FunctionConfiguration {
		return lambdatypes.FunctionConfiguration{FunctionName: aws.String(name), FunctionArn: aws.String(fnArn + name),
			Role: aws.String("arn:aws:iam::123456789012:role/" + name + "-exec")}
	}
	return &lambda.ListFunctionsOutput{Functions: []lambdatypes.FunctionConfiguration{fn("open"), fn("iam-only"), fn("no-policy"), fn("new-url-only")}}, nil
}

func (fakeLambda) GetFunctionUrlConfig(_ context.Context, in *lambda.GetFunctionUrlConfigInput, _ ...func(*lambda.Options)) (*lambda.GetFunctionUrlConfigOutput, error) {
	auth := lambdatypes.FunctionUrlAuthTypeNone
	if aws.ToString(in.FunctionName) == fnArn+"iam-only" {
		auth = lambdatypes.FunctionUrlAuthTypeAwsIam
	}
	created := "2024-03-01T09:00:00.000+0000"
	if aws.ToString(in.FunctionName) == fnArn+"new-url-only" {
		created = "2026-10-02T15:04:05.000+0000"
	}
	return &lambda.GetFunctionUrlConfigOutput{AuthType: auth, FunctionUrl: aws.String("https://x.lambda-url.eu-west-1.on.aws/"),
		CreationTime: aws.String(created)}, nil
}

func (fakeLambda) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	if aws.ToString(in.FunctionName) == fnArn+"no-policy" {
		return nil, &lambdatypes.ResourceNotFoundException{Message: aws.String("no policy")}
	}
	return &lambda.GetPolicyOutput{Policy: aws.String(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}]}`)}, nil
}

func (fakeLambda) ListTags(context.Context, *lambda.ListTagsInput, ...func(*lambda.Options)) (*lambda.ListTagsOutput, error) {
	return &lambda.ListTagsOutput{}, nil
}

// fakeECS has one cluster with two awsvpc services on fakeEC2's open web group and public
// subnet: one assigns a public address, one does not.
type fakeECS struct{}

func (fakeECS) ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return &ecs.ListClustersOutput{ClusterArns: []string{"arn:aws:ecs:eu-west-1:123456789012:cluster/prod"}}, nil
}

func (fakeECS) ListServices(context.Context, *ecs.ListServicesInput, ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	return &ecs.ListServicesOutput{ServiceArns: []string{
		"arn:aws:ecs:eu-west-1:123456789012:service/prod/api", "arn:aws:ecs:eu-west-1:123456789012:service/prod/worker"}}, nil
}

func (fakeECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	svc := func(name string, public ecstypes.AssignPublicIp) ecstypes.Service {
		return ecstypes.Service{ServiceArn: aws.String("arn:aws:ecs:eu-west-1:123456789012:service/prod/" + name),
			// Both register in the workers target group, which fakeELB's load balancer uses.
			LoadBalancers: []ecstypes.LoadBalancer{{TargetGroupArn: aws.String(tgArn + "workers/1")}},
			ServiceName:   aws.String(name), TaskDefinition: aws.String("arn:aws:ecs:eu-west-1:123456789012:task-definition/app:1"),
			NetworkConfiguration: &ecstypes.NetworkConfiguration{AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
				AssignPublicIp: public, SecurityGroups: []string{"sg-web"}, Subnets: []string{"subnet-pub"}}}}
	}
	return &ecs.DescribeServicesOutput{Services: []ecstypes.Service{
		svc("api", ecstypes.AssignPublicIpEnabled), svc("worker", ecstypes.AssignPublicIpDisabled)}}, nil
}

func (fakeECS) DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	return &ecs.DescribeTaskDefinitionOutput{TaskDefinition: &ecstypes.TaskDefinition{
		TaskRoleArn: aws.String("arn:aws:iam::123456789012:role/app-task")}}, nil
}

// The connector reads Lambda functions and ECS services: a function is open only when its
// URL needs no auth AND its policy lets anyone in; a service is exposed by the same rules
// as an instance; both hold their roles.
func TestSDKReadsLambdaAndECS(t *testing.T) {
	events, err := New(&sdkTransport{ec2: fakeEC2{}, iam: fakeIAM{}, lambda: fakeLambda{}, ecs: fakeECS{}}).Collect(context.Background())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	byName := map[string]ontology.Node{}
	roleOf := map[string]string{}
	byID := map[string]ontology.Node{}
	for _, ev := range events {
		for _, n := range ev.Nodes {
			byName[n.Name] = n
			byID[n.ID] = n
		}
	}
	for _, ev := range events {
		for _, e := range ev.Edges {
			if e.Type == ontology.EdgeAssumes {
				roleOf[byID[e.From].Name] = byID[e.To].Name
			}
		}
	}
	for name, want := range map[string]bool{"open": true, "iam-only": false, "no-policy": false, "new-url-only": false, "api": true, "worker": false} {
		if got := byName[name].InternetExposed(); got != want {
			t.Errorf("%s exposed = %v, want %v (%v)", name, got, want, byName[name].Properties["exposure"])
		}
	}
	if byName["open"].Label != ontology.LabelFunction {
		t.Errorf("a Lambda function is a Function, got %s", byName["open"].Label)
	}
	for workload, role := range map[string]string{"open": "open-exec", "api": "app-task"} {
		if roleOf[workload] != role {
			t.Errorf("%s assumes %q, want %s", workload, roleOf[workload], role)
		}
	}
}

// busyLambda has forty functions, over two pages. It gives no URL before answer is closed, and
// that of the function whose policy it refuses before refusal is.
type busyLambda struct {
	fakeLambda
	asked           atomic.Int32
	refusal, answer chan struct{}
	refuse          string // the function whose policy is refused
}

func (*busyLambda) ListFunctions(_ context.Context, in *lambda.ListFunctionsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	out, from := &lambda.ListFunctionsOutput{NextMarker: aws.String("2")}, 0
	if in.Marker != nil {
		out.NextMarker, from = nil, 20
	}
	for i := range 20 {
		name := fmt.Sprintf("f%02d", from+i)
		out.Functions = append(out.Functions, lambdatypes.FunctionConfiguration{FunctionName: aws.String(name), FunctionArn: aws.String(fnArn + name)})
	}
	return out, nil
}

func (b *busyLambda) GetFunctionUrlConfig(_ context.Context, in *lambda.GetFunctionUrlConfigInput, _ ...func(*lambda.Options)) (*lambda.GetFunctionUrlConfigOutput, error) {
	b.asked.Add(1)
	if aws.ToString(in.FunctionName) == fnArn+b.refuse {
		<-b.refusal
	} else {
		<-b.answer
	}
	return &lambda.GetFunctionUrlConfigOutput{AuthType: lambdatypes.FunctionUrlAuthTypeNone, FunctionUrl: aws.String("https://" + aws.ToString(in.FunctionName))}, nil
}

func (b *busyLambda) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	if b.refuse != "" && aws.ToString(in.FunctionName) == fnArn+b.refuse {
		return nil, errRefused
	}
	return nil, &lambdatypes.ResourceNotFoundException{}
}

// Functions are read a few at a time, each with what is its own, and one that cannot be read
// ends the read.
func TestFunctionsAreReadAFewAtATime(t *testing.T) {
	read := func(b *busyLambda) (raw []byte, err error) {
		synctest.Test(t, func(t *testing.T) {
			b.refusal, b.answer = make(chan struct{}), make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				raw, err = (&sdkTransport{lambda: b}).Fetch(t.Context(), FeedLambda)
			}()
			synctest.Wait() // for the calls that are made at once
			if n := b.asked.Load(); n != functionsAtOnce {
				t.Errorf("%d functions are read at the same time, want %d", n, functionsAtOnce)
			}
			close(b.refusal)
			synctest.Wait() // for what comes after the one that is refused
			close(b.answer)
			<-done
		})
		return raw, err
	}
	raw, err := read(&busyLambda{})
	if err != nil {
		t.Fatal(err)
	}
	var got lambdaBundle
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Functions) != 40 {
		t.Fatalf("%d functions, want 40", len(got.Functions))
	}
	for i, f := range got.Functions {
		if name := fmt.Sprintf("f%02d", i); f.FunctionName != name || f.URL == nil || f.URL.FunctionURL != "https://"+fnArn+name {
			t.Errorf("function %d is %+v, want %s with its own URL", i, f, name)
		}
	}

	b := &busyLambda{refuse: "f00"}
	raw, err = read(b)
	if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "policy of f00") || raw != nil {
		t.Errorf("a function whose policy is refused: %d bytes, err = %v", len(raw), err)
	}
	if n := b.asked.Load(); n != functionsAtOnce {
		t.Errorf("%d functions were read, want %d: none after the one that failed", n, functionsAtOnce)
	}
}

// Lambda refuses the calls above its rate. The client that reads several functions at once
// slows down when it does, and tries again more often than the others.
func TestTheLambdaClientKeepsToTheRate(t *testing.T) {
	signInWith(t, map[string]string{"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret"})
	tr, err := newSDK(context.Background(), Config{Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	fn, vm := tr.(*sdkTransport).lambda.(*lambda.Client).Options(), tr.(*sdkTransport).ec2.(*ec2.Client).Options()
	if fn.RetryMode != aws.RetryModeAdaptive || fn.Retryer.MaxAttempts() < 10 {
		t.Errorf("the Lambda client retries in mode %q, %d times", fn.RetryMode, fn.Retryer.MaxAttempts())
	}
	if vm.RetryMode == aws.RetryModeAdaptive || vm.Retryer.MaxAttempts() == fn.Retryer.MaxAttempts() {
		t.Errorf("the EC2 client retries in mode %q, %d times: only Lambda's was to change", vm.RetryMode, vm.Retryer.MaxAttempts())
	}
}

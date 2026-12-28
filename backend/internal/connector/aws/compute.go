package aws

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

// lambdaAPI is the slice of Lambda the connector reads: the functions, their URLs, their
// resource policies and their tags. All of it is inside SecurityAudit.
type lambdaAPI interface {
	ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error)
	GetFunctionUrlConfig(context.Context, *lambda.GetFunctionUrlConfigInput, ...func(*lambda.Options)) (*lambda.GetFunctionUrlConfigOutput, error)
	GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error)
	ListTags(context.Context, *lambda.ListTagsInput, ...func(*lambda.Options)) (*lambda.ListTagsOutput, error)
}

// ecsAPI is the slice of ECS the connector reads: services, their network configuration
// and the task role of their task definition. All of it is inside SecurityAudit.
type ecsAPI interface {
	ListClusters(context.Context, *ecs.ListClustersInput, ...func(*ecs.Options)) (*ecs.ListClustersOutput, error)
	ListServices(context.Context, *ecs.ListServicesInput, ...func(*ecs.Options)) (*ecs.ListServicesOutput, error)
	DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error)
}

type lambdaBundle struct {
	Functions []lambdaFunction `json:"functions"`
}

type lambdaFunction struct {
	FunctionName string            `json:"FunctionName"`
	FunctionArn  string            `json:"FunctionArn"`
	Role         string            `json:"Role,omitempty"`
	URL          *lambdaURL        `json:"Url,omitempty"`
	Policy       string            `json:"Policy"`
	Tags         map[string]string `json:"Tags,omitempty"`
}

type lambdaURL struct {
	AuthType     string `json:"AuthType"`
	FunctionURL  string `json:"FunctionUrl"`
	CreationTime string `json:"CreationTime,omitempty"`
}

// noPolicy is the policy of a function that has none: read, and empty - which is not the
// same as unread. A function URL without authentication still needs a policy that lets
// every principal invoke it, so a function with none is not open.
const noPolicy = `{"Statement":[]}`

// functionsAtOnce is how many functions are read at the same time. Each takes three calls,
// so a thousand of them, one after the other, took all the time a pass has.
const functionsAtOnce = 4

// fetchLambda reads every function in the region with its URL, its resource policy and
// its tags.
func (t *sdkTransport) fetchLambda(ctx context.Context) ([]byte, error) {
	if t.lambda == nil {
		return nil, nil
	}
	b := lambdaBundle{Functions: []lambdaFunction{}}
	var marker *string
	for {
		out, err := t.lambda.ListFunctions(ctx, &lambda.ListFunctionsInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("list lambda functions: %w", err)
		}
		for _, fn := range out.Functions {
			b.Functions = append(b.Functions, lambdaFunction{FunctionName: aws.ToString(fn.FunctionName),
				FunctionArn: aws.ToString(fn.FunctionArn), Role: aws.ToString(fn.Role), Policy: noPolicy})
		}
		if out.NextMarker == nil {
			break
		}
		marker = out.NextMarker
	}
	failed, untagged := make([]error, len(b.Functions)), make([]error, len(b.Functions))
	var stop atomic.Bool
	atOnce(functionsAtOnce, len(b.Functions), func(i int) {
		if stop.Load() {
			return
		}
		untagged[i], failed[i] = t.readFunction(ctx, &b.Functions[i])
		if failed[i] != nil {
			stop.Store(true)
		}
	})
	if err := cmp.Or(failed...); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return raw, cmp.Or(untagged...)
}

// readFunction completes a listed function with its URL, its resource policy and its tags. A
// refusal of its tags, which can mark it as a crown jewel, costs those alone.
func (t *sdkTransport) readFunction(ctx context.Context, f *lambdaFunction) (untagged, err error) {
	arn := aws.String(f.FunctionArn)
	url, err := t.lambda.GetFunctionUrlConfig(ctx, &lambda.GetFunctionUrlConfigInput{FunctionName: arn})
	switch {
	case err == nil:
		f.URL = &lambdaURL{AuthType: string(url.AuthType), FunctionURL: aws.ToString(url.FunctionUrl),
			CreationTime: aws.ToString(url.CreationTime)}
	case !notFound(err):
		return nil, fmt.Errorf("function url of %s: %w", f.FunctionName, err)
	}
	pol, err := t.lambda.GetPolicy(ctx, &lambda.GetPolicyInput{FunctionName: arn})
	switch {
	case err == nil:
		f.Policy = aws.ToString(pol.Policy)
	case !notFound(err):
		return nil, fmt.Errorf("policy of %s: %w", f.FunctionName, err)
	}
	tags, err := t.lambda.ListTags(ctx, &lambda.ListTagsInput{Resource: arn})
	switch {
	case err == nil:
		f.Tags = tags.Tags
	case !notFound(err):
		untagged = fmt.Errorf("tags of %s not read: %w", f.FunctionName, err)
	}
	return untagged, nil
}

// notFound reports Lambda's "this function has no such thing": no URL, no policy.
func notFound(err error) bool {
	var nf *lambdatypes.ResourceNotFoundException
	return errors.As(err, &nf)
}

// ecsServiceJSON is one ECS service, flattened into the network bundle: its groups, subnets
// and public address in awsvpc mode, none of them in bridge or host mode.
type ecsServiceJSON struct {
	ServiceArn     string   `json:"serviceArn"`
	ServiceName    string   `json:"serviceName"`
	ClusterArn     string   `json:"clusterArn"`
	TaskRoleArn    string   `json:"taskRoleArn,omitempty"`
	AssignPublicIP string   `json:"assignPublicIp,omitempty"`
	SecurityGroups []string `json:"securityGroups,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
	TargetGroups   []string `json:"targetGroups,omitempty"`
	Registries     []string `json:"serviceRegistries,omitempty"` // Cloud Map services
}

// defaultGroups puts each ECS service that names no security group in the one AWS puts it
// in: the default one of the VPC of its subnets.
func (b *networkBundle) defaultGroups() {
	groupOf, vpcOf := map[string]string{}, map[string]string{}
	for _, g := range b.SecurityGroups {
		if g.GroupName == "default" {
			groupOf[g.VpcID] = g.GroupID
		}
	}
	for _, sn := range b.Subnets {
		vpcOf[sn.SubnetID] = sn.VpcID
	}
	for i := range b.ECSServices {
		svc := &b.ECSServices[i]
		if len(svc.SecurityGroups) > 0 || len(svc.Subnets) == 0 {
			continue
		}
		if id := groupOf[vpcOf[svc.Subnets[0]]]; id != "" {
			svc.SecurityGroups = []string{id}
		}
	}
}

// ecsServices reads every ECS service in the region that something can reach - in awsvpc
// mode, which has a network of its own, or registered with a load balancer or Cloud Map -
// and the task role of its task definition.
func (t *sdkTransport) ecsServices(ctx context.Context) ([]ecsServiceJSON, error) {
	if t.ecs == nil {
		return nil, nil
	}
	var out []ecsServiceJSON
	taskRoles := map[string]string{} // task definition ARN -> task role ARN
	var cnext *string
	for {
		clusters, err := t.ecs.ListClusters(ctx, &ecs.ListClustersInput{NextToken: cnext})
		if err != nil {
			return nil, fmt.Errorf("list ecs clusters: %w", err)
		}
		for _, cluster := range clusters.ClusterArns {
			var arns []string
			var snext *string
			for {
				page, err := t.ecs.ListServices(ctx, &ecs.ListServicesInput{Cluster: aws.String(cluster), NextToken: snext})
				if err != nil {
					return nil, fmt.Errorf("list services of %s: %w", cluster, err)
				}
				arns = append(arns, page.ServiceArns...)
				if page.NextToken == nil {
					break
				}
				snext = page.NextToken
			}
			for i := 0; i < len(arns); i += 10 { // DescribeServices takes ten at a time
				batch := arns[i:min(i+10, len(arns))]
				desc, err := t.ecs.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: aws.String(cluster), Services: batch})
				if err != nil {
					return nil, fmt.Errorf("describe services of %s: %w", cluster, err)
				}
				for _, s := range desc.Services {
					svc := ecsServiceJSON{ServiceArn: aws.ToString(s.ServiceArn), ServiceName: aws.ToString(s.ServiceName), ClusterArn: cluster}
					for _, lb := range s.LoadBalancers {
						if tg := aws.ToString(lb.TargetGroupArn); tg != "" {
							svc.TargetGroups = append(svc.TargetGroups, tg)
						}
					}
					for _, r := range s.ServiceRegistries {
						if arn := aws.ToString(r.RegistryArn); arn != "" {
							svc.Registries = append(svc.Registries, arn)
						}
					}
					if nc := s.NetworkConfiguration; nc != nil && nc.AwsvpcConfiguration != nil {
						svc.AssignPublicIP = string(nc.AwsvpcConfiguration.AssignPublicIp)
						svc.SecurityGroups, svc.Subnets = nc.AwsvpcConfiguration.SecurityGroups, nc.AwsvpcConfiguration.Subnets
					} else if len(svc.TargetGroups)+len(svc.Registries) == 0 {
						continue // bridge or host networking, and nothing leads to it
					}
					if td := aws.ToString(s.TaskDefinition); td != "" {
						role, seen := taskRoles[td]
						if !seen {
							def, err := t.ecs.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{TaskDefinition: aws.String(td)})
							if err != nil {
								return nil, fmt.Errorf("describe task definition %s: %w", td, err)
							}
							if def.TaskDefinition != nil {
								role = aws.ToString(def.TaskDefinition.TaskRoleArn)
							}
							taskRoles[td] = role
						}
						svc.TaskRoleArn = role
					}
					out = append(out, svc)
				}
			}
		}
		if clusters.NextToken == nil {
			return out, nil
		}
		cnext = clusters.NextToken
	}
}

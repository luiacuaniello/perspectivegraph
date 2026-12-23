package aws

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	apigw "github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigwv2 "github.com/aws/aws-sdk-go-v2/service/apigatewayv2"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
)

// apigwAPI is the slice of API Gateway (REST APIs) the connector reads: the APIs with their
// endpoint types and resource policies, their resources with each method's authorization
// and integration, and their stages. apigwV2API is the same for HTTP and WebSocket APIs.
// Both are apigateway:GET, inside SecurityAudit.
type apigwAPI interface {
	GetRestApis(context.Context, *apigw.GetRestApisInput, ...func(*apigw.Options)) (*apigw.GetRestApisOutput, error)
	GetResources(context.Context, *apigw.GetResourcesInput, ...func(*apigw.Options)) (*apigw.GetResourcesOutput, error)
	GetStages(context.Context, *apigw.GetStagesInput, ...func(*apigw.Options)) (*apigw.GetStagesOutput, error)
}

type apigwV2API interface {
	GetApis(context.Context, *apigwv2.GetApisInput, ...func(*apigwv2.Options)) (*apigwv2.GetApisOutput, error)
	GetRoutes(context.Context, *apigwv2.GetRoutesInput, ...func(*apigwv2.Options)) (*apigwv2.GetRoutesOutput, error)
	GetIntegrations(context.Context, *apigwv2.GetIntegrationsInput, ...func(*apigwv2.Options)) (*apigwv2.GetIntegrationsOutput, error)
	GetStages(context.Context, *apigwv2.GetStagesInput, ...func(*apigwv2.Options)) (*apigwv2.GetStagesOutput, error)
}

// apiGatewayBundle is the apigateway collector's input. API ARNs carry no account, so the
// bundle names the account and Region it was read in.
type apiGatewayBundle struct {
	Account  string        `json:"account,omitempty"`
	Region   string        `json:"region"`
	RestAPIs []restAPIJSON `json:"rest_apis,omitempty"`
	HTTPAPIs []httpAPIJSON `json:"http_apis,omitempty"`
	// Registered are the ECS services registered in each Cloud Map service an integration names.
	Registered map[string][]string `json:"registered,omitempty"`
}

type restAPIJSON struct {
	ID                        string           `json:"id"`
	Name                      string           `json:"name"`
	EndpointTypes             []string         `json:"endpointTypes,omitempty"`
	DisableExecuteAPIEndpoint bool             `json:"disableExecuteApiEndpoint,omitempty"`
	Policy                    string           `json:"policy,omitempty"`
	Stages                    []string         `json:"stages"`
	StageVariables            stageVariables   `json:"stageVariables,omitempty"`
	Methods                   []restMethodJSON `json:"methods"`
}

type restMethodJSON struct {
	Path              string `json:"path"`
	HTTPMethod        string `json:"httpMethod"`
	AuthorizationType string `json:"authorizationType"`
	APIKeyRequired    bool   `json:"apiKeyRequired"`
	IntegrationType   string `json:"integrationType,omitempty"`
	IntegrationURI    string `json:"integrationUri,omitempty"`
}

// stageVariables are the variables of each stage of an API.
type stageVariables map[string]map[string]string

// named is what of them the integrations name: the others are the owner's, and may hold
// anything.
func (v stageVariables) named(uris []string) stageVariables {
	var out stageVariables
	for stage, vars := range v {
		for _, uri := range uris {
			for _, name := range apigateway.StageVariables(uri) {
				val, given := vars[name]
				if !given {
					continue
				}
				if out == nil {
					out = stageVariables{}
				}
				if out[stage] == nil {
					out[stage] = map[string]string{}
				}
				out[stage][name] = val
			}
		}
	}
	return out
}

type httpAPIJSON struct {
	APIID                     string            `json:"apiId"`
	Name                      string            `json:"name"`
	ProtocolType              string            `json:"protocolType"`
	DisableExecuteAPIEndpoint bool              `json:"disableExecuteApiEndpoint,omitempty"`
	Stages                    []string          `json:"stages"`
	AutoDeploy                []string          `json:"autoDeploy,omitempty"` // the stages that serve a change at once
	StageVariables            stageVariables    `json:"stageVariables,omitempty"`
	Routes                    []httpRouteJSON   `json:"routes"`
	Integrations              []integrationJSON `json:"integrations"`
}

type httpRouteJSON struct {
	RouteKey          string `json:"routeKey"`
	AuthorizationType string `json:"authorizationType"`
	APIKeyRequired    bool   `json:"apiKeyRequired"`
	Target            string `json:"target,omitempty"`
}

type integrationJSON struct {
	IntegrationID   string `json:"integrationId"`
	IntegrationType string `json:"integrationType"`
	IntegrationURI  string `json:"integrationUri,omitempty"`
	ConnectionType  string `json:"connectionType,omitempty"`
}

// fetchAPIGateway reads every REST, HTTP and WebSocket API in the region.
func (t *sdkTransport) fetchAPIGateway(ctx context.Context) ([]byte, error) {
	if t.apigw == nil && t.apigwV2 == nil {
		return nil, nil
	}
	b := apiGatewayBundle{Account: t.Account(ctx), Region: t.region}
	if t.apigw != nil {
		apis, err := t.restAPIs(ctx)
		if err != nil {
			return nil, err
		}
		b.RestAPIs = apis
	}
	if t.apigwV2 != nil {
		apis, err := t.httpAPIs(ctx)
		if err != nil {
			return nil, err
		}
		b.HTTPAPIs = apis
	}
	if len(b.RestAPIs) == 0 && len(b.HTTPAPIs) == 0 {
		return nil, nil
	}
	var missing error
	named := map[string]bool{} // Cloud Map services
	for _, api := range b.HTTPAPIs {
		for _, in := range api.Integrations {
			named[apigateway.CloudMapService(in.IntegrationURI)] = true
		}
	}
	if delete(named, ""); len(named) > 0 {
		services, err := t.ecsServices(ctx)
		if err != nil {
			missing = fmt.Errorf("the ECS services private integrations lead to not read: %w", err)
		}
		b.Registered = map[string][]string{}
		for _, svc := range services {
			for _, arn := range svc.Registries {
				if named[arn] {
					b.Registered[arn] = append(b.Registered[arn], svc.ServiceArn)
				}
			}
		}
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return raw, missing
}

func (t *sdkTransport) restAPIs(ctx context.Context) ([]restAPIJSON, error) {
	var out []restAPIJSON
	var pos *string
	for {
		page, err := t.apigw.GetRestApis(ctx, &apigw.GetRestApisInput{Position: pos, Limit: aws.Int32(500)})
		if err != nil {
			return nil, fmt.Errorf("get rest apis: %w", err)
		}
		for _, a := range page.Items {
			api := restAPIJSON{ID: aws.ToString(a.Id), Name: aws.ToString(a.Name), Policy: aws.ToString(a.Policy),
				DisableExecuteAPIEndpoint: a.DisableExecuteApiEndpoint, Stages: []string{}, Methods: []restMethodJSON{}}
			if a.EndpointConfiguration != nil {
				for _, ty := range a.EndpointConfiguration.Types {
					api.EndpointTypes = append(api.EndpointTypes, string(ty))
				}
			}
			stages, err := t.apigw.GetStages(ctx, &apigw.GetStagesInput{RestApiId: a.Id})
			if err != nil {
				return nil, fmt.Errorf("stages of %s: %w", api.Name, err)
			}
			variables, uris := stageVariables{}, []string(nil)
			for _, s := range stages.Item {
				api.Stages = append(api.Stages, aws.ToString(s.StageName))
				variables[aws.ToString(s.StageName)] = s.Variables
			}
			var rpos *string
			for {
				res, err := t.apigw.GetResources(ctx, &apigw.GetResourcesInput{RestApiId: a.Id, Embed: []string{"methods"}, Position: rpos, Limit: aws.Int32(500)})
				if err != nil {
					return nil, fmt.Errorf("resources of %s: %w", api.Name, err)
				}
				for _, r := range res.Items {
					for verb, m := range r.ResourceMethods {
						method := restMethodJSON{Path: aws.ToString(r.Path), HTTPMethod: cmp.Or(aws.ToString(m.HttpMethod), verb),
							AuthorizationType: aws.ToString(m.AuthorizationType), APIKeyRequired: aws.ToBool(m.ApiKeyRequired)}
						if in := m.MethodIntegration; in != nil {
							method.IntegrationType, method.IntegrationURI = string(in.Type), aws.ToString(in.Uri)
							uris = append(uris, method.IntegrationURI)
						}
						api.Methods = append(api.Methods, method)
					}
				}
				if res.Position == nil {
					break
				}
				rpos = res.Position
			}
			api.StageVariables = variables.named(uris)
			out = append(out, api)
		}
		if page.Position == nil {
			return out, nil
		}
		pos = page.Position
	}
}

func (t *sdkTransport) httpAPIs(ctx context.Context) ([]httpAPIJSON, error) {
	var out []httpAPIJSON
	var next *string
	for {
		page, err := t.apigwV2.GetApis(ctx, &apigwv2.GetApisInput{NextToken: next})
		if err != nil {
			return nil, fmt.Errorf("get apis: %w", err)
		}
		for _, a := range page.Items {
			api := httpAPIJSON{APIID: aws.ToString(a.ApiId), Name: aws.ToString(a.Name), ProtocolType: string(a.ProtocolType),
				DisableExecuteAPIEndpoint: aws.ToBool(a.DisableExecuteApiEndpoint), Stages: []string{},
				Routes: []httpRouteJSON{}, Integrations: []integrationJSON{}}
			var tok *string
			variables, uris := stageVariables{}, []string(nil)
			for {
				st, err := t.apigwV2.GetStages(ctx, &apigwv2.GetStagesInput{ApiId: a.ApiId, NextToken: tok})
				if err != nil {
					return nil, fmt.Errorf("stages of %s: %w", api.Name, err)
				}
				for _, s := range st.Items {
					api.Stages = append(api.Stages, aws.ToString(s.StageName))
					variables[aws.ToString(s.StageName)] = s.StageVariables
					if aws.ToBool(s.AutoDeploy) {
						api.AutoDeploy = append(api.AutoDeploy, aws.ToString(s.StageName))
					}
				}
				if st.NextToken == nil {
					break
				}
				tok = st.NextToken
			}
			tok = nil
			for {
				rs, err := t.apigwV2.GetRoutes(ctx, &apigwv2.GetRoutesInput{ApiId: a.ApiId, NextToken: tok})
				if err != nil {
					return nil, fmt.Errorf("routes of %s: %w", api.Name, err)
				}
				for _, r := range rs.Items {
					api.Routes = append(api.Routes, httpRouteJSON{RouteKey: aws.ToString(r.RouteKey), AuthorizationType: string(r.AuthorizationType),
						APIKeyRequired: aws.ToBool(r.ApiKeyRequired), Target: aws.ToString(r.Target)})
				}
				if rs.NextToken == nil {
					break
				}
				tok = rs.NextToken
			}
			tok = nil
			for {
				is, err := t.apigwV2.GetIntegrations(ctx, &apigwv2.GetIntegrationsInput{ApiId: a.ApiId, NextToken: tok})
				if err != nil {
					return nil, fmt.Errorf("integrations of %s: %w", api.Name, err)
				}
				for _, in := range is.Items {
					api.Integrations = append(api.Integrations, integrationJSON{IntegrationID: aws.ToString(in.IntegrationId),
						IntegrationType: string(in.IntegrationType), IntegrationURI: aws.ToString(in.IntegrationUri), ConnectionType: string(in.ConnectionType)})
					uris = append(uris, aws.ToString(in.IntegrationUri))
				}
				if is.NextToken == nil {
					break
				}
				tok = is.NextToken
			}
			api.StageVariables = variables.named(uris)
			out = append(out, api)
		}
		if page.NextToken == nil {
			return out, nil
		}
		next = page.NextToken
	}
}

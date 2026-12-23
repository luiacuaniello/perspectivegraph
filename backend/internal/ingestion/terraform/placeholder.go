package terraform

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// A resource the plan creates has no identifier yet: AWS hands it out on apply. It still
// needs one in the graph, and other resources point at it - an instance at its security
// group, a policy at its role - so it gets a placeholder, the same wherever it is named.
//
// A placeholder keeps the prefix of the identifier AWS will assign (sg-, igw-, i-), because
// readers decide by it: a route to igw-… is a route to an internet gateway. Its body is
// the resource's address, which says, to whoever reads the graph, which block of the
// configuration it stands for.
const plannedMark = "planned:"

// idPrefix is the prefix of the identifier AWS gives each type, for the types whose
// identifier is an opaque id rather than a name or an ARN.
var idPrefix = map[string]string{
	"aws_vpc":                          "vpc-",
	"aws_subnet":                       "subnet-",
	"aws_internet_gateway":             "igw-",
	"aws_egress_only_internet_gateway": "eigw-",
	"aws_nat_gateway":                  "nat-",
	"aws_route_table":                  "rtb-",
	"aws_security_group":               "sg-",
	"aws_network_acl":                  "acl-",
	"aws_instance":                     "i-",
	"aws_eip":                          "eipalloc-",
	"aws_network_interface":            "eni-",
	"aws_vpc_peering_connection":       "pcx-",
	"aws_ec2_transit_gateway":          "tgw-",
	"aws_default_vpc":                  "vpc-",
	"aws_default_subnet":               "subnet-",
	"aws_default_route_table":          "rtb-",
	"aws_default_security_group":       "sg-",
	"aws_default_network_acl":          "acl-",
	"aws_service_discovery_service":    "srv-",
}

// IsPlaceholder reports whether an identifier stands for a resource not created yet.
func IsPlaceholder(id string) bool { return strings.Contains(id, plannedMark) }

// standsFor is what a placeholder puts before the address of its resource.
var standsFor = regexp.MustCompile(`(^|[ (])(?:[a-z]+-)?` + plannedMark)

// readable is a note with the address of each resource it says by a placeholder.
func readable(note string) string { return standsFor.ReplaceAllString(note, "$1") }

// placeholder is what an attribute of a resource will be once AWS assigns it, as far as it
// can be said now: the deterministic ones (an IAM role's ARN, a bucket's name) built the
// way AWS builds them, the rest a stand-in. Empty when there is nothing to stand for.
func (p *Plan) placeholder(v View, r *Resource, attr string) string {
	return p.placeholderAt(v, r, attr, 0)
}

// placeholderAt is placeholder for an attribute reached depth steps into following
// references, which is where what it is built from is followed from (arnAt).
func (p *Plan) placeholderAt(v View, r *Resource, attr string, depth int) string {
	switch attr {
	case "arn":
		return p.arnAt(v, r, depth)
	case "id":
		switch r.Type {
		case "aws_iam_role", "aws_iam_user", "aws_iam_group", "aws_iam_instance_profile":
			return p.nameOf(v, r)
		case "aws_iam_policy":
			return p.arnAt(v, r, depth)
		case "aws_s3_bucket":
			return p.nameOf(v, r)
		case "aws_lambda_function", "aws_eks_cluster":
			return p.nameOf(v, r)
		case "aws_ecs_task_definition":
			s, _ := r.Values["family"].(string)
			return s
		case "aws_lb", "aws_alb", "aws_lb_listener", "aws_alb_listener", "aws_lb_target_group", "aws_alb_target_group",
			"aws_ecs_cluster", "aws_ecs_service":
			// Their id is their ARN.
			return p.arnAt(v, r, depth)
		case "aws_default_route_table", "aws_default_network_acl", "aws_default_security_group":
			if id := p.adopted(v, r, depth); id != "" {
				return id
			}
		}
		if pre, ok := idPrefix[r.Type]; ok {
			return pre + plannedMark + r.Address
		}
		return plannedMark + r.Address
	case "name", "bucket", "function_name":
		return p.nameOf(v, r)
	case "invoke_arn":
		// What API Gateway calls a function by: its ARN in the invocation path.
		if r.Type == "aws_lambda_function" {
			region := p.regionOf(r)
			return "arn:" + partitionOf(region) + ":apigateway:" + region + ":lambda:path/2015-03-31/functions/" + p.arnAt(v, r, depth) + "/invocations"
		}
	case "execution_arn":
		// What a function's permission names an API, or a stage of it, by.
		api, stage := "", ""
		switch r.Type {
		case "aws_api_gateway_rest_api", "aws_apigatewayv2_api":
			api = p.id(v, r)
		case "aws_api_gateway_stage", "aws_api_gateway_deployment":
			api, stage = p.str(v, r, depth, "rest_api_id"), "/"+p.str(v, r, depth, "stage_name")
		case "aws_apigatewayv2_stage":
			api, stage = p.str(v, r, depth, "api_id"), "/"+p.nameOf(v, r)
		}
		if api != "" {
			region := p.regionOf(r)
			return "arn:" + partitionOf(region) + ":execute-api:" + region + ":" + p.accountOr() + ":" + api + stage
		}
	case "root_resource_id":
		if r.Type == "aws_api_gateway_rest_api" {
			return plannedMark + r.Address + ".root"
		}
	case "default_security_group_id":
		return "sg-" + plannedMark + r.Address + ".default"
	case "default_route_table_id", "main_route_table_id":
		return "rtb-" + plannedMark + r.Address + ".main"
	case "default_network_acl_id":
		return "acl-" + plannedMark + r.Address + ".default"
	case "primary_network_interface_id":
		// The network interface AWS creates with an instance, which an Elastic IP can be
		// bound to by its id (network.go).
		return "eni-" + plannedMark + r.Address
	}
	return ""
}

// adopted is the identifier of what a resource takes over rather than creates: the main
// route table, the default network ACL or the default security group its VPC came with. The
// resource names the first two; the group is the one its VPC names, or one a data source
// read by the name AWS gives it. "" where the plan says neither: the resource then has a
// placeholder of its own, which stands for one that is there already.
func (p *Plan) adopted(v View, r *Resource, depth int) string {
	switch r.Type {
	case "aws_default_route_table":
		return p.str(v, r, depth, "default_route_table_id")
	case "aws_default_network_acl":
		return p.str(v, r, depth, "default_network_acl_id")
	}
	if vpc := p.str(v, r, depth, "vpc_id"); vpc != "" {
		return p.cameWith(v, depth)[vpc]
	}
	return ""
}

// cameWith are the default security groups the VPCs of a view came with, by their VPC: the
// one a VPC names, or one a data source read by the name AWS gives it.
func (p *Plan) cameWith(v View, depth int) map[string]string {
	// Indexed once per view, as roles are (roleARN).
	byVPC, ok := p.defaultGroups[v]
	if !ok {
		byVPC = map[string]string{}
		for _, g := range p.Resources(v, "aws_security_group") {
			if name, _ := g.Values["name"].(string); !g.Managed() && name == "default" {
				of, _ := g.Values["vpc_id"].(string)
				byVPC[of] = p.id(v, g)
			}
		}
		for _, of := range p.Resources(v, "aws_vpc", "aws_default_vpc") {
			if !of.Managed() {
				continue
			}
			vpc := p.id(v, of)
			id, _ := of.Values["default_security_group_id"].(string)
			if id == "" && !IsPlaceholder(vpc) {
				continue // there already, with a group the plan does not name
			}
			byVPC[vpc] = cmp.Or(id, p.placeholderAt(v, of, "default_security_group_id", depth))
		}
		p.defaultGroups[v] = byVPC
	}
	return byVPC
}

// id is a managed resource's identifier in a view: its own, or a placeholder.
func (p *Plan) id(v View, r *Resource) string {
	if s, _ := r.Values["id"].(string); s != "" {
		return s
	}
	return p.placeholder(v, r, "id")
}

// nameOf is a resource's name: the one configured, or a stand-in when it is generated
// (name_prefix) and so known only after apply.
func (p *Plan) nameOf(v View, r *Resource) string {
	for _, k := range []string{"name", "bucket", "function_name"} {
		if s, _ := r.Values[k].(string); s != "" {
			return s
		}
	}
	return plannedMark + r.Address
}

// arnOf is a resource's ARN, built the way AWS builds it for the types where it is
// determined by name, account and Region. The account, when no ARN in the plan names it
// and the caller did not, is a stand-in too.
func (p *Plan) arnOf(v View, r *Resource) string { return p.arnAt(v, r, 0) }

// arnAt is arnOf reached depth steps into following references. A listener's ARN is
// built from its load balancer's, a service's from its cluster's, and those are read from
// there, not from the start: a hand-written plan can build the load balancer's ARN from
// the listener's, and reading it from the start each time went round until the stack ran
// out, which ends the whole process.
func (p *Plan) arnAt(v View, r *Resource, depth int) string {
	if s, _ := r.Values["arn"].(string); s != "" {
		return s
	}
	account := p.accountOr()
	region := p.regionOf(r)
	aws := "arn:" + partitionOf(region) + ":"
	path, _ := r.Values["path"].(string)
	if path == "" {
		path = "/"
	}
	name := p.nameOf(v, r)
	switch r.Type {
	case "aws_iam_role":
		return aws + "iam::" + account + ":role" + path + name
	case "aws_iam_user":
		return aws + "iam::" + account + ":user" + path + name
	case "aws_iam_group":
		return aws + "iam::" + account + ":group" + path + name
	case "aws_iam_policy":
		return aws + "iam::" + account + ":policy" + path + name
	case "aws_iam_instance_profile":
		return aws + "iam::" + account + ":instance-profile" + path + name
	case "aws_lambda_function":
		return aws + "lambda:" + region + ":" + account + ":function:" + name
	case "aws_s3_bucket":
		return aws + "s3:::" + name
	case "aws_lb", "aws_alb":
		// The load balancer's own id ends the ARN; its name and Region are what the network
		// feed keys it by, so an existing one, named in the plan, meets the account's.
		kind := map[string]string{"network": "net", "gateway": "gwy"}[p.lbType(r)]
		if kind == "" {
			kind = "app"
		}
		return aws + "elasticloadbalancing:" + region + ":" + account + ":loadbalancer/" + kind + "/" + name + "/" + strings.TrimSuffix(plannedMark, ":")
	case "aws_lb_target_group", "aws_alb_target_group":
		return aws + "elasticloadbalancing:" + region + ":" + account + ":targetgroup/" + name + "/" + strings.TrimSuffix(plannedMark, ":")
	case "aws_lb_listener", "aws_alb_listener":
		lb := p.str(v, r, depth, "load_balancer_arn")
		if !strings.Contains(lb, ":loadbalancer/") {
			return ""
		}
		return strings.Replace(lb, ":loadbalancer/", ":listener/", 1) + "/" + r.Address
	case "aws_ecs_cluster":
		return aws + "ecs:" + region + ":" + account + ":cluster/" + name
	case "aws_ecs_service":
		cluster := p.str(v, r, depth, "cluster")
		return aws + "ecs:" + region + ":" + account + ":service/" + cluster[strings.LastIndex(cluster, "/")+1:] + "/" + name
	case "aws_ecs_task_definition":
		family, _ := r.Values["family"].(string)
		return aws + "ecs:" + region + ":" + account + ":task-definition/" + family + ":" + strings.TrimSuffix(plannedMark, ":")
	case "aws_eks_cluster":
		return aws + "eks:" + region + ":" + account + ":cluster/" + name
	case "aws_service_discovery_service":
		return aws + "servicediscovery:" + region + ":" + account + ":service/" + p.id(v, r)
	}
	return ""
}

// regionOf is the Region a resource lives in: the one the plan says, or the plan's.
func (p *Plan) regionOf(r *Resource) string {
	return cmp.Or(p.saidRegion(r), p.Region)
}

// saidRegion is the Region the plan says a resource is in, "" where it says none: the
// resource's own, when the provider version writes it, that of its ARN, or the one the
// provider configuration it is planned with is set to.
func (p *Plan) saidRegion(r *Resource) string {
	own, _ := r.Values["region"].(string)
	arn, _ := r.Values["arn"].(string)
	if said := cmp.Or(own, ingestion.RegionFromARN(arn)); said != "" {
		return said
	}
	if was := p.byAddr[Prior][r.Address]; r.asItWas && was != nil {
		r = was // the same one, with its configuration (configOf)
	}
	key := p.providerOf(r)
	set, done := p.regions[key]
	if !done {
		if of, known := p.regionSet(key); known {
			set = of
		}
		p.regions[key] = set
	}
	return set
}

// partitionOf is the partition of AWS a Region is in, as an ARN names it.
func partitionOf(region string) string {
	switch {
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	}
	return "aws"
}

// lbType is a load balancer's type, application when the configuration leaves it out.
func (p *Plan) lbType(r *Resource) string {
	if s, _ := r.Values["load_balancer_type"].(string); s != "" {
		return s
	}
	return "application"
}

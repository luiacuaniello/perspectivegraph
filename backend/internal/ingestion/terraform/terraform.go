// Package terraform reads a Terraform plan as a change to an AWS estate: what the estate
// looks like before the plan is applied, what it looks like after, and what cannot be
// known until it is - so the merge gate can answer, before anything is deployed, whether
// a pull request opens a route from the internet to something that matters.
//
// The input is the plan as `terraform show -json <planfile>` writes it. The plan carries
// the state it starts from (prior_state), the state it would leave (planned_values) and
// the configuration it came from, whose references say what an identifier not assigned
// yet will be: an instance's security group, when both are created by the same plan, is
// whatever that group turns out to be.
//
// Nothing here evaluates AWS semantics. Each state is turned into the very shapes the
// AWS API returns - describe-instances, get-account-authorization-details, a Lambda
// function's URL and policy, a Custodian export of S3 - and handed to the collectors that
// already read those shapes from a live account (cloudnet, iam, lambda, custodian). A
// planned instance is judged exposed by the same code that judges a running one, and is
// keyed the same way, so it meets the estate where it already exists.
//
// A resource the plan creates has no identifier yet; it gets a placeholder that keeps the
// prefix AWS would give it (sg-, i-, igw-) and names the block of the configuration it
// stands for. An ARN AWS builds from a name - an IAM role's, a bucket's - is built the
// same way.
//
// A security group, a subnet, a load balancer and an API serve whatever uses them, and a
// plan holds only what its configuration manages. Given the account's feeds as a live read
// fetched them (ingestion.Options.LiveFeeds), each state of the plan is laid over them and
// judged whole; without them, what the plan opens of what it did not create is listed as
// outside the plan (live.go).
//
// What it reads: VPC networking (security groups and their rules, subnets, route tables
// and routes, network ACLs, internet gateways, Elastic IPs), EC2 instances and their
// instance profiles, load balancers with their listeners, listener rules, target groups
// and attachments, ECS services with their task roles, API Gateway REST, HTTP and WebSocket
// APIs with their methods or routes, integrations and stages, EKS Pod Identity associations
// and access entries, IAM roles, users, their policies and attachments and permissions
// boundaries, S3 buckets with their policies, ACLs and Block Public Access, and Lambda
// functions with their URLs and permissions.
package terraform

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/apigateway"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/eks"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/iam"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/lambda"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Source is the collector's name: the gate's -source and the /gate/impact source.
const Source = "terraform"

type Collector struct{}

// The gate finds a change report by this interface, at run time: a plan read as a plain
// report would lose the state it starts from and what it leaves unknown.
var _ ingestion.ChangeParser = (*Collector)(nil)

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return Source }

// Parse returns the state the plan leaves, stamped with the commit.
func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	ch, err := c.ParseChange(r, opts)
	return ch.After, err
}

// ParseChange reads a plan into the state it starts from, the state it leads to, and
// what it leaves unknown until apply.
func (c *Collector) ParseChange(r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	return c.ParseChangeContext(context.Background(), r, opts)
}

// ParseChangeContext is ParseChange for a request that can end before the reading does,
// its deadline passed or its caller gone: following the plan's references stops at the
// next step (Plan.step), and the plan is not answered from the part read - the error is
// ctx's. Decoding the document is not stopped; it costs what the document's size does.
func (c *Collector) ParseChangeContext(ctx context.Context, r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	p, err := Read(r, opts.Account, "")
	if err != nil {
		return ingestion.Change{}, err
	}
	if opts.Account == "" {
		p.landsIn(opts.EstateAccount)
	}
	if ctx.Done() != nil { // nil: a context that never ends, nothing to watch
		p.ctx = ctx
	}
	return p.change(opts)
}

// change is the rest of ParseChange, from the plan once read: a step of its own so that a
// test can read off the plan what reading it cost (walked).
func (p *Plan) change(opts ingestion.Options) (ingestion.Change, error) {
	feeds := opts.LiveFeeds
	if opts.LiveAccount != "" && p.Account != "" && opts.LiveAccount != p.Account {
		feeds = nil // the plan is laid over its own account, never another
	}
	live, err := readLive(feeds)
	if err != nil {
		return ingestion.Change{}, err
	}
	p.account = live.identities()
	if live != nil {
		p.readIn = opts.LiveRegion
		if live.api != nil {
			p.readIn = cmp.Or(p.readIn, live.api.Region)
		}
		if p.elsewhereThan(p.readIn, heldLive(live)) {
			live.api, live.away = nil, true // what the plan has is in a Region nobody read
		}
		if live.api != nil {
			p.apisIn = p.readIn
			live.api.Region = p.readIn // of a feed that does not say it too
		}
	}
	prior := p.bundles(Prior, nil, live)
	planned := p.bundles(Planned, &prior, live)
	if p.overBudget() { // before building feeds from a state the plan does not describe
		return ingestion.Change{}, p.refusal()
	}
	// With the account's network read, each state of the plan is judged laid over it (see
	// live.go): the instances the plan does not describe are judged with it.
	if live != nil {
		p.layOver(&prior, live, dropped{})
		p.layOver(&planned, live, p.droppedFrom(prior, planned))
	}
	was, err := p.feeds(prior)
	if err != nil {
		return ingestion.Change{}, err
	}
	now, err := p.feeds(planned)
	if err != nil {
		return ingestion.Change{}, err
	}
	// Compared before finish leaves anything to the estate, which it does on both sides.
	changed := changedNodes(was, now)
	// A route the plan does not describe is noted again, though it is as it was, where the
	// plan changes what lies beyond the instance it reaches - beyond any instance already
	// running, where which one it reaches is not known.
	dirty := changedBehind(was, now)
	running := false
	for _, ev := range was {
		for _, n := range ev.Nodes {
			running = running || n.Label == ontology.LabelVirtualMachine && dirty[n.ID]
		}
	}
	beyond := outside(prior, planned, live, func(inst string) bool {
		if inst == "" {
			return running
		}
		return dirty[ontology.ScopedID(ontology.LabelVirtualMachine, p.Account, inst)]
	})
	settled, replaced := p.settled(prior, planned, was, now, live), p.replaced()
	supposed, err := p.suppose(prior, planned, was, now, live, settled, replaced)
	if err != nil {
		return ingestion.Change{}, err
	}
	sayOnce(supposed, beyond)
	for i := range beyond {
		beyond[i] = readable(beyond[i])
	}
	for i := range supposed {
		supposed[i].Why = readable(supposed[i].Why)
	}
	before := p.finish(was, prior, ingestion.Options{}, nil)
	after := p.finish(now, planned, opts, changed)
	if p.overBudget() { // laid over the live feeds, the plan is read again
		return ingestion.Change{}, p.refusal()
	}
	return ingestion.Change{Before: before, After: after, Account: p.Account, Unknown: planned.notes, Outside: beyond,
		Settled: settled, Supposed: supposed, Replaced: replaced}, nil
}

// replaced are the assets the plan destroys and makes anew at the same address, each by the
// one that takes its place.
func (p *Plan) replaced() map[string]string {
	node := func(v View, r *Resource) string {
		switch r.Type {
		case "aws_instance":
			return p.vm(p.id(v, r))
		case "aws_lb", "aws_alb":
			return p.lbNode(p.arnOf(v, r), p.nameOf(v, r))
		case "aws_ecs_service":
			return ontology.NewID(ontology.LabelContainer, p.id(v, r))
		case "aws_lambda_function":
			return ontology.NewID(ontology.LabelFunction, p.arnOf(v, r))
		}
		return p.api(p.id(v, r))
	}
	out := map[string]string{}
	for _, r := range p.Resources(Planned, "aws_instance", "aws_lb", "aws_alb", "aws_ecs_service", "aws_lambda_function",
		"aws_api_gateway_rest_api", "aws_apigatewayv2_api") {
		old := p.byAddr[Prior][r.Address]
		if old == nil || !contains(r.Actions, "delete") || !contains(r.Actions, "create") {
			continue
		}
		if was, now := node(Prior, old), node(Planned, r); was != now {
			out[now] = was
		}
	}
	return out
}

// settled are the assets whose reach the plan leaves as it was, which an estate that says
// it decides better. An instance the plan does not touch - same subnet and routes, same
// groups and rules, same addresses - is exposed or not as the estate says: the plan may not
// describe its subnet's routing, and then its own verdict rests on the security groups
// alone. Of anything else, the plan is left to say that it is open, and the estate decides
// where the plan reads it as closed before and after: what opens it may be managed
// elsewhere - a group's rules, a function's URL, an API's stage. Laid over the account's
// network, or its APIs, the plan already says what the account does, of what that read holds:
// it is of one Region.
func (p *Plan) settled(prior, planned bundles, was, now []ontology.Event, live *liveState) []string {
	shut := func(evs []ontology.Event) map[string]ontology.Label {
		out := map[string]ontology.Label{}
		for _, ev := range evs {
			for _, n := range ev.Nodes {
				if open, said := n.Properties[ontology.PropNetworkExposed].(bool); said && !open {
					out[n.ID] = n.Label
				}
			}
		}
		return out
	}
	before, after := shut(was), shut(now)
	var out []string
	still := func(id string) {
		if _, ok := before[id]; ok && after[id] != "" {
			out = append(out, id)
		}
	}
	inLive := heldLive(live)
	read := func(subnets []string) bool {
		return live != nil && live.net != nil && (len(subnets) == 0 || slices.ContainsFunc(subnets, func(sn string) bool { return sn == "" || inLive[sn] }))
	}
	unchanged := map[string]bool{}
	for _, id := range unchangedExposure(prior.net, planned.net) {
		unchanged[id] = true
	}
	for _, inst := range planned.net.Instances {
		if unchanged[inst.InstanceID] && !read([]string{inst.SubnetID}) {
			out = append(out, p.vm(inst.InstanceID))
		}
	}
	services, balancers := unchangedFronts(prior.net, planned.net)
	for _, svc := range planned.net.ECSServices {
		if services[svc.ServiceArn] && !read(svc.Subnets) {
			still(ontology.NewID(ontology.LabelContainer, svc.ServiceArn))
		}
	}
	for _, lb := range planned.net.LoadBalancers {
		var subnets []string
		for _, z := range lb.AvailabilityZones {
			subnets = append(subnets, z.SubnetID)
		}
		if balancers[lb.LoadBalancerArn] && !read(subnets) {
			still(p.lbNode(lb.LoadBalancerArn, lb.LoadBalancerName))
		}
	}
	for id, label := range after {
		if label == ontology.LabelFunction || label == ontology.LabelBucket || (label == ontology.LabelAPI && (live == nil || live.api == nil)) {
			still(id)
		}
	}
	sort.Strings(out)
	return out
}

// bundles is one state of the plan in the shapes of the AWS feeds.
type bundles struct {
	net netBundle
	// view is the network the state is judged on: the plan's own, or the plan's laid over
	// the account's when a live read gave it; apiView likewise for API Gateway.
	view    netBundle
	iam     iamBundle
	fn      lambdaBundle
	s3      custodianBundle
	api     apiBundle
	apiView apiBundle
	eks     eksBundle
	notes   []string
	// partial are the assets the configuration does not manage but changes - a bucket
	// it only writes a policy for, a function it only adds a permission to. Their record
	// holds only what the plan says, so it can say they are open, never that they are
	// closed.
	partial map[string]bool
	// newTask are, laid over the account, the ECS services the plan gives a task definition
	// defined elsewhere, which the account does not run yet.
	newTask map[string]bool
}

// bundles reads a state of the plan; the one it leads to, from the one it starts from, which
// before is, and which something of may still be so (apiBundle.still).
func (p *Plan) bundles(v View, before *bundles, live *liveState) bundles {
	var b bundles
	var n []string
	b.net, n = p.network(v)
	b.view = b.net
	b.notes = append(b.notes, n...)
	b.iam, n = p.iam(v)
	b.notes = append(b.notes, n...)
	b.fn, n = p.lambda(v)
	b.notes = append(b.notes, n...)
	b.s3, n = p.s3(v)
	b.notes = append(b.notes, n...)
	b.api, n = p.apis(v)
	if before != nil {
		b.api = b.api.still(before.api, live, p.goneARNs("aws_lambda_function"))
	}
	b.api.Registered = registered(b.net.ECSServices)
	b.apiView = b.api
	b.notes = append(b.notes, n...)
	b.eks, n = p.eksAccess(v)
	b.notes = append(b.notes, n...)
	b.notes = dedupe(b.notes)

	b.partial = map[string]bool{}
	managed := map[string]bool{}
	for _, r := range p.Resources(v, "aws_lambda_function", "aws_s3_bucket") {
		if r.Managed() && r.Type == "aws_lambda_function" {
			managed[r.Type+"/"+p.arnOf(v, r)] = true // AWS keeps one of a name in each Region
		} else if r.Managed() {
			managed[r.Type+"/"+p.nameOf(v, r)] = true
		}
	}
	for _, f := range b.fn.Functions {
		if !managed["aws_lambda_function/"+f.FunctionArn] {
			b.partial[ontology.NewID(ontology.LabelFunction, f.FunctionArn)] = true
		}
	}
	for _, part := range b.s3.Policies {
		if part.Resource != "aws.s3" {
			continue
		}
		for _, bk := range part.Resources {
			name, _ := bk["Name"].(string)
			if !managed["aws_s3_bucket/"+name] {
				b.partial[ontology.NewID(ontology.LabelBucket, name)] = true
			}
		}
	}
	// A load balancer the plan only adds a listener or a target to, an API it only adds a
	// route to: what the plan holds of them is not what they are.
	for _, lb := range b.net.LoadBalancers {
		if !b.net.described[lb.LoadBalancerArn] {
			b.partial[ingestion.LoadBalancerID(p.Account, lb.LoadBalancerArn, lb.LoadBalancerName)] = true
		}
	}
	for _, id := range b.apiIDs() {
		if !b.api.described[id] {
			b.partial[p.api(id)] = true
		}
	}
	return b
}

// apiIDs are the ids of the APIs a state holds.
func (b bundles) apiIDs() []string {
	var out []string
	for _, a := range b.api.RestAPIs {
		out = append(out, a.ID)
	}
	for _, a := range b.api.HTTPAPIs {
		out = append(out, a.APIID)
	}
	return out
}

// feeds turns one state of the plan into the events of the collectors that read each part.
func (p *Plan) feeds(b bundles) ([]ontology.Event, error) {
	inner := ingestion.Options{Account: p.Account}
	out := []ontology.Event{}
	for _, feed := range []struct {
		col    ingestion.Collector
		bundle any
		empty  bool
	}{
		{cloudnet.New(), b.view, len(b.view.SecurityGroups) == 0 && len(b.view.Instances) == 0 &&
			len(b.view.LoadBalancers) == 0 && len(b.view.ECSServices) == 0},
		{iam.New(), b.iam, len(b.iam.RoleDetailList) == 0 && len(b.iam.UserDetailList) == 0},
		{lambda.New(), b.fn, len(b.fn.Functions) == 0},
		{custodian.New(), b.s3, len(b.s3.Policies) == 1 && len(b.s3.Policies[0].Resources) == 0},
		{apigateway.New(), b.apiView, len(b.apiView.RestAPIs) == 0 && len(b.apiView.HTTPAPIs) == 0},
		{eks.New(), b.eks, len(b.eks.Clusters) == 0},
	} {
		if feed.empty {
			continue
		}
		raw, err := json.Marshal(feed.bundle)
		if err != nil {
			return nil, err
		}
		evs, err := feed.col.Parse(bytes.NewReader(raw), inner)
		if err != nil {
			return nil, fmt.Errorf("terraform plan, %s part: %w", feed.col.Source(), err)
		}
		out = append(out, evs...)
	}
	return append(out, append(b.trusts(), b.runs()...)...), nil
}

// finish leaves to the estate what a state cannot say (partial) and stamps with the commit
// the assets the configuration defines or changes, and those whose reachability the change
// changes.
func (p *Plan) finish(out []ontology.Event, b bundles, opts ingestion.Options, changed map[string]bool) []ontology.Event {
	stamp := map[string]bool{}
	for id := range changed {
		stamp[id] = true
	}
	for _, inst := range b.net.Instances {
		stamp[ontology.ScopedID(ontology.LabelVirtualMachine, p.Account, inst.InstanceID)] = true
	}
	for _, r := range b.iam.RoleDetailList {
		stamp[ontology.NewID(ontology.LabelIAMRole, r.Arn)] = true
	}
	for _, u := range b.iam.UserDetailList {
		stamp[ontology.NewID(ontology.LabelUser, u.Arn)] = true
	}
	for _, f := range b.fn.Functions {
		stamp[ontology.NewID(ontology.LabelFunction, f.FunctionArn)] = true
	}
	for _, part := range b.s3.Policies {
		if part.Resource != "aws.s3" {
			continue
		}
		for _, bk := range part.Resources {
			name, _ := bk["Name"].(string)
			stamp[ontology.NewID(ontology.LabelBucket, name)] = true
		}
	}
	for _, lb := range b.net.LoadBalancers {
		stamp[ingestion.LoadBalancerID(p.Account, lb.LoadBalancerArn, lb.LoadBalancerName)] = true
	}
	for _, svc := range b.net.ECSServices {
		stamp[ontology.NewID(ontology.LabelContainer, svc.ServiceArn)] = true
	}
	for _, id := range b.apiIDs() {
		stamp[p.api(id)] = true
	}
	for _, c := range b.eks.Clusters {
		for _, a := range c.PodIdentityAssociations {
			stamp[ingestion.KubeID(ontology.LabelServiceAccount, c.Name, a.Namespace+"/"+a.ServiceAccount)] = true
		}
	}

	pr := opts.PRProps()
	for i := range out {
		for j := range out[i].Nodes {
			nd := &out[i].Nodes[j]
			if b.partial[nd.ID] {
				delete(nd.Properties, ontology.PropTaggedNotSensitive) // the plan does not hold its tags
			}
			open, _ := nd.Properties[ontology.PropNetworkExposed].(bool)
			if b.partial[nd.ID] && !open {
				for _, k := range ingestion.ReachProps {
					delete(nd.Properties, k)
				}
			}
			if pr == nil || !stamp[nd.ID] {
				continue
			}
			if nd.Properties == nil {
				nd.Properties = map[string]any{}
			}
			for k, x := range pr {
				nd.Properties[k] = x
			}
		}
	}
	return out
}

func dedupe(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

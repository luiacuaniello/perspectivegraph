// Package custodian converts a Cloud Custodian export into ontology events.
//
// Custodian runs a set of policies, each emitting a resources.json (the cloud
// resources that matched). This collector consumes a small bundle that groups
// those per-policy results together with their resource type:
//
//	{
//	  "provider": "aws",
//	  "policies": [
//	    {"policy": "...", "resource": "aws.app-elb", "resources": [ {...}, ... ]},
//	    ...
//	  ]
//	}
//
// Every field read here exists in real AWS/Custodian exports: EC2
// InstanceId/PublicIpAddress/IamInstanceProfile/Tags, ALB
// LoadBalancerName/Scheme/Tags, IAM RoleName and its policies (hasAdminPolicy), S3
// Name/Tags/Acl grants/Policy/c7n:PublicAccessBlock, the account's Block Public Access
// (aws.account, c7n:s3-public-block), RDS DBInstanceIdentifier/PubliclyAccessible/TagList.
//
// Two relationships AWS does not state directly are inferred and documented:
//
//   - LB --ROUTES_TO--> EC2 when both carry the same `app` tag (flat exports
//     do not include target-group membership);
//   - admin role --HAS_PERMISSION--> crown-jewel data stores in the same
//     export (AdministratorAccess grants everything in the account).
//
// Crown-jewel classification is data-driven via resource tags - see
// ingestion.CrownJewelFromTags.
//
// Identities are keyed the way the other AWS sources key them, so the same role or
// instance is one node whichever source reported it. A role is keyed on its ARN, as the
// iam, cloudnet and SSO collectors do: keyed on its name, it never met the role those
// sources describe, and it merged with any Kubernetes ClusterRole of the same name - an
// AWS role called "admin" and the ClusterRole "admin" every cluster ships became one node,
// and a namespace admin appeared to reach the account's S3 data. An instance is scoped to
// the bundle's account_id, as cloudnet scopes it.
//
// An instance's role comes from its instance profile, and EC2 reports only the profile.
// The profile's role is read from aws.iam-profile resources (or an InstanceProfileList on
// a role) when the export has them. Without them the role is guessed to share the
// profile's name - true of a profile the console creates, often false of one Terraform or
// CloudFormation creates - and that join is marked as inferred, at half the confidence.
// It used to be taken as fact, with the profile's name read as the role's: an instance
// whose profile was named differently reached a role nobody had defined, and no route.
package custodian

import (
	"cmp"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type bundle struct {
	Provider  string `json:"provider"`
	AccountID string `json:"account_id"`
	// Region is the Region the bundle was exported from, when it is one Region's
	// export. A resource's own ARN takes precedence.
	Region   string         `json:"region"`
	Policies []policyResult `json:"policies"`
}

// policyResult is one Custodian policy's resources.json, with the resource type it ran on.
type policyResult struct {
	Policy    string           `json:"policy"`
	Resource  string           `json:"resource"` // e.g. "aws.ec2", "aws.iam-role"
	Resources []map[string]any `json:"resources"`
}

type Collector struct{}

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return "custodian" }

func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	var b bundle
	if err := ingestion.Decode(r, ingestion.Document(&b, "policies")); err != nil {
		return nil, fmt.Errorf("decode custodian bundle: %w", err)
	}
	// The account may come with the bundle or with the request. Where the two differ, one of
	// them would file these resources under an account they are not in.
	if b.AccountID != "" && opts.Account != "" && b.AccountID != opts.Account {
		return nil, fmt.Errorf("custodian bundle: its account_id is %q and the account given with it is %q", b.AccountID, opts.Account)
	}
	b.AccountID = cmp.Or(b.AccountID, opts.Account)

	g := &builder{nodes: map[string]ontology.Node{}, appOf: map[string]string{}, regionOf: map[string]string{},
		account: b.AccountID, region: b.Region, profileRole: map[string]string{}}
	// The account's Block Public Access settings bear on every bucket in it, so they are
	// read before any bucket is judged, wherever the account's policy sits in the bundle.
	g.accountBlock = accountPublicAccessBlock(b.AccountID, b.Policies)
	ignored := map[string]int{}
	for _, pol := range b.Policies {
		for _, res := range pol.Resources {
			switch strings.ToLower(pol.Resource) {
			case "aws.ec2", "ec2", "vm":
				g.ec2(res)
			case "aws.iam-role", "iam-role", "iam":
				g.iamRole(res)
			case "aws.iam-profile", "iam-profile", "instance-profile":
				g.iamProfile(res)
			case "aws.s3", "s3", "bucket":
				g.bucket(res)
			case "aws.rds", "rds", "database":
				g.database(res)
			// aws.app-elb is what Cloud Custodian calls application and network load
			// balancers; aws.elb is the classic kind. aws.elbv2 is no Custodian resource,
			// kept because bundles assembled by hand from these docs used it.
			case "aws.app-elb", "app-elb", "aws.elb", "elb", "aws.elbv2", "loadbalancer":
				g.loadBalancer(res)
			case "aws.account", "account": // read above
			default:
				ignored[cmp.Or(pol.Resource, "(no type given)")]++
			}
		}
	}
	if opts.Notes != nil {
		opts.Notes.Ignored = ignored
	}
	g.linkInstanceRoles() // after every policy: the profiles may come after the instances
	g.inferEdges()

	return []ontology.Event{{
		Source:     c.Source(),
		Kind:       ontology.KindAsset,
		ObservedAt: time.Now().UTC(),
		Nodes:      g.nodeSlice(),
		Edges:      g.edges,
	}}, nil
}

// builder accumulates nodes (deduped, stubs upgraded) and edges.
type builder struct {
	nodes map[string]ontology.Node
	edges []ontology.Edge
	appOf map[string]string // node id -> `app` tag, for LB→EC2 inference
	// regionOf is the Region of a load balancer or instance when the export says it:
	// a load balancer only routes to instances in its own Region.
	regionOf map[string]string
	lbs      []string // load-balancer node ids
	vms      []string // EC2 node ids
	admin    []string // admin-role node ids

	account     string            // the bundle's account_id, "" when it has none
	region      string            // the bundle's region, "" when it has none
	profileRole map[string]string // instance-profile ARN (and name) -> role ARN
	pending     []instanceLink    // instances whose role is resolved once every policy is read
	// accountBlock is the account's S3 Block Public Access settings, from an aws.account
	// resource in the bundle; empty when the export does not carry them.
	accountBlock map[string]bool
}

// instanceLink is an instance and the instance profile it runs with, waiting for the
// profile's role to be known.
type instanceLink struct {
	vm, profileARN, profileName string
	// httpTokens is the instance's IMDS setting, which decides how cheaply a foothold
	// on it becomes the role's credentials.
	httpTokens string
}

func (b *builder) upsert(n ontology.Node) {
	if existing, ok := b.nodes[n.ID]; ok {
		// Merge: keep existing props, overlay new, prefer a real name.
		for k, v := range n.Properties {
			if existing.Properties == nil {
				existing.Properties = map[string]any{}
			}
			existing.Properties[k] = v
		}
		if n.Name != "" {
			existing.Name = n.Name
		}
		b.nodes[n.ID] = existing
		return
	}
	b.nodes[n.ID] = n
}

func (b *builder) edge(t ontology.EdgeType, from, to string, p float64) {
	b.edges = append(b.edges, ontology.Edge{Type: t, From: from, To: to, ExploitProbability: p})
}

func (b *builder) nodeSlice() []ontology.Node {
	out := make([]ontology.Node, 0, len(b.nodes))
	for _, n := range b.nodes {
		out = append(out, n)
	}
	return out
}

// inferEdges adds the relationships flat exports don't state directly.
func (b *builder) inferEdges() {
	// LB routes to every EC2 sharing its `app` tag.
	for _, lb := range b.lbs {
		app := b.appOf[lb]
		if app == "" {
			continue
		}
		for _, vm := range b.vms {
			if strings.EqualFold(b.appOf[vm], app) && sameRegion(b.regionOf[lb], b.regionOf[vm]) {
				b.edge(ontology.EdgeRoutesTo, lb, vm, 0.9)
			}
		}
	}
	// AdministratorAccess reaches everything: connect admin roles to every
	// crown-jewel data store observed in the same export.
	for _, role := range b.admin {
		for id, n := range b.nodes {
			if (n.Label == ontology.LabelBucket || n.Label == ontology.LabelDatabase) &&
				n.Bool(ontology.PropCrownJewel) {
				b.edge(ontology.EdgeHasPermission, role, id, 0.7)
			}
		}
	}
}

func (b *builder) ec2(r map[string]any) {
	id := str(r["InstanceId"])
	if id == "" {
		return
	}
	tg := tags(r)
	nodeID := ontology.ScopedID(ontology.LabelVirtualMachine, b.account, id)
	props := map[string]any{ontology.PropARN: str(r["Arn"]), "instance_id": id}
	if b.account != "" {
		props[ontology.PropAccount] = b.account
	}
	// This verdict and those of the other resources are written either way, so what was closed
	// is retracted by the next export - and only where the field that decides came: an export
	// without it says nothing.
	if ip, read := publicIP(r); read {
		props[ontology.PropInternetExposed] = ip != ""
		props["public_ip"] = ip
	}
	if app := tg["app"]; app != "" {
		props["app"] = app
		b.appOf[nodeID] = app
	}
	ingestion.MarkCrownJewelFromTags(props, tg)
	b.upsert(ontology.Node{ID: nodeID, Label: ontology.LabelVirtualMachine, Name: nameFrom(tg, id), Properties: props})
	b.vms = append(b.vms, nodeID)
	placement, _ := r["Placement"].(map[string]any)
	if region := cmp.Or(ingestion.RegionFromZone(str(placement["AvailabilityZone"])), b.region); region != "" {
		b.regionOf[nodeID] = region
	}

	if arn, name := instanceProfile(r); name != "" {
		tokens, _ := r["MetadataOptions"].(map[string]any)
		b.pending = append(b.pending, instanceLink{vm: nodeID, profileARN: arn, profileName: name,
			httpTokens: str(tokens["HttpTokens"])})
	}
}

// publicIP is an instance's public address, or that of one of its interfaces, and whether the
// export says which it has: AWS leaves the field out where there is none, and lists the
// interfaces either way.
func publicIP(r map[string]any) (ip string, read bool) {
	ip = str(r["PublicIpAddress"])
	for _, raw := range slice(r["NetworkInterfaces"]) {
		ni, _ := raw.(map[string]any)
		association, _ := ni["Association"].(map[string]any)
		ip = cmp.Or(ip, str(association["PublicIp"]))
	}
	return ip, ip != "" || r["NetworkInterfaces"] != nil
}

// profileNameConfidence is how far the name convention is trusted when the export says
// nothing about a profile's role: as likely as not, since the console keeps the names
// equal and infrastructure-as-code often does not.
const profileNameConfidence = 0.5

// linkInstanceRoles joins each instance to the role its profile carries: the role the
// export names when it has the profile, otherwise the role that shares the profile's name,
// marked as an inferred join at half the probability. The probability is the one the
// network source gives the same step, from the same IMDS setting.
func (b *builder) linkInstanceRoles() {
	for _, l := range b.pending {
		p := ingestion.IMDSAssumeProb(l.httpTokens)
		if arn := cmp.Or(b.profileRole[l.profileARN], b.profileRole[l.profileName]); arn != "" {
			b.edge(ontology.EdgeAssumes, l.vm, b.roleNode(arn, ""), p)
			continue
		}
		account := cmp.Or(ingestion.AccountFromARN(l.profileARN), b.account)
		roleID := b.roleNode(roleARN(account, l.profileName), l.profileName)
		b.edges = append(b.edges, ontology.Edge{
			Type: ontology.EdgeAssumes, From: l.vm, To: roleID,
			ExploitProbability: p * profileNameConfidence,
			Properties: map[string]any{
				ontology.PropResolutionMethod:     "instance-profile-name",
				ontology.PropResolutionConfidence: profileNameConfidence,
			},
		})
	}
}

// roleNode returns the id of the role with this ARN, adding a node for it when the export
// did not list the role itself.
func (b *builder) roleNode(arn, name string) string {
	id := ontology.NewID(ontology.LabelIAMRole, arn)
	if _, ok := b.nodes[id]; !ok {
		if name == "" {
			name = arn[strings.LastIndex(arn, "/")+1:]
		}
		props := map[string]any{}
		if acct := ingestion.AccountFromARN(arn); acct != "" {
			props[ontology.PropAccount] = acct
		}
		b.nodes[id] = ontology.Node{ID: id, Label: ontology.LabelIAMRole, Name: name, Properties: props}
	}
	return id
}

// roleARN is the ARN of a role with no path, the one AWS gives a role created without one.
// It stands in for a role the export names but gives no Arn for.
func roleARN(account, name string) string {
	return "arn:aws:iam::" + account + ":role/" + name
}

func (b *builder) iamRole(r map[string]any) {
	roleName := str(r["RoleName"])
	if roleName == "" {
		return
	}
	arn := str(r["Arn"])
	if arn == "" {
		arn = roleARN(b.account, roleName)
	}
	nodeID := ontology.NewID(ontology.LabelIAMRole, arn)
	props := map[string]any{ontology.PropARN: str(r["Arn"])}
	if acct := cmp.Or(ingestion.AccountFromARN(arn), b.account); acct != "" {
		props[ontology.PropAccount] = acct
	}
	// GetAccountAuthorizationDetails lists a role's instance profiles; take them when a
	// role arrives in that shape.
	for _, ip := range slice(r["InstanceProfileList"]) {
		if m, ok := ip.(map[string]any); ok {
			b.mapProfile(str(m["Arn"]), str(m["InstanceProfileName"]), arn)
		}
	}
	// An admin role is itself a crown jewel: owning it is owning the account.
	// Only a report that lists all of a role's policies can say that it is none.
	if admin := hasAdminPolicy(r); admin || r["AttachedManagedPolicies"] != nil || r["c7n:AttachedPolicies"] != nil {
		props[ontology.PropCrownJewel] = admin
		props["admin"] = admin
		if admin {
			b.admin = append(b.admin, nodeID)
		}
	}
	b.upsert(ontology.Node{ID: nodeID, Label: ontology.LabelIAMRole, Name: roleName, Properties: props})
}

// iamProfile reads an instance profile (Custodian's aws.iam-profile: ListInstanceProfiles)
// and the role it carries - at most one, by AWS's own rule.
func (b *builder) iamProfile(r map[string]any) {
	for _, ro := range slice(r["Roles"]) {
		m, ok := ro.(map[string]any)
		if !ok {
			continue
		}
		arn := str(m["Arn"])
		if arn == "" && str(m["RoleName"]) != "" {
			arn = roleARN(cmp.Or(ingestion.AccountFromARN(str(r["Arn"])), b.account), str(m["RoleName"]))
		}
		if arn != "" {
			b.mapProfile(str(r["Arn"]), str(r["InstanceProfileName"]), arn)
			return
		}
	}
}

func (b *builder) mapProfile(profileARN, profileName, roleARN string) {
	if profileARN != "" {
		b.profileRole[profileARN] = roleARN
	}
	if profileName != "" {
		b.profileRole[profileName] = roleARN
	}
}

func (b *builder) bucket(r map[string]any) {
	name := str(r["Name"])
	if name == "" {
		return
	}
	tg := tags(r)
	props := map[string]any{}
	if b.account != "" {
		props[ontology.PropAccount] = b.account
	}
	// A bucket is public through its ACL or through its policy. ACLs are disabled by
	// default on buckets created since April 2023, so the policy is how a bucket is made
	// public today - and it was not read: a bucket opened by policy looked private.
	//
	// Block Public Access closes either, set on the bucket or on the whole account, and S3
	// applies the stricter of the two, setting by setting. IgnorePublicAcls voids public
	// grants; RestrictPublicBuckets keeps strangers out of a public policy. The other two
	// settings only refuse new public grants and policies, and leave existing ones in
	// force. The account's settings were not read: a bucket an account-wide setting closes
	// was reported open.
	bucketBlock := publicAccessBlock(r, "c7n:PublicAccessBlock", "PublicAccessBlockConfiguration")
	policy, err := ingestion.ParseResourcePolicy(r["Policy"])
	if err != nil {
		props["policy_note"] = "bucket policy not read: " + err.Error()
	}
	aclGranted, aclReadable := publicGrant(r)
	policyReadable, policyWritable := policy.Public(bucketReadActions...), policy.Public(bucketWriteActions...)
	var blockedBy []string
	if aclGranted && (bucketBlock["IgnorePublicAcls"] || b.accountBlock["IgnorePublicAcls"]) {
		aclGranted, aclReadable = false, false
		blockedBy = append(blockedBy, blockLevel(bucketBlock, b.accountBlock, "IgnorePublicAcls"))
	}
	if (policyReadable || policyWritable) && (bucketBlock["RestrictPublicBuckets"] || b.accountBlock["RestrictPublicBuckets"]) {
		policyReadable, policyWritable = false, false
		blockedBy = append(blockedBy, blockLevel(bucketBlock, b.accountBlock, "RestrictPublicBuckets"))
	}
	exposed := aclGranted || policyReadable || policyWritable
	// Written either way, so a bucket that is closed - by its owner, or by a Block Public
	// Access setting turned on later - is retracted on the next export rather than kept
	// open by what an earlier one said.
	props[ontology.PropNetworkExposed] = exposed
	// A public READ grant hands the data to anyone: the bucket is not a door into the
	// estate but already open, and a crown jewel that is open is compromised as it stands.
	// A write-only grant is exposure, not disclosure.
	props[ontology.PropPublicAccess] = aclReadable || policyReadable
	props["public_via"] = ""
	props["public_blocked_by"] = strings.Join(blockedBy, "; ")
	if exposed {
		props[ontology.PropInternetExposed] = true
		switch {
		case policyReadable || policyWritable:
			props["public_via"] = "bucket policy"
		default:
			props["public_via"] = "acl"
		}
	}
	if app := tg["app"]; app != "" {
		props["app"] = app
	}
	ingestion.MarkCrownJewelFromTags(props, tg)
	props[ontology.PropTaggedNotSensitive] = ingestion.NotSensitiveFromTags(tg)
	id := ontology.NewID(ontology.LabelBucket, name)
	b.upsert(ontology.Node{ID: id, Label: ontology.LabelBucket, Name: name, Properties: props})

	// The roles and users the policy names - often in other accounts - reach the data
	// whatever their own policies say: the access lives on the bucket.
	for _, arn := range policy.Grantees(append(append([]string(nil), bucketReadActions...), bucketWriteActions...)...) {
		from := ontology.NewID(ontology.LabelUser, arn)
		if strings.Contains(arn, ":user/") {
			b.upsert(ontology.Node{ID: from, Label: ontology.LabelUser, Name: arn[strings.LastIndex(arn, "/")+1:],
				Properties: map[string]any{ontology.PropARN: arn}})
		} else {
			from = b.roleNode(arn, "")
			b.nodes[from].Properties[ontology.PropARN] = arn
		}
		b.edge(ontology.EdgeHasPermission, from, id, bucketPolicyGrantProb)
	}
}

// What reading and writing a bucket's objects take, as a policy names them.
var (
	bucketReadActions  = []string{"s3:GetObject"}
	bucketWriteActions = []string{"s3:PutObject"}
)

// bucketPolicyGrantProb is a principal the bucket policy names using that access: one
// call, with no exploit, so it scores as a granted permission does elsewhere.
const bucketPolicyGrantProb = 0.7

// publicAccessBlock reads the Block Public Access settings that are on, from whichever of
// keys the resource carries them under: a bucket's as Custodian annotates them
// (c7n:PublicAccessBlock), an account's as its s3-public-block filter does
// (c7n:s3-public-block), or either as the GetPublicAccessBlock APIs return them
// (PublicAccessBlockConfiguration).
func publicAccessBlock(r map[string]any, keys ...string) map[string]bool {
	out := map[string]bool{}
	for _, key := range keys {
		cfg, _ := r[key].(map[string]any)
		for k, v := range cfg {
			if on, ok := v.(bool); ok && on {
				out[k] = true
			}
		}
	}
	return out
}

// accountPublicAccessBlock finds the account's Block Public Access settings among the
// bundle's aws.account resources. A Custodian export is one account's, so the settings of
// an account resource naming another account do not apply to its buckets. Without an
// account_id on the bundle, the settings apply only when exactly one account is described:
// with several there is no telling which owns the buckets, and none is applied - erring
// toward reporting a bucket open.
func accountPublicAccessBlock(account string, policies []policyResult) map[string]bool {
	var found []map[string]bool
	for _, pol := range policies {
		if r := strings.ToLower(pol.Resource); r != "aws.account" && r != "account" {
			continue
		}
		for _, res := range pol.Resources {
			if id := str(res["account_id"]); account != "" && id != "" && id != account {
				continue
			}
			found = append(found, publicAccessBlock(res, "c7n:s3-public-block", "PublicAccessBlockConfiguration"))
		}
	}
	if len(found) != 1 && account == "" {
		return map[string]bool{}
	}
	out := map[string]bool{}
	for _, f := range found {
		for k := range f {
			out[k] = true
		}
	}
	return out
}

// blockLevel names where a Block Public Access setting that closes a bucket is set.
func blockLevel(bucket, account map[string]bool, setting string) string {
	switch {
	case bucket[setting] && account[setting]:
		return setting + " (bucket and account)"
	case account[setting]:
		return setting + " (account)"
	default:
		return setting + " (bucket)"
	}
}

func (b *builder) database(r map[string]any) {
	id := cmp.Or(str(r["DBInstanceIdentifier"]), str(r["Name"]))
	if id == "" {
		return
	}
	tg := tags(r)
	props := map[string]any{}
	if b.account != "" {
		props[ontology.PropAccount] = b.account
	}
	region := cmp.Or(ingestion.RegionFromARN(str(r["DBInstanceArn"])), b.region)
	if region != "" {
		props["region"] = region
	}
	if public := r["PubliclyAccessible"]; public != nil { // real RDS field
		props[ontology.PropInternetExposed] = boolish(public)
	}
	if app := tg["app"]; app != "" {
		props["app"] = app
	}
	ingestion.MarkCrownJewelFromTags(props, tg)
	props[ontology.PropTaggedNotSensitive] = ingestion.NotSensitiveFromTags(tg)
	// An RDS identifier, like a load balancer's name, is unique only within one account
	// and Region: prod-db in two accounts, or in two Regions of one account, is two
	// databases, and keyed by name they were one, with each other's exposure,
	// classification and routes. The Region comes from the resource's ARN, else from
	// the bundle; buckets stay unscoped, since their names are unique across AWS.
	b.upsert(ontology.Node{ID: ingestion.RegionalID(ontology.LabelDatabase, b.account, region, id), Label: ontology.LabelDatabase, Name: id, Properties: props})
}

func (b *builder) loadBalancer(r map[string]any) {
	name := cmp.Or(str(r["LoadBalancerName"]), str(r["Name"]))
	if name == "" {
		return
	}
	tg := tags(r)
	region := cmp.Or(ingestion.RegionFromARN(str(r["LoadBalancerArn"])), b.region)
	nodeID := ingestion.RegionalID(ontology.LabelLoadBalancer, b.account, region, name) // unique per account and Region, see database
	props := map[string]any{}
	if b.account != "" {
		props[ontology.PropAccount] = b.account
	}
	if region != "" {
		props["region"] = region
		b.regionOf[nodeID] = region
	}
	if scheme := str(r["Scheme"]); scheme != "" {
		props[ontology.PropInternetExposed] = strings.EqualFold(scheme, "internet-facing")
	}
	if app := tg["app"]; app != "" {
		props["app"] = app
		b.appOf[nodeID] = app
	}
	b.upsert(ontology.Node{ID: nodeID, Label: ontology.LabelLoadBalancer, Name: name, Properties: props})
	b.lbs = append(b.lbs, nodeID)
}

// ── value helpers (Custodian dicts are heterogeneous) ───────────────

func str(v any) string {
	s, _ := v.(string)
	return s
}

// tags flattens AWS tag lists ({"Key","Value"} under "Tags" or RDS "TagList")
// into a lowercase-keyed map.
func tags(r map[string]any) map[string]string {
	out := map[string]string{}
	for _, field := range []string{"Tags", "TagList"} {
		for _, raw := range slice(r[field]) {
			t, _ := raw.(map[string]any)
			if k := str(t["Key"]); k != "" {
				out[strings.ToLower(k)] = str(t["Value"])
			}
		}
	}
	return out
}

func nameFrom(tags map[string]string, fallback string) string {
	if v := tags["name"]; v != "" {
		return v
	}
	return fallback
}

// hasAdminPolicy reports whether the role has the AdministratorAccess managed policy
// attached. Custodian lists a role without its policies; its has-specific-managed-policy
// filter adds them, all of them (c7n:AttachedPolicies) and the ones it looked for
// (c7n:MatchedPolicies). AttachedManagedPolicies is where GetAccountAuthorizationDetails has
// them. An entry is {PolicyName, PolicyArn}, or the ARN alone.
func hasAdminPolicy(r map[string]any) bool {
	for _, field := range []string{"AttachedManagedPolicies", "c7n:AttachedPolicies", "c7n:MatchedPolicies"} {
		for _, raw := range slice(r[field]) {
			p, _ := raw.(map[string]any)
			if strings.EqualFold(str(p["PolicyName"]), "AdministratorAccess") ||
				strings.HasSuffix(cmp.Or(str(p["PolicyArn"]), str(raw)), "policy/AdministratorAccess") {
				return true
			}
		}
	}
	return false
}

// publicGrant reports whether the bucket ACL grants anything to everyone - the classic
// public-bucket signal, Acl.Grants[].Grantee.URI ending in /AllUsers, or in
// /AuthenticatedUsers, which is any AWS account in the world rather than the owner's -
// and whether one of those grants lets them read the objects (READ or FULL_CONTROL).
func publicGrant(r map[string]any) (granted, readable bool) {
	acl, _ := r["Acl"].(map[string]any)
	for _, raw := range slice(acl["Grants"]) {
		g, _ := raw.(map[string]any)
		grantee, _ := g["Grantee"].(map[string]any)
		uri := str(grantee["URI"])
		if !strings.HasSuffix(uri, "/AllUsers") && !strings.HasSuffix(uri, "/AuthenticatedUsers") {
			continue
		}
		granted = true
		switch strings.ToUpper(str(g["Permission"])) {
		case "READ", "FULL_CONTROL":
			readable = true
		}
	}
	return granted, readable
}

// instanceProfile returns the ARN and the name of an instance's profile. EC2 reports it as
// {"Arn": ".../instance-profile/NAME", "Id": ...}; a flattened export may give the name
// alone. It is the PROFILE's name: the role inside it can be named anything.
func instanceProfile(r map[string]any) (arn, name string) {
	switch p := r["IamInstanceProfile"].(type) {
	case string:
		if strings.HasPrefix(p, "arn:") {
			return p, p[strings.LastIndex(p, "/")+1:]
		}
		return "", p
	case map[string]any:
		arn := str(p["Arn"])
		return arn, arn[strings.LastIndex(arn, "/")+1:]
	}
	return "", ""
}

func slice(v any) []any {
	s, _ := v.([]any)
	return s
}

func boolish(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	default:
		return false
	}
}

// sameRegion reports whether a load balancer and an instance can be in one Region. An
// unknown Region matches anything, as before Regions were read; a Local Zone or
// Wavelength zone (us-west-2-lax-1) belongs to its parent Region.
func sameRegion(a, b string) bool {
	return a == "" || b == "" || a == b || strings.HasPrefix(a, b+"-") || strings.HasPrefix(b, a+"-")
}

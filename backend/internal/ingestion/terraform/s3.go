package terraform

import (
	"sort"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
)

// S3, in the shape of a Cloud Custodian export, which is how the engine reads buckets: per
// bucket its tags, its policy, its Block Public Access settings and its ACL, and the
// account's own Block Public Access settings when the configuration sets them.

type custodianBundle struct {
	AccountID string          `json:"account_id,omitempty"`
	Policies  []custodianPart `json:"policies"`
}

type custodianPart struct {
	Policy    string           `json:"policy"`
	Resource  string           `json:"resource"`
	Resources []map[string]any `json:"resources"`
}

var blockKeys = map[string]string{
	"block_public_acls":       "BlockPublicAcls",
	"ignore_public_acls":      "IgnorePublicAcls",
	"block_public_policy":     "BlockPublicPolicy",
	"restrict_public_buckets": "RestrictPublicBuckets",
}

func (p *Plan) s3(v View) (custodianBundle, []string) {
	b := custodianBundle{AccountID: p.Account}
	var notes []string
	buckets := map[string]map[string]any{}
	var order []string
	bucket := func(name string) map[string]any {
		if r, ok := buckets[name]; ok {
			return r
		}
		r := map[string]any{"Name": name}
		buckets[name] = r
		order = append(order, name)
		return r
	}
	// What a resource of either view writes of a bucket: its policy, its ACL.
	written := map[[2]string]bool{}
	for _, view := range []View{Prior, Planned} {
		for _, r := range p.Resources(view, "aws_s3_bucket_policy", "aws_s3_bucket_acl") {
			if r.Managed() {
				name, _ := p.Single(view, r, "bucket") // unsettled: noted below
				written[[2]string{r.Type, name}] = true
			}
		}
	}
	for _, r := range p.Resources(v, "aws_s3_bucket") {
		if !r.Managed() {
			continue
		}
		name := p.nameOf(v, r)
		res := bucket(name)
		tags, settled := p.Tags(v, r)
		if tags != nil {
			res["Tags"] = tagList(tags)
		}
		if !settled {
			notes = append(notes, r.Address+": its tags are known only after apply")
		}
		// The bucket's own attributes: from the provider versions that wrote a policy and an
		// ACL there, or, where the configuration writes none, the policy and the grants the
		// bucket had when the plan was made. Of what an aws_s3_bucket_policy or an
		// aws_s3_bucket_acl writes, that resource says what it will be.
		if p.configured(r, "policy") || !written[[2]string{"aws_s3_bucket_policy", name}] {
			if s, settled := p.Single(v, r, "policy"); s != "" {
				res["Policy"] = s
			} else if !settled {
				notes = append(notes, r.Address+": its policy is known only after apply")
			}
		}
		var grants []any
		if p.configured(r, "acl") {
			acl, settled := p.Single(v, r, "acl")
			if !settled {
				notes = append(notes, r.Address+": the canned ACL it sets is known only after apply")
			}
			grants = cannedGrants(acl)
		} else if p.configured(r, "grant") || !written[[2]string{"aws_s3_bucket_acl", name}] {
			g, settled := p.ownGrants(v, r)
			if !settled {
				notes = append(notes, r.Address+": the grants it sets are known only after apply")
			}
			grants = g
		}
		if len(grants) > 0 {
			res["Acl"] = map[string]any{"Grants": grants}
		}
	}
	for _, r := range p.Resources(v, "aws_s3_bucket_policy") {
		if !r.Managed() {
			continue
		}
		name, settled := p.Single(v, r, "bucket")
		if !settled || name == "" {
			notes = append(notes, r.Address+": the bucket it applies to is known only after apply")
			continue
		}
		res := bucket(name)
		if s, settled := p.Single(v, r, "policy"); settled && s != "" {
			res["Policy"] = s
			continue
		}
		notes = append(notes, r.Address+": the policy of bucket "+name+" is known only after apply")
	}
	for _, r := range p.Resources(v, "aws_s3_bucket_public_access_block") {
		if !r.Managed() {
			continue
		}
		// Block Public Access only takes away: one whose bucket is unsettled is read as not
		// there, which errs toward reporting.
		name, _ := p.Single(v, r, "bucket") // unsettled: dropped
		if name == "" {
			continue
		}
		bucket(name)["c7n:PublicAccessBlock"] = p.publicAccess(v, r)
	}
	for _, r := range p.Resources(v, "aws_s3_bucket_acl") {
		if !r.Managed() {
			continue
		}
		name, settled := p.Single(v, r, "bucket")
		if !settled || name == "" {
			notes = append(notes, r.Address+": the bucket it applies to is known only after apply")
			continue
		}
		acl, settled := p.Single(v, r, "acl")
		if !settled {
			notes = append(notes, r.Address+": the canned ACL it sets is known only after apply")
		}
		grants := cannedGrants(acl)
		if acl == "" && settled {
			g, gNotes := p.aclGrants(v, r)
			grants, notes = append(grants, g...), append(notes, gNotes...)
		}
		if len(grants) > 0 {
			bucket(name)["Acl"] = map[string]any{"Grants": grants}
		}
	}
	part := custodianPart{Policy: "terraform-plan", Resource: "aws.s3", Resources: []map[string]any{}}
	for _, name := range order {
		part.Resources = append(part.Resources, buckets[name])
	}
	b.Policies = append(b.Policies, part)

	for _, r := range p.Resources(v, "aws_s3_account_public_access_block") {
		if !r.Managed() {
			continue
		}
		// As a bucket's: a setting unsettled is read as off, and the block, where the account
		// it applies to is unsettled, as not there - read as this plan's, it could close a
		// route that another account's leaves open.
		acct, settled := p.Single(v, r, "account_id")
		if !settled {
			continue
		}
		if acct == "" {
			acct = p.Account // not written: the provider's own account
		}
		b.Policies = append(b.Policies, custodianPart{Policy: "terraform-plan-account", Resource: "aws.account",
			Resources: []map[string]any{{"account_id": acct, "c7n:s3-public-block": p.publicAccess(v, r)}}})
	}
	return b, notes
}

// publicAccess are the settings of a Block Public Access. One unsettled is read as off,
// which errs toward reporting.
func (p *Plan) publicAccess(v View, r *Resource) map[string]any {
	cfg := map[string]any{}
	for tf, aws := range blockKeys {
		on, _, _ := p.Flag(v, r, tf) // unsettled: off
		cfg[aws] = on
	}
	return cfg
}

// The groups a grant makes a bucket public to: anyone, and any AWS account in the world.
const (
	allUsers           = "http://acs.amazonaws.com/groups/global/AllUsers"
	authenticatedUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

func grant(uri, permission string) map[string]any {
	return map[string]any{
		"Grantee":    map[string]any{"Type": "Group", "URI": uri},
		"Permission": permission,
	}
}

// cannedGrants are the grants of a canned ACL that make a bucket public.
func cannedGrants(acl string) []any {
	switch acl {
	case "public-read":
		return []any{grant(allUsers, "READ")}
	case "public-read-write":
		return []any{grant(allUsers, "READ"), grant(allUsers, "WRITE")}
	case "authenticated-read":
		return []any{grant(authenticatedUsers, "READ")}
	}
	return nil
}

// ownGrants are the grants on a bucket's own attribute that make it public, and whether the
// plan settles them. One whose permissions it does not gives everything.
func (p *Plan) ownGrants(v View, r *Resource) (grants []any, settled bool) {
	n, settled := p.Count(v, r, "grant")
	for i := range n {
		uri, ok := p.Single(v, r, "grant", i, "uri")
		settled = settled && ok
		if !strings.HasSuffix(uri, "/AllUsers") && !strings.HasSuffix(uri, "/AuthenticatedUsers") {
			continue
		}
		perms, _ := p.All(v, r, "grant", i, "permissions") // unsettled: everything
		if len(perms) == 0 {
			perms = []string{"FULL_CONTROL"}
		}
		for _, perm := range perms {
			grants = append(grants, grant(uri, perm))
		}
	}
	return grants, settled
}

// letIn is a session of a role that a bucket's policy lets read or write the bucket.
type letIn struct{ bucket, session string }

// sessions are those the policies of the buckets let in.
func (b custodianBundle) sessions() []letIn {
	var out []letIn
	for _, part := range b.Policies {
		for _, r := range part.Resources {
			name, _ := r["Name"].(string)
			pol, err := ingestion.ParseResourcePolicy(r["Policy"])
			if err != nil {
				continue // which the feed refuses too
			}
			for _, session := range pol.Sessions("s3:GetObject", "s3:PutObject") {
				out = append(out, letIn{name, session})
			}
		}
	}
	return out
}

// blocked are the settings of Block Public Access that keep strangers out of what is public
// already, by whom they protect: the account, or a bucket. The other two only refuse what
// would be made so.
func (b custodianBundle) blocked() (accounts, buckets map[string]map[string]bool) {
	accounts, buckets = map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, part := range b.Policies {
		for _, r := range part.Resources {
			of, name, key := buckets, r["Name"], "c7n:PublicAccessBlock"
			if part.Resource == "aws.account" {
				of, name, key = accounts, r["account_id"], "c7n:s3-public-block"
			}
			id, _ := name.(string)
			cfg, held := r[key].(map[string]any)
			if !held {
				continue
			}
			on := map[string]bool{}
			for _, k := range []string{"IgnorePublicAcls", "RestrictPublicBuckets"} {
				on[k], _ = cfg[k].(bool)
			}
			of[id] = on
		}
	}
	return accounts, buckets
}

// lifted are the settings on before that are not after.
func lifted(before, after map[string]bool) []string {
	var out []string
	for k, on := range before {
		if on && !after[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// aclGrants are the grants of an aws_s3_bucket_acl that sets no canned ACL, to the groups
// that make a bucket public, and what it cannot settle of them. Its access control policy
// is then the configuration's, grants and all - AWS fills the policy only for a canned ACL
// - so grants known only after apply were written in a dynamic block, which the plan leaves
// out, and are noted. A permission known only after apply reads as FULL_CONTROL: everything
// a grant gives, the most it can be.
func (p *Plan) aclGrants(v View, r *Resource) (grants []any, notes []string) {
	// Settled or not as Count says, which takes them for AWS's where the plan shows none: an
	// element the plan holds is the configuration's, what is in it read field by field.
	n, _ := p.Count(v, r, "access_control_policy", 0, "grant")
	if n == 0 && !p.Known(v, r, "access_control_policy", 0, "grant") {
		notes = append(notes, r.Address+": the grants it sets are known only after apply")
	}
	for i := range n {
		uri, settled := p.Single(v, r, "access_control_policy", 0, "grant", i, "grantee", 0, "uri")
		if !settled {
			notes = append(notes, r.Address+": a grant it sets is known only after apply")
			continue
		}
		if !strings.HasSuffix(uri, "/AllUsers") && !strings.HasSuffix(uri, "/AuthenticatedUsers") {
			continue
		}
		perm, settled := p.Single(v, r, "access_control_policy", 0, "grant", i, "permission")
		if !settled {
			perm = "FULL_CONTROL"
		}
		grants = append(grants, grant(uri, perm))
	}
	return grants, notes
}

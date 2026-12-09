package terraform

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
	for _, r := range p.Resources(v, "aws_s3_bucket") {
		if !r.Managed() {
			continue
		}
		res := bucket(p.nameOf(v, r))
		tags, settled := p.Tags(v, r)
		if tags != nil {
			res["Tags"] = tagList(tags)
		}
		if !settled {
			notes = append(notes, r.Address+": its tags are known only after apply")
		}
		// The bucket's own policy attribute, from the provider versions that wrote it
		// there; aws_s3_bucket_policy below wins when both are set.
		if cfg := p.configOf(r); cfg != nil {
			if _, configured := cfg.Expressions["policy"]; configured {
				if s, settled := p.Single(v, r, "policy"); s != "" {
					res["Policy"] = s
				} else if !settled {
					notes = append(notes, r.Address+": its policy is known only after apply")
				}
			}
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
		// Block Public Access only takes away: one whose bucket, or a setting, is unsettled
		// is read as not there, or the setting as off, which errs toward reporting.
		name, _ := p.Single(v, r, "bucket") // unsettled: dropped
		if name == "" {
			continue
		}
		res := bucket(name)
		cfg := map[string]any{}
		for tf, aws := range blockKeys {
			on, _, _ := p.Flag(v, r, tf) // unsettled: off
			cfg[aws] = on
		}
		res["c7n:PublicAccessBlock"] = cfg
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
		var grants []any
		acl, settled := p.Single(v, r, "acl")
		if !settled {
			notes = append(notes, r.Address+": the canned ACL it sets is known only after apply")
		}
		switch acl {
		case "public-read":
			grants = append(grants, grant("READ"))
		case "public-read-write":
			grants = append(grants, grant("READ"), grant("WRITE"))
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
		cfg := map[string]any{}
		for tf, aws := range blockKeys {
			on, _, _ := p.Flag(v, r, tf) // unsettled: off
			cfg[aws] = on
		}
		b.Policies = append(b.Policies, custodianPart{Policy: "terraform-plan-account", Resource: "aws.account",
			Resources: []map[string]any{{"account_id": acct, "c7n:s3-public-block": cfg}}})
	}
	return b, notes
}

func grant(permission string) map[string]any {
	return map[string]any{
		"Grantee":    map[string]any{"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
		"Permission": permission,
	}
}

package terraform

import (
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The IAM feed, in the shape of `aws iam get-account-authorization-details`: the roles and
// users the configuration defines or attaches policies to, with their trust policies,
// inline policies, attached policies and permissions boundaries, and the managed policies
// whose documents the plan carries.

type iamBundle struct {
	UserDetailList  []iamUser   `json:"UserDetailList"`
	GroupDetailList []any       `json:"GroupDetailList"`
	RoleDetailList  []iamRole   `json:"RoleDetailList"`
	Policies        []iamPolicy `json:"Policies"`
}

type iamRole struct {
	RoleName                 string       `json:"RoleName"`
	Arn                      string       `json:"Arn"`
	AssumeRolePolicyDocument any          `json:"AssumeRolePolicyDocument"`
	AttachedManagedPolicies  []attached   `json:"AttachedManagedPolicies"`
	RolePolicyList           []inline     `json:"RolePolicyList"`
	Tags                     []tag        `json:"Tags,omitempty"`
	PermissionsBoundary      *boundaryRef `json:"PermissionsBoundary,omitempty"`
	managed                  bool         // the configuration defines it
}

type iamUser struct {
	UserName                string       `json:"UserName"`
	Arn                     string       `json:"Arn"`
	AttachedManagedPolicies []attached   `json:"AttachedManagedPolicies"`
	UserPolicyList          []inline     `json:"UserPolicyList"`
	PermissionsBoundary     *boundaryRef `json:"PermissionsBoundary,omitempty"`
	managed                 bool
}

type attached struct {
	PolicyName string `json:"PolicyName"`
	PolicyArn  string `json:"PolicyArn"`
}

type inline struct {
	PolicyName     string `json:"PolicyName"`
	PolicyDocument any    `json:"PolicyDocument"`
}

type boundaryRef struct {
	Type string `json:"PermissionsBoundaryType"`
	Arn  string `json:"PermissionsBoundaryArn"`
}

type iamPolicy struct {
	PolicyName        string          `json:"PolicyName"`
	Arn               string          `json:"Arn"`
	DefaultVersionID  string          `json:"DefaultVersionId"`
	PolicyVersionList []policyVersion `json:"PolicyVersionList"`
}

type policyVersion struct {
	Document         any    `json:"Document"`
	VersionID        string `json:"VersionId"`
	IsDefaultVersion bool   `json:"IsDefaultVersion"`
}

// awsManaged are the documents of the AWS managed policies that hand out what the
// escalation table looks for, so a plan that attaches one is read as granting it, and of the
// one that takes everything away. Their text lives in AWS, not in the plan, and these are
// the parts that matter here. An AWS managed policy not in this table is read as granting
// nothing, unless a live read of the account supplies the real document.
var awsManaged = map[string]string{
	"AWSDenyAll":          `{"Version":"2012-10-17","Statement":[{"Sid":"DenyAll","Effect":"Deny","Action":["*"],"Resource":"*"}]}`,
	"AdministratorAccess": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
	"IAMFullAccess":       `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:*","organizations:DescribeAccount","organizations:DescribeOrganization","organizations:DescribeOrganizationalUnit","organizations:DescribePolicy","organizations:ListChildren","organizations:ListParents","organizations:ListPoliciesForTarget","organizations:ListRoots","organizations:ListPolicies","organizations:ListTargetsForPolicy"],"Resource":"*"}]}`,
	"PowerUserAccess":     `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"},{"Effect":"Allow","Action":["iam:CreateServiceLinkedRole","iam:DeleteServiceLinkedRole","iam:ListRoles","organizations:DescribeOrganization","account:ListRegions","account:GetAccountInformation"],"Resource":"*"}]}`,
}

// awsManagedName is the name of a policy AWS manages, its path before it, from the ARN it has
// in any partition: arn:aws:iam::aws:policy/AdministratorAccess, or arn:aws-us-gov:….
func awsManagedName(arn string) (name string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[2] != "iam" || parts[4] != "aws" {
		return "", false
	}
	return strings.CutPrefix(parts[5], "policy/")
}

// writtenOnRole are, of a state, the inline policies and the attachments the configuration
// writes on a role as resources of their own, by the role's name and the policy's name or
// ARN - and, of the state the plan leads to, those it wrote before it. The role's own
// attributes repeat them as they were when the plan was made; the resource says what they
// will be, and where the plan deletes it, that they are gone.
func (p *Plan) writtenOnRole(v View) map[[2]string]bool {
	out := map[[2]string]bool{}
	for _, view := range upTo(v) {
		for _, r := range p.Resources(view, "aws_iam_role_policy", "aws_iam_role_policy_attachment", "aws_iam_policy_attachment") {
			if !r.Managed() {
				continue
			}
			what, on := "policy_arn", []string{}
			if r.Type == "aws_iam_policy_attachment" {
				on, _ = p.Members(view, r, "roles") // unsettled: there is nothing a role's attributes repeat yet
			} else {
				role, _ := p.Single(view, r, "role") // unsettled: as above
				on = append(on, role)
			}
			if r.Type == "aws_iam_role_policy" {
				what = "name"
			}
			policy, _ := p.Single(view, r, what) // unsettled: as above
			for _, role := range on {
				out[[2]string{roleName(role), policy}] = true
			}
		}
	}
	return out
}

// upTo are the views a state comes after, itself the last.
func upTo(v View) []View {
	if v == Prior {
		return []View{Prior}
	}
	return []View{Prior, v}
}

// iam builds the IAM feed of a view, and notes what it could not read.
func (p *Plan) iam(v View) (iamBundle, []string) {
	b := iamBundle{UserDetailList: []iamUser{}, GroupDetailList: []any{}, RoleDetailList: []iamRole{}, Policies: []iamPolicy{}}
	var notes []string
	// Attachments whose principals or policies the plan does not settle (Members), and
	// may be more than they will be: judged once every policy's document is read.
	type looseAttachment struct {
		note     string
		policies []string
	}
	var loose []looseAttachment
	roles := map[string]*iamRole{} // by ARN
	var roleOrder []string
	role := func(arn, name string) *iamRole {
		if r, ok := roles[arn]; ok {
			return r
		}
		r := &iamRole{RoleName: name, Arn: arn, AttachedManagedPolicies: []attached{}, RolePolicyList: []inline{}}
		roles[arn] = r
		roleOrder = append(roleOrder, arn)
		return r
	}
	users := map[string]*iamUser{}
	var userOrder []string
	user := func(arn, name string) *iamUser {
		if u, ok := users[arn]; ok {
			return u
		}
		u := &iamUser{UserName: name, Arn: arn, AttachedManagedPolicies: []attached{}, UserPolicyList: []inline{}}
		users[arn] = u
		userOrder = append(userOrder, arn)
		return u
	}
	doc := func(owner *Resource, attr, what string) (any, bool) {
		s, settled := p.Single(v, owner, attr)
		if !settled {
			notes = append(notes, owner.Address+": "+what+" is known only after apply")
			return nil, false
		}
		if s == "" {
			return nil, false
		}
		var d any
		if err := json.Unmarshal([]byte(s), &d); err != nil {
			notes = append(notes, owner.Address+": "+what+" is not valid JSON")
			return nil, false
		}
		return d, true
	}

	written := p.writtenOnRole(v)
	for _, r := range p.Resources(v, "aws_iam_role") {
		if !r.Managed() {
			continue
		}
		name := p.nameOf(v, r)
		rr := role(p.arnOf(v, r), name)
		rr.managed = true
		if d, ok := doc(r, "assume_role_policy", "its trust policy"); ok {
			rr.AssumeRolePolicyDocument = d
		}
		// A boundary caps, and never grants: unsettled, the role reads as having none, which
		// errs toward reporting.
		if pb, _ := p.Single(v, r, "permissions_boundary"); pb != "" {
			rr.PermissionsBoundary = &boundaryRef{Type: "Policy", Arn: pb}
		}
		tags, settled := p.Tags(v, r)
		rr.Tags = tagList(tags)
		if !settled {
			notes = append(notes, r.Address+": its tags are known only after apply")
		}
		// The inline policies the plan holds the role to: written in the role - as they are, or
		// in a dynamic block, which the plan's configuration does not show - or, where it
		// writes none, the ones put on the role otherwise, by aws_iam_role_policy or by hand,
		// which the attribute reflects as the role has them before the plan. The role holds
		// them either way, but for those an aws_iam_role_policy writes, which is read below:
		// one it drops a Deny from has it here still. An empty block, inline_policy {}, holds
		// none. Not shown and known
		// only after apply, the attribute is the provider's to fill, as where the plan creates
		// a role that writes none - or a dynamic block's whose for_each is known only after
		// apply: the plan does not tell them apart (Count).
		n, settled := p.Count(v, r, "inline_policy")
		if !settled {
			notes = append(notes, r.Address+": its inline policies are known only after apply")
		}
		ownInline := p.configured(r, "inline_policy")
		for i := range n {
			called, _ := p.Single(v, r, "inline_policy", i, "name") // unsettled, it is no resource's
			if !ownInline && written[[2]string{name, called}] {
				continue
			}
			text, settled := p.Single(v, r, "inline_policy", i, "policy")
			if text == "" && settled {
				continue // inline_policy {}
			}
			var d any
			if text == "" || json.Unmarshal([]byte(text), &d) != nil {
				notes = append(notes, r.Address+": an inline policy is known only after apply")
				continue
			}
			rr.RolePolicyList = append(rr.RolePolicyList, inline{PolicyName: called, PolicyDocument: d})
		}
		// And the managed policies attached to it, in the same two ways: written in the role,
		// or attached otherwise and read back.
		ownManaged := p.configured(r, "managed_policy_arns")
		arns, settled := p.Members(v, r, "managed_policy_arns")
		for _, arn := range arns {
			if ownManaged || !written[[2]string{name, arn}] {
				rr.AttachedManagedPolicies = append(rr.AttachedManagedPolicies, attached{PolicyName: arn[strings.LastIndex(arn, "/")+1:], PolicyArn: arn})
			}
		}
		if ownManaged {
			// Read short of what it will hold, the list can be missing what grants
			// anything; read past it, only what denies takes away (loose).
			note := r.Address + ": its managed policies are known only after apply"
			switch {
			case !p.Whole(v, r, "managed_policy_arns"):
				notes = append(notes, note)
			case !settled:
				loose = append(loose, looseAttachment{note, arns})
			}
		}
	}
	for _, r := range p.Resources(v, "aws_iam_role_policy") {
		if !r.Managed() {
			continue
		}
		target, settled := p.Single(v, r, "role")
		if !settled || target == "" {
			notes = append(notes, r.Address+": the role it is written on is known only after apply")
			continue
		}
		if a := p.mayName(v, "aws_iam_role", "name", roleName(target)); a != "" {
			notes = append(notes, r.Address+": the role it is written on may be "+a+", whose name is known only after apply")
		}
		rr := role(p.roleARN(v, target), roleName(target))
		if d, ok := doc(r, "policy", "its policy"); ok {
			name, _ := p.Single(v, r, "name") // shown only, settled or not
			rr.RolePolicyList = append(rr.RolePolicyList, inline{PolicyName: name, PolicyDocument: d})
		}
	}
	for _, r := range p.Resources(v, "aws_iam_role_policy_attachment") {
		if !r.Managed() {
			continue
		}
		target, targetSettled := p.Single(v, r, "role")
		pol, polSettled := p.Single(v, r, "policy_arn")
		if !targetSettled || !polSettled || target == "" || pol == "" {
			notes = append(notes, r.Address+": what it attaches, or to which role, is known only after apply")
			continue
		}
		if a := p.mayName(v, "aws_iam_role", "name", roleName(target)); a != "" {
			notes = append(notes, r.Address+": the role it attaches to may be "+a+", whose name is known only after apply")
		}
		rr := role(p.roleARN(v, target), roleName(target))
		rr.AttachedManagedPolicies = append(rr.AttachedManagedPolicies, attached{PolicyName: pol[strings.LastIndex(pol, "/")+1:], PolicyArn: pol})
	}

	// aws_iam_policy_attachment attaches one policy to lists of roles and users at once;
	// the users' share waits for the users to be read below.
	type userAttachment struct{ user, policy string }
	var userAttachments []userAttachment
	for _, r := range p.Resources(v, "aws_iam_policy_attachment") {
		if !r.Managed() {
			continue
		}
		pol, settled := p.Single(v, r, "policy_arn")
		if !settled || pol == "" {
			notes = append(notes, r.Address+": the policy it attaches is known only after apply")
			continue
		}
		targets, rolesSettled := p.Members(v, r, "roles")
		for _, target := range targets {
			if a := p.mayName(v, "aws_iam_role", "name", roleName(target)); a != "" {
				notes = append(notes, r.Address+": a role it attaches to may be "+a+", whose name is known only after apply")
			}
			rr := role(p.roleARN(v, target), roleName(target))
			rr.AttachedManagedPolicies = append(rr.AttachedManagedPolicies, attached{PolicyName: pol[strings.LastIndex(pol, "/")+1:], PolicyArn: pol})
		}
		us, usersSettled := p.Members(v, r, "users")
		for _, u := range us {
			userAttachments = append(userAttachments, userAttachment{u, pol})
		}
		note := r.Address + ": the roles or users it attaches to are known only after apply"
		switch {
		case !p.Whole(v, r, "roles") || !p.Whole(v, r, "users"):
			notes = append(notes, note)
		case (!rolesSettled && len(targets) > 0) || (!usersSettled && len(us) > 0):
			loose = append(loose, looseAttachment{note, []string{pol}})
		}
	}

	for _, r := range p.Resources(v, "aws_iam_user") {
		if !r.Managed() {
			continue
		}
		u := user(p.arnOf(v, r), p.nameOf(v, r))
		u.managed = true
		// A boundary caps, and never grants: unsettled, the user reads as having none, which
		// errs toward reporting.
		if pb, _ := p.Single(v, r, "permissions_boundary"); pb != "" {
			u.PermissionsBoundary = &boundaryRef{Type: "Policy", Arn: pb}
		}
	}
	userARN := func(name string) string {
		for _, r := range p.Resources(v, "aws_iam_user") {
			if p.nameOf(v, r) == name {
				return p.arnOf(v, r)
			}
		}
		return p.inFull("user", name)
	}
	for _, r := range p.Resources(v, "aws_iam_user_policy") {
		if !r.Managed() {
			continue
		}
		name, settled := p.Single(v, r, "user")
		if !settled || name == "" {
			notes = append(notes, r.Address+": the user it is written on is known only after apply")
			continue
		}
		u := user(userARN(name), name)
		if d, ok := doc(r, "policy", "its policy"); ok {
			pn, _ := p.Single(v, r, "name") // shown only, settled or not
			u.UserPolicyList = append(u.UserPolicyList, inline{PolicyName: pn, PolicyDocument: d})
		}
	}
	for _, a := range userAttachments {
		u := user(userARN(a.user), a.user)
		u.AttachedManagedPolicies = append(u.AttachedManagedPolicies, attached{PolicyName: a.policy[strings.LastIndex(a.policy, "/")+1:], PolicyArn: a.policy})
	}
	for _, r := range p.Resources(v, "aws_iam_user_policy_attachment") {
		if !r.Managed() {
			continue
		}
		name, nameSettled := p.Single(v, r, "user")
		pol, polSettled := p.Single(v, r, "policy_arn")
		if !nameSettled || !polSettled || name == "" || pol == "" {
			notes = append(notes, r.Address+": what it attaches, or to which user, is known only after apply")
			continue
		}
		u := user(userARN(name), name)
		u.AttachedManagedPolicies = append(u.AttachedManagedPolicies, attached{PolicyName: pol[strings.LastIndex(pol, "/")+1:], PolicyArn: pol})
	}

	// A role the configuration only attaches to, and reads as a data source, shows who may
	// take it and what caps it.
	for _, r := range p.Resources(v, "aws_iam_role") {
		rr := roles[p.arnOf(v, r)]
		if r.Managed() || rr == nil || rr.managed {
			continue
		}
		// Unsettled, it reads as trusting nobody and capped by nothing: what holds it is
		// outside the plan, and supposed (identity).
		if text, _ := p.Single(v, r, "assume_role_policy"); text != "" {
			var d any
			if json.Unmarshal([]byte(text), &d) == nil {
				rr.AssumeRolePolicyDocument = d
			}
		}
		if pb, _ := p.Single(v, r, "permissions_boundary"); pb != "" { // unsettled: none, as above
			rr.PermissionsBoundary = &boundaryRef{Type: "Policy", Arn: pb}
		}
	}

	// The managed policies: the configuration's own, those it reads as data sources - of one
	// it manages too, the text from before the plan - and, of the others attached, the ones
	// the account read live holds and the AWS managed ones whose documents are known here.
	defined := map[string]bool{}
	for _, managed := range []bool{true, false} {
		for _, r := range p.Resources(v, "aws_iam_policy") {
			arn := p.arnOf(v, r)
			if r.Managed() != managed || defined[arn] {
				continue
			}
			defined[arn] = true
			d, ok := doc(r, "policy", "its document")
			if !ok {
				continue
			}
			b.Policies = append(b.Policies, iamPolicy{PolicyName: p.nameOf(v, r), Arn: arn, DefaultVersionID: "v1",
				PolicyVersionList: []policyVersion{{Document: d, VersionID: "v1", IsDefaultVersion: true}}})
		}
	}
	attachedARNs := map[string]bool{}
	for _, arn := range roleOrder {
		for _, a := range roles[arn].AttachedManagedPolicies {
			attachedARNs[a.PolicyArn] = true
		}
		if pb := roles[arn].PermissionsBoundary; pb != nil {
			attachedARNs[pb.Arn] = true
		}
	}
	for _, arn := range userOrder {
		for _, a := range users[arn].AttachedManagedPolicies {
			attachedARNs[a.PolicyArn] = true
		}
		if pb := users[arn].PermissionsBoundary; pb != nil {
			attachedARNs[pb.Arn] = true
		}
	}
	for _, arn := range slices.Sorted(maps.Keys(attachedARNs)) {
		if defined[arn] {
			continue
		}
		if pol, held := p.account.policy(arn); held {
			b.Policies = append(b.Policies, pol)
			continue
		}
		name, _ := awsManagedName(arn)
		text, ok := awsManaged[name]
		if !ok {
			continue
		}
		var d any
		_ = json.Unmarshal([]byte(text), &d) // the table is fixed, and a test holds every entry to parse
		b.Policies = append(b.Policies, iamPolicy{PolicyName: name, Arn: arn, DefaultVersionID: "v1",
			PolicyVersionList: []policyVersion{{Document: d, VersionID: "v1", IsDefaultVersion: true}}})
	}
	// A policy that only allows, attached to more principals than it will be, errs toward
	// reporting; one that denies can take away what a principal keeps, and is noted. One
	// whose document the plan does not carry denies nothing here.
	denying := map[string]bool{}
	for _, pol := range b.Policies {
		for _, ver := range pol.PolicyVersionList {
			denying[pol.Arn] = denying[pol.Arn] || denies(ver.Document)
		}
	}
	for _, l := range loose {
		for _, pol := range l.policies {
			if denying[pol] {
				notes = append(notes, l.note)
				break
			}
		}
	}

	for _, arn := range roleOrder {
		r := roles[arn]
		if r.AssumeRolePolicyDocument == nil {
			// A role the configuration only attaches to: its trust policy lives elsewhere,
			// and an empty one trusts nobody - it adds no way in that is not there.
			r.AssumeRolePolicyDocument = map[string]any{"Statement": []any{}}
		}
		b.RoleDetailList = append(b.RoleDetailList, *r)
	}
	for _, arn := range userOrder {
		b.UserDetailList = append(b.UserDetailList, *users[arn])
	}
	return b, notes
}

// identities is what is known, beyond the plan, of the roles, users, instance profiles and
// policies it names and does not define: the account's own, as a live read fetched them.
type identities struct {
	arns     map[string]string // kind/name -> ARN
	policies map[string]iamPolicy
}

// policy is a managed policy the account read live holds, with its document decoded: AWS
// hands documents out URL-encoded.
func (i *identities) policy(arn string) (iamPolicy, bool) {
	if i == nil {
		return iamPolicy{}, false
	}
	pol, held := i.policies[arn]
	for _, ver := range pol.PolicyVersionList {
		text, isText := ver.Document.(string)
		if isText {
			var err error
			if text, err = url.QueryUnescape(text); err != nil || json.Unmarshal([]byte(text), &ver.Document) != nil {
				continue
			}
		}
		if ver.IsDefaultVersion || ver.VersionID == pol.DefaultVersionID {
			ver.IsDefaultVersion = true
			pol.PolicyVersionList = []policyVersion{ver}
			return pol, held
		}
	}
	return iamPolicy{}, false // no text to read
}

// identityARN is the ARN of a role, a user or an instance profile a text starts with. A
// pattern - role/app-* - names none.
var identityARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}):(role|user|instance-profile)/((?:[\w+=,.@*?${}:-]+/)*)([\w+=,.@*?${}:-]+)`)

// inFull is the ARN of a role, a user or an instance profile the plan names and does not
// define: the one it goes by in the account read live, or wherever else the plan writes it
// in full, its path with it, a policy's text included, and otherwise the one AWS would give
// it at the root path. An account keeps one of a name, whatever its path. So where the plan
// writes two, one of them is wrong: an attribute that takes it for what it is - a
// task_role_arn - is believed before any other text, and the root path before another.
func (p *Plan) inFull(kind, name string) string {
	if arn := p.account.arn(kind, name); arn != "" {
		return arn
	}
	if p.inPlan == nil {
		p.inPlan = map[string]string{}
		meant := map[string]bool{}
		p.eachString(func(attr, s string) {
			// One text may list several, with nothing between two of them but a comma, which a
			// name may hold.
			for _, one := range strings.Split(s, "arn:")[1:] {
				m := identityARN.FindStringSubmatch(strings.TrimRight("arn:"+one, ","))
				if m == nil || m[1] != p.Account || strings.ContainsAny(m[3]+m[4], "*?$") {
					continue
				}
				k, means := m[2]+"/"+m[4], attr == "arn" || strings.Contains(attr, strings.ReplaceAll(m[2], "-", "_"))
				old, seen := p.inPlan[k]
				if !seen || means && !meant[k] ||
					means == meant[k] && (len(m[0]) < len(old) || len(m[0]) == len(old) && m[0] < old) {
					p.inPlan[k], meant[k] = m[0], means
				}
			}
		})
	}
	if arn := p.inPlan[kind+"/"+name]; arn != "" {
		return arn
	}
	return "arn:" + partitionOf(p.Region) + ":iam::" + p.accountOr() + ":" + kind + "/" + name
}

func (i *identities) arn(kind, name string) string {
	if i == nil {
		return ""
	}
	return i.arns[kind+"/"+name]
}

// denies reports whether a policy document holds a Deny statement.
func denies(doc any) bool {
	m, _ := doc.(map[string]any)
	statements, _ := m["Statement"].([]any)
	if one, ok := m["Statement"].(map[string]any); ok {
		statements = []any{one}
	}
	for _, s := range statements {
		st, _ := s.(map[string]any)
		if effect, _ := st["Effect"].(string); strings.EqualFold(effect, "Deny") {
			return true
		}
	}
	return false
}

// roleName takes what a role attribute holds - a name, or an ARN - to the role's name.
func roleName(s string) string {
	if strings.HasPrefix(s, "arn:") {
		return s[strings.LastIndex(s, "/")+1:]
	}
	return s
}

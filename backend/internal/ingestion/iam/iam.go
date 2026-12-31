// Package iam turns an AWS account's IAM reality into a privilege-escalation
// graph - the "BloodHound for cloud" question scanners never answer: not "which
// policy is too broad" but "who can become admin, and from where". It consumes
// the output of `aws iam get-account-authorization-details` (the whole account's
// users, roles, groups and policies in one document), flattens each principal's
// effective Allow'd actions, and emits:
//
//	Role trust "Principal":"*"   → the role is internet_exposed (publicly assumable)
//	known privesc primitive      → principal ──CAN_ESCALATE_TO──▶ account-admin (crown jewel)
//	already-admin (Allow *:*)    → principal ──CAN_ESCALATE_TO──▶ account-admin
//	trust grants assume to a peer→ peer ──ASSUMES──▶ role   (role chaining)
//
// The synthetic "account-admin" node is the crown jewel: full account control.
// Combined with the network/topology collectors, a complete path emerges -
// internet ─▶ instance ─▶ assumes role ─▶ CAN_ESCALATE_TO ─▶ account compromise.
//
// Policy evaluation covers the parts that are unambiguous without request
// context: an account-wide explicit Deny beats any Allow (as AWS evaluates it),
// a permissions boundary caps effective permission to the intersection of itself
// and the identity policies, and an Allow held only on specific literal resources
// yields a lower-probability escalation edge than an account-wide one, since it
// depends on those targets being privileged.
//
// Honest simplifications (documented, not hidden): Condition keys and SCPs are not
// evaluated, a Deny confined to specific resources (by Resource or NotResource) is
// ignored, and so is a Deny written with NotAction. An Allow under a condition counts
// as granted; a Deny under one is not applied, and what it might block is reported as
// unverified. Each of these errs toward reporting an escalation rather than missing
// one - which was not true before 1.28.3, when an Allow written with NotAction was not
// read at all and a conditional Deny was applied as if it always held.
package iam

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// seedIAMUsers is the opt-in credential-origin toggle: when true, IAM users are marked
// as traversal seeds (see the user loop). Set once at startup, read lock-free per parse.
var seedIAMUsers atomic.Bool

// SetSeedIAMUsers enables (or disables) treating IAM users as credential-origin seeds.
// Off by default, so the engine's headline stays the internet-origin attack path.
func SetSeedIAMUsers(on bool) { seedIAMUsers.Store(on) }

type Collector struct{}

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return "iam" }

// ── typed view of get-account-authorization-details ─────────────────

type authDetails struct {
	UserDetailList []struct {
		UserName                string               `json:"UserName"`
		Arn                     string               `json:"Arn"`
		GroupList               []string             `json:"GroupList"`
		AttachedManagedPolicies []attachedRef        `json:"AttachedManagedPolicies"`
		UserPolicyList          []inlinePolicy       `json:"UserPolicyList"`
		PermissionsBoundary     *permissionsBoundary `json:"PermissionsBoundary"`
	} `json:"UserDetailList"`
	GroupDetailList []struct {
		GroupName               string         `json:"GroupName"`
		Arn                     string         `json:"Arn"`
		AttachedManagedPolicies []attachedRef  `json:"AttachedManagedPolicies"`
		GroupPolicyList         []inlinePolicy `json:"GroupPolicyList"`
	} `json:"GroupDetailList"`
	RoleDetailList []struct {
		RoleName                 string               `json:"RoleName"`
		Arn                      string               `json:"Arn"`
		AssumeRolePolicyDocument policyDoc            `json:"AssumeRolePolicyDocument"`
		AttachedManagedPolicies  []attachedRef        `json:"AttachedManagedPolicies"`
		RolePolicyList           []inlinePolicy       `json:"RolePolicyList"`
		Tags                     []awsTag             `json:"Tags"`
		PermissionsBoundary      *permissionsBoundary `json:"PermissionsBoundary"`
	} `json:"RoleDetailList"`
	Policies []struct {
		PolicyName        string `json:"PolicyName"`
		Arn               string `json:"Arn"`
		DefaultVersionID  string `json:"DefaultVersionId"`
		PolicyVersionList []struct {
			Document         policyDoc `json:"Document"`
			VersionID        string    `json:"VersionId"`
			IsDefaultVersion bool      `json:"IsDefaultVersion"`
		} `json:"PolicyVersionList"`
	} `json:"Policies"`
}

type attachedRef struct {
	PolicyName string `json:"PolicyName"`
	PolicyArn  string `json:"PolicyArn"`
}

type inlinePolicy struct {
	PolicyName     string    `json:"PolicyName"`
	PolicyDocument policyDoc `json:"PolicyDocument"`
}

type awsTag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

// permissionsBoundary names the managed policy that caps a principal's effective
// permissions. get-account-authorization-details returns it per user and per role,
// by ARN - the document itself arrives (if at all) in the Policies list, which is
// why an unresolvable boundary is a case the evaluator has to handle rather than
// assume away.
type permissionsBoundary struct {
	Type string `json:"PermissionsBoundaryType"`
	Arn  string `json:"PermissionsBoundaryArn"`
}

// policyDoc is an IAM policy document. The IAM API returns it URL-encoded as a
// string; the CLI returns it as a decoded JSON object - we accept both.
type policyDoc struct {
	Statement statements `json:"Statement"`
}

// statements are a policy's: IAM takes a single one outside a list too, and gives it back so.
type statements []statement

func (s *statements) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '{' {
		*s = make(statements, 1)
		return json.Unmarshal(b, &(*s)[0])
	}
	return json.Unmarshal(b, (*[]statement)(s))
}

func (d *policyDoc) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var encoded string
		if err := json.Unmarshal(b, &encoded); err != nil {
			return err
		}
		decoded, err := url.QueryUnescape(encoded)
		if err != nil {
			return fmt.Errorf("url-decode policy document: %w", err)
		}
		b = []byte(decoded)
	}
	type alias policyDoc // avoid recursing into this UnmarshalJSON
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*d = policyDoc(a)
	return nil
}

type statement struct {
	Effect      string         `json:"Effect"`
	Action      stringOrSlice  `json:"Action"`
	NotAction   stringOrSlice  `json:"NotAction"`
	Resource    stringOrSlice  `json:"Resource"`
	NotResource stringOrSlice  `json:"NotResource"`
	Principal   trustPrincipal `json:"Principal"`
	// Condition is kept only to know whether there is one: its keys are not evaluated
	// (see the package note), but a trust statement admitting "*" under a condition -
	// aws:PrincipalOrgID, sts:ExternalId - is not open to anyone.
	Condition map[string]any `json:"Condition,omitempty"`
}

// stringOrSlice decodes a JSON field that IAM expresses as either a single
// string or an array of strings (Action, Resource, Principal.AWS …).
type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		var many []string
		if err := json.Unmarshal(b, &many); err != nil {
			return err
		}
		*s = many
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*s = []string{one}
	return nil
}

// trustPrincipal models the "Principal" of a role trust statement: the literal
// "*" (anyone), or an object with AWS/Service/Federated members.
type trustPrincipal struct {
	All       bool
	AWS       stringOrSlice
	Service   stringOrSlice
	Federated stringOrSlice // OIDC/SAML providers: an ARN, or a bare issuer
}

func (p *trustPrincipal) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		p.All = s == "*"
		if s != "*" && s != "" {
			p.AWS = stringOrSlice{s}
		}
		return nil
	}
	var obj struct {
		AWS       stringOrSlice `json:"AWS"`
		Service   stringOrSlice `json:"Service"`
		Federated stringOrSlice `json:"Federated"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	p.AWS, p.Service, p.Federated = obj.AWS, obj.Service, obj.Federated
	for _, a := range obj.AWS {
		if a == "*" {
			p.All = true
		}
	}
	return nil
}

// ── parse ───────────────────────────────────────────────────────────

func (c *Collector) Parse(r io.Reader, _ ingestion.Options) ([]ontology.Event, error) {
	var d authDetails
	// Not Policies, which list-policies returns by itself: policies nobody holds say nothing.
	if err := ingestion.Decode(r, ingestion.Document(&d, "UserDetailList", "GroupDetailList", "RoleDetailList")); err != nil {
		return nil, fmt.Errorf("decode get-account-authorization-details: %w", err)
	}

	// Index every managed policy's default-version document by ARN.
	managed := map[string]policyDoc{}
	for _, p := range d.Policies {
		var doc policyDoc
		found := false
		for _, v := range p.PolicyVersionList {
			if v.IsDefaultVersion || v.VersionID == p.DefaultVersionID {
				doc, found = v.Document, true
				break
			}
		}
		if !found && len(p.PolicyVersionList) > 0 {
			doc = p.PolicyVersionList[0].Document
		}
		managed[p.Arn] = doc
	}

	// Group → its policy documents, so users inherit their groups' permissions.
	groupDocs, groupRead := map[string][]policyDoc{}, map[string]bool{}
	for _, gr := range d.GroupDetailList {
		groupDocs[gr.GroupName], groupRead[gr.GroupName] = documents(gr.GroupPolicyList, gr.AttachedManagedPolicies, managed)
	}

	g := &builder{nodes: map[string]ontology.Node{}}
	arnToID := map[string]string{} // principal ARN → graph node id

	// The crown jewel: admin-equivalent control of the account. Every principal
	// that is, or can become, admin gets an edge to it.
	adminID := g.stub(ontology.LabelIAMRole, "perspectivegraph:account-admin")
	g.upsert(ontology.Node{ID: adminID, Label: ontology.LabelIAMRole, Name: "account-admin (effective)",
		Properties: map[string]any{ontology.PropCrownJewel: true, "admin": true,
			"synthetic": true, "note": "full account control - IAM escalation target"}})

	// Users.
	for _, u := range d.UserDetailList {
		if u.UserName == "" {
			continue
		}
		id := ontology.NewID(ontology.LabelUser, u.Arn)
		arnToID[u.Arn] = id
		// The id stays keyed on the ARN alone: an ARN already contains the account, so
		// identities are account-unique for free. The property is stamped anyway, so
		// "everything in account X" is one filter across identities and infrastructure
		// rather than two different questions.
		props := map[string]any{ontology.PropARN: u.Arn}
		if acct := ingestion.AccountFromARN(u.Arn); acct != "" {
			props[ontology.PropAccount] = acct
		}
		// Credential-origin threat model (opt-in): treat an IAM user as a seed on the
		// premise that its long-lived credentials could leak. Off by default so the
		// engine's headline stays the internet-origin path; on, it surfaces "if a
		// credential leaks, what does it reach" - which is how CloudGoat-style IAM
		// privesc scenarios (a leaked user + AssumeRole/attach-policy to admin) become
		// scored paths. Service-linked roles are excluded (they are not leakable creds).
		props[ontology.PropCredentialExposed] = seedIAMUsers.Load()
		if seedIAMUsers.Load() {
			props["seed_basis"] = "credential-exposed (IAM user; assumes a leaked credential)"
		}

		docs, read := documents(u.UserPolicyList, u.AttachedManagedPolicies, managed)
		for _, grp := range u.GroupList {
			docs = append(docs, groupDocs[grp]...)
			read = read && groupRead[grp]
		}
		props[ontology.PropPoliciesRead] = read
		effective := capByBoundary(allowedActions(docs), u.PermissionsBoundary, managed, props)
		markAdmin(props, effective, read)

		g.upsert(ontology.Node{ID: id, Label: ontology.LabelUser, Name: u.UserName, Properties: props})
		g.escalation(id, effective, adminID, asUser)
	}

	// Roles.
	for _, ro := range d.RoleDetailList {
		if ro.RoleName == "" {
			continue
		}
		id := ontology.NewID(ontology.LabelIAMRole, ro.Arn)
		arnToID[ro.Arn] = id
		props := map[string]any{ontology.PropARN: ro.Arn}
		if acct := ingestion.AccountFromARN(ro.Arn); acct != "" {
			props[ontology.PropAccount] = acct
		}
		tags := map[string]string{}
		for _, t := range ro.Tags {
			tags[t.Key] = t.Value
		}
		ingestion.MarkCrownJewelFromTags(props, tags)
		// A role anyone can assume is, in effect, internet-reachable. Without a condition
		// on that trust it is more than reachable: anyone holds it. Written either way, so a
		// trust that was closed is retracted; an export without it says nothing.
		if len(ro.AssumeRolePolicyDocument.Statement) > 0 {
			everyone, unconditionally := trustsEveryone(ro.AssumeRolePolicyDocument)
			props[ontology.PropInternetExposed], props["public_trust"] = everyone, everyone
			props[ontology.PropPublicAccess] = unconditionally
		}

		docs, read := documents(ro.RolePolicyList, ro.AttachedManagedPolicies, managed)
		props[ontology.PropPoliciesRead] = read
		effective := capByBoundary(allowedActions(docs), ro.PermissionsBoundary, managed, props)
		markAdmin(props, effective, read)

		// A trust in a public OIDC issuer is a door from wherever that issuer's users are.
		// Open - no subject pinned to an owner - it is a door from the internet.
		for _, ft := range federatedTrusts(ro.AssumeRolePolicyDocument) {
			idp := federatedNode(ft)
			g.upsert(idp)
			g.edge(ontology.EdgeAuthenticates, idp.ID, id, federatedAssumeProb)
			if ft.open {
				props["federated_trust_open"] = true
			}
		}

		g.upsert(ontology.Node{ID: id, Label: ontology.LabelIAMRole, Name: ro.RoleName, Properties: props})
		g.escalation(id, effective, adminID, asRole)
	}

	// Second pass: role chaining - a principal the trust policy names can assume
	// the role. Resolved now that every principal node id is known.
	for _, ro := range d.RoleDetailList {
		roleID, ok := arnToID[ro.Arn]
		if !ok {
			continue
		}
		for _, st := range ro.AssumeRolePolicyDocument.Statement {
			if !strings.EqualFold(st.Effect, "Allow") {
				continue
			}
			for _, peerArn := range st.Principal.AWS {
				if peerID, ok := arnToID[peerArn]; ok && peerID != roleID {
					g.edge(ontology.EdgeAssumes, peerID, roleID, 0.8)
				}
			}
		}
	}

	return []ontology.Event{{
		Source:     c.Source(),
		Kind:       ontology.KindRelationship,
		ObservedAt: time.Now().UTC(),
		Nodes:      g.nodeSlice(),
		Edges:      g.edges,
	}}, nil
}

// allowedActions flattens every Allow'd action across a principal's documents.
func allowedActions(docs []policyDoc) actionSet {
	var a actionSet
	for _, d := range docs {
		for _, st := range d.Statement {
			// NotResource names what a statement does NOT cover, so it reaches everything
			// else: account-wide for an Allow, and never the whole account for a Deny.
			broad := len(st.NotResource) > 0 || resourceIsBroad(st.Resource)
			switch {
			case strings.EqualFold(st.Effect, "Allow"):
				for _, act := range st.Action {
					if broad {
						a = a.add(act)
					} else {
						a = a.addScoped(act)
					}
				}
				// "Allow everything but X" grants a great deal; reading only Action, the
				// engine used to see nothing at all here and missed every escalation in it.
				if len(st.NotAction) > 0 {
					a = a.addAllBut(broad, st.NotAction)
				}
			case strings.EqualFold(st.Effect, "Deny"):
				// Only an account-wide Deny is unambiguous. A Deny confined to specific
				// resources - or to all but some, with NotResource - still leaves the
				// action available elsewhere, so honoring it here could hide a real
				// escalation: we keep the over-report bias. A Deny written with NotAction
				// is not applied either, for the same reason.
				if !broad || len(st.NotResource) > 0 {
					continue
				}
				for _, act := range st.Action {
					if len(st.Condition) > 0 {
						a = a.denyUnder(act)
					} else {
						a = a.deny(act)
					}
				}
			}
		}
	}
	return a
}

// Node and edge property keys for the boundary evidence, so the graph carries why a
// principal was (or was not) capped rather than only the verdict.
const (
	propPermissionsBoundary = "permissions_boundary"
	propBoundaryUnresolved  = "permissions_boundary_unresolved"
	propDenyConditional     = "deny_condition_unevaluated"
)

// documents are a principal's policies: the inline ones, and those attached to it by ARN, whose
// documents come in the Policies list. all is false where one of these did not come, as in an
// export narrowed to some kinds of entity.
func documents(inline []inlinePolicy, attached []attachedRef, managed map[string]policyDoc) (docs []policyDoc, all bool) {
	for _, p := range inline {
		docs = append(docs, p.PolicyDocument)
	}
	all = true
	for _, a := range attached {
		doc, ok := managed[a.PolicyArn]
		if !ok {
			all = false
			continue
		}
		docs = append(docs, doc)
	}
	return docs, all
}

// capByBoundary applies a principal's permissions boundary to what its identity
// policies allow, and records on the node what was applied.
//
// A boundary caps effective permission to the INTERSECTION of itself and the
// identity policies - it grants nothing of its own, and needs no explicit Deny to
// take a permission away. That is precisely the case a reader of identity policies
// alone gets wrong: two principals with a byte-identical privesc policy, one of them
// bounded, are not equally dangerous, and only one of them can actually escalate.
//
// The boundary's own document has to be in the input to be intersected. When it is
// not, we know a cap exists but not what it permits: the escalation is still
// reported, since a boundary of AdministratorAccess is a common no-op and dropping
// the edge would miss it, but it is flagged so the caller can score it as unverified.
func capByBoundary(identity actionSet, pb *permissionsBoundary, managed map[string]policyDoc, props map[string]any) actionSet {
	if pb == nil || pb.Arn == "" {
		return identity
	}
	props[propPermissionsBoundary] = pb.Arn
	doc, ok := managed[pb.Arn]
	if !ok {
		props[propBoundaryUnresolved] = true
		return identity.cappedByUnknown()
	}
	return identity.cappedBy(allowedActions([]policyDoc{doc}))
}

// markAdmin says on the node whether a principal is an administrator: a generated fix denies one
// nothing, for it can take the Deny off. That it is none takes all of its policies to say.
//
// It is not the property "admin" of the Custodian reader, which goes by the names of the attached
// policies: in one for both, the report that comes last would count.
func markAdmin(props map[string]any, actions actionSet, read bool) {
	if admin := actions.IsAdmin(); admin || read {
		props["iam_admin"] = admin
	}
}

// resourceIsBroad reports whether a statement's Resource covers the account at
// large. A missing Resource is treated as broad, preserving the behaviour for
// inputs that omit it. Any '*' wildcard counts as broad: it can still be narrower
// than the whole account, but erring that way keeps detection over-reporting
// rather than silently missing an escalation.
func resourceIsBroad(rs stringOrSlice) bool {
	if len(rs) == 0 {
		return true
	}
	for _, r := range rs {
		if strings.Contains(r, "*") {
			return true
		}
	}
	return false
}

// trustsEveryone reports whether any Allow statement lets "*" assume the role.
func trustsEveryone(doc policyDoc) (everyone, unconditionally bool) {
	for _, st := range doc.Statement {
		if strings.EqualFold(st.Effect, "Allow") && st.Principal.All {
			everyone = true
			if len(st.Condition) == 0 {
				unconditionally = true
			}
		}
	}
	return everyone, unconditionally
}

// ── builder + helpers ───────────────────────────────────────────────

type builder struct {
	nodes map[string]ontology.Node
	edges []ontology.Edge
}

const (
	// privescProb is the exploit probability of an escalation primitive granted
	// account-wide: the technique is published and the permission is unrestricted.
	privescProb = 0.9
	// scopedPrivescProb applies when every matched primitive is held only on
	// specific resources. The escalation is contingent on those targets being
	// privileged, which the policy alone cannot tell us - so it stays on the graph
	// at a materially lower probability instead of being asserted or dropped.
	scopedPrivescProb = 0.5
	// conditionalDenyProb caps an escalation that a Deny under a condition might block:
	// it is real when the condition does not hold - no MFA required of the attacker's
	// session, say - and blocked when it does, and the policy alone cannot tell which.
	conditionalDenyProb = 0.5
	// unresolvedBoundaryProb caps the score when a permissions boundary is attached
	// but its document was not in the input, so the intersection cannot be computed.
	// The claim is reported (an AdministratorAccess boundary is a common no-op, and
	// dropping the edge would miss it) at a probability that says it is unverified.
	unresolvedBoundaryProb = 0.5
	// federatedAssumeProb is a workflow on the issuer trading its token for the role:
	// one published API call, AssumeRoleWithWebIdentity, given the role's ARN.
	federatedAssumeProb = 0.9
	// adminProb is an already-admin principal: nothing has to be exploited at all.
	adminProb = 0.99
)

// AlreadyAdmin is the reason of an edge to account-admin that takes no technique: the
// principal is allowed everything as it stands. A generated fix tells the two apart by it.
const AlreadyAdmin = "already administrator-equivalent (Allow *:*)"

// escalation draws the principal's edge to account-admin, if any: a direct edge
// when it is already admin, or one labelled with the matched privesc primitives.
func (b *builder) escalation(principalID string, actions actionSet, adminID string, kind principalKind) {
	if principalID == adminID {
		return
	}
	if actions.IsAdmin() {
		props := map[string]any{ontology.PropReason: AlreadyAdmin, ontology.PropPrimitives: "", ontology.PropUnverified: ""}
		prob := noteBoundary(props, actions, adminProb)
		if actions.conditionallyDenied("*") {
			prob = noteCondition(props, prob)
		}
		b.edgeWith(ontology.EdgeCanEscalateTo, principalID, adminID, prob, props)
		return
	}
	matches := detectPrivesc(actions, kind)
	if len(matches) == 0 {
		return
	}
	names := make([]string, 0, len(matches))
	scopedOnly, conditionalOnly := true, true
	for _, m := range matches {
		names = append(names, m.Name)
		if !m.ScopedOnly {
			scopedOnly = false
		}
		if !m.Conditional {
			conditionalOnly = false
		}
	}
	prob := privescProb
	props := map[string]any{ontology.PropPrimitives: strings.Join(names, "; "), "primitive_count": len(names), ontology.PropReason: "", ontology.PropUnverified: ""}
	if scopedOnly {
		// Every match rests on a resource-scoped grant, so the escalation lands only
		// if those specific targets are themselves privileged. Report it - dropping it
		// would miss real self-privesc - but at a probability that says so.
		prob = scopedPrivescProb
		props["resource_scoped"] = true
		props["scope_note"] = "granted only on specific resources; escalation depends on those targets being privileged"
		doubt(props, "it is allowed on some resources only, and nothing says whether one of them is privileged")
	}
	prob = noteBoundary(props, actions, prob)
	if conditionalOnly {
		// Every technique that matched needs an action a conditional Deny covers. Not
		// applying the Deny would claim the escalation outright; applying it, as the
		// engine used to, would hide one that is real whenever the condition is not met.
		prob = noteCondition(props, prob)
	}
	b.edgeWith(ontology.EdgeCanEscalateTo, principalID, adminID, prob, props)
}

// doubt adds to what the policies leave open about the escalation (ontology.PropUnverified). An
// edge without a doubt has the property too, empty: a store keeps what an earlier report wrote.
func doubt(props map[string]any, why string) {
	if already, _ := props[ontology.PropUnverified].(string); already != "" {
		why = already + "; " + why
	}
	props[ontology.PropUnverified] = why
}

// noteCondition records that a Deny the engine cannot evaluate might block the
// escalation, and returns the probability to score it at.
func noteCondition(props map[string]any, prob float64) float64 {
	props[propDenyConditional] = true
	props["condition_note"] = "a Deny on the actions this needs applies only under a condition the policy cannot settle " +
		"(MFA, source address, a tag); the escalation holds when that condition is not met, so it is reported unverified"
	doubt(props, "a Deny blocks it under a condition (MFA, source address, a tag), and the policy does not say whether the condition is met")
	return min(prob, conditionalDenyProb)
}

// noteBoundary records what the permissions boundary contributed to a surviving
// escalation edge, and returns the probability to score it at.
//
// An edge only reaches here if the boundary did not stop the primitives, so there
// are two cases worth distinguishing on the graph: the boundary was read and does
// not cap this escalation (evidence the claim survived a real check), or the
// boundary could not be read at all, in which case the claim is unverified and
// capped accordingly.
func noteBoundary(props map[string]any, actions actionSet, prob float64) float64 {
	switch {
	case actions.boundaryUnresolved:
		props[propBoundaryUnresolved] = true
		props["boundary_note"] = "a permissions boundary is attached but its policy document was not in the input; " +
			"the cap could not be computed, so this escalation is reported unverified"
		doubt(props, "its permissions boundary was not in the input, so what the boundary allows is not known")
		return min(prob, unresolvedBoundaryProb)
	case actions.boundary != nil:
		props["boundary_evaluated"] = true
		props["boundary_note"] = "a permissions boundary is attached and was intersected; it does not cap the matched primitives"
	}
	return prob
}

func (b *builder) upsert(n ontology.Node) {
	if existing, ok := b.nodes[n.ID]; ok {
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

func (b *builder) stub(label ontology.Label, name string) string {
	id := ontology.NewID(label, name)
	if _, ok := b.nodes[id]; !ok {
		b.nodes[id] = ontology.Node{ID: id, Label: label, Name: name}
	}
	return id
}

func (b *builder) edge(t ontology.EdgeType, from, to string, p float64) {
	b.edges = append(b.edges, ontology.Edge{Type: t, From: from, To: to, ExploitProbability: p})
}

func (b *builder) edgeWith(t ontology.EdgeType, from, to string, p float64, props map[string]any) {
	b.edges = append(b.edges, ontology.Edge{Type: t, From: from, To: to, ExploitProbability: p, Properties: props})
}

func (b *builder) nodeSlice() []ontology.Node {
	out := make([]ontology.Node, 0, len(b.nodes))
	for _, n := range b.nodes {
		out = append(out, n)
	}
	return out
}

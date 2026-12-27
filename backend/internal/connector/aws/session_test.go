package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

var (
	errDown = errors.New("sts is down")
	// errNoRole is a refusal: the SDK gives it back for some seconds without asking again.
	errNoRole = &ststypes.RegionDisabledException{Message: aws.String("not in this region")}
)

// roleSTS gives a session for each entry of lasts, one a call and as long as it says. Zero is
// a call that ends in err, and so is every call past the last.
type roleSTS struct {
	lasts []time.Duration
	err   error
	asked int
}

func (r *roleSTS) AssumeRole(context.Context, *sts.AssumeRoleInput, ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	r.asked++
	if r.asked > len(r.lasts) || r.lasts[r.asked-1] == 0 {
		return nil, r.err
	}
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId:     aws.String("session" + string(rune('0'+r.asked))),
		SecretAccessKey: aws.String("secret"),
		SessionToken:    aws.String("token"),
		Expiration:      aws.Time(time.Now().Add(r.lasts[r.asked-1])),
	}}, nil
}

// A role's session ends between two passes, and STS can fail for a moment just as the next one
// begins. The SDK's cache then goes on giving the session that ended: no call may be signed
// with it. The provider and the cache are the SDK's own, so that an update of theirs that
// changes what they do shows here.
func TestNoCallIsSignedWithASessionThatEnded(t *testing.T) {
	const over, ending, lasting = -time.Second, 500 * time.Millisecond, 30 * time.Second
	for _, c := range []struct {
		name  string
		err   error
		lasts []time.Duration // the first is the session held as the calls below come
		key   string          // of the credentials the first of them gets, "" for an error
		next  string          // and the second, which comes at once
	}{
		{"renewed", errDown, []time.Duration{over, time.Hour}, "session2", "session2"},
		{"STS fails once", errDown, []time.Duration{over, 0, time.Hour}, "session3", "session3"},
		{"STS fails longer", errDown, []time.Duration{over, 0, 0, time.Hour}, "", "session4"},
		{"STS fails and the session is still good", errDown, []time.Duration{lasting, 0, time.Hour}, "session1", "session1"},
		{"STS fails and the session is about to end", errDown, []time.Duration{ending, 0, time.Hour}, "session3", "session3"},
		{"STS refuses once", errNoRole, []time.Duration{over, 0, time.Hour}, "session3", "session3"},
		{"STS refuses longer", errNoRole, []time.Duration{over, 0, 0, time.Hour}, "", "session4"},
		{"STS refuses and the session is still good", errNoRole, []time.Duration{lasting, 0, time.Hour}, "session1", "session1"},
		{"every session looks over, by a clock ahead of AWS's", errDown, []time.Duration{over, over, over, over, over}, "session3", "session5"},
	} {
		client := &roleSTS{lasts: c.lasts, err: c.err}
		cache := aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(client, "arn:aws:iam::123456789012:role/read-only"))
		held, err := cache.Retrieve(context.Background())
		if err != nil || held.AccessKeyID != "session1" {
			t.Fatalf("%s: the session held: %q, %v", c.name, held.AccessKeyID, err)
		}
		creds := sessionOf(cache)
		creds.(session).last.Store(&held) // as the pass before left it
		got, err := creds.Retrieve(context.Background())
		switch {
		case c.key == "" && !errors.Is(err, c.err):
			t.Errorf("%s: %q, %v, want the error to say what failed", c.name, got.AccessKeyID, err)
		case c.key != "" && (err != nil || got.AccessKeyID != c.key):
			t.Errorf("%s: %q, %v, want %s", c.name, got.AccessKeyID, err, c.key)
		}
		if got, err := creds.Retrieve(context.Background()); err != nil || got.AccessKeyID != c.next {
			t.Errorf("%s: the call after it: %q, %v, want %s", c.name, got.AccessKeyID, err, c.next)
		}
	}
}

// A session that is still good stays in use however long STS refuses to renew it: the SDK's
// cache answers with the refusal alone. Once AWS refuses the session itself, it is good no more.
func TestAGoodSessionOutlastsARefusedRenewal(t *testing.T) {
	client := &roleSTS{lasts: []time.Duration{30 * time.Second}, err: errNoRole}
	creds := sessionOf(aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(client, "arn:aws:iam::123456789012:role/read-only")))
	for call := range 4 {
		if got, err := creds.Retrieve(context.Background()); err != nil || got.AccessKeyID != "session1" {
			t.Errorf("call %d: %q, %v, want session1", call+1, got.AccessKeyID, err)
		}
		creds.(session).InvalidateCredentials(aws.Credentials{AccessKeyID: "session0"}) // an older one's refusal
	}
	creds.(session).InvalidateCredentials(aws.Credentials{AccessKeyID: "session1"})
	if got, err := creds.Retrieve(context.Background()); !errors.Is(err, errNoRole) {
		t.Errorf("after AWS refused it: %q, %v, want why there is no other", got.AccessKeyID, err)
	}
}

// Credentials without an end, as a helper program can give them, are kept. An answer without
// keys, as a container's endpoint can give one, is not: the next one is asked for at once.
func TestCredentialsWithoutAnEndAreKept(t *testing.T) {
	asked := 0
	creds := sessionOf(aws.NewCredentialsCache(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		if asked++; asked == 1 {
			return aws.Credentials{}, nil
		}
		return aws.Credentials{AccessKeyID: "key", SecretAccessKey: "secret"}, nil
	})))
	for range 2 {
		if got, err := creds.Retrieve(context.Background()); err != nil || !got.HasKeys() || asked != 2 {
			t.Fatalf("keys %v, %v, asked for %d times, want keys, asked for twice", got.HasKeys(), err, asked)
		}
	}
}

// The SDK replaces credentials a service refuses as expired, and finds out whether the
// provider can by asking it: session has to answer for the cache it wraps, and a role for
// the session it signs with.
func TestASessionRefusedByAWSIsReplacedAtOnce(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/read-only"
	newSession := func() aws.CredentialsProvider {
		client := &roleSTS{lasts: []time.Duration{time.Hour, time.Hour}, err: errDown}
		return sessionOf(aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(client, role)))
	}
	refused := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, failed{errRefused, "AccessDenied"}
	})
	for name, creds := range map[string]aws.CredentialsProvider{
		"a session":             newSession(),
		"a role assumed":        &roleToRead{arn: role, assumed: newSession(), engine: refused},
		"a role the engine has": &roleToRead{arn: role, assumed: refused, engine: newSession(), sts: &whoSTS{answers: []string{"arn:aws:sts::123456789012:assumed-role/read-only/x"}}},
	} {
		first, err := creds.Retrieve(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cache, ok := creds.(interface{ InvalidateCredentials(aws.Credentials) })
		if !ok {
			t.Fatalf("%s: the SDK cannot say that its credentials were refused", name)
		}
		cache.InvalidateCredentials(first)
		if got, err := creds.Retrieve(context.Background()); err != nil || got.AccessKeyID != "session2" {
			t.Errorf("%s: after the refusal: %q, %v, want session2", name, got.AccessKeyID, err)
		}
	}
}

// whoSTS says who the engine is, an answer a call; "" is none, and so is every call after the last.
type whoSTS struct {
	answers []string
	asked   int
}

func (w *whoSTS) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("asked with no time limit")
	}
	w.asked++
	if w.asked > len(w.answers) || w.answers[w.asked-1] == "" {
		return nil, errDown
	}
	return &sts.GetCallerIdentityOutput{Arn: aws.String(w.answers[w.asked-1])}, nil
}

// A role that AWS refuses may be the one the engine has. STS is asked who the engine is until it
// answers, and never again; and not at all for a role that can be assumed, or that AWS did not
// refuse.
func TestARoleRefusedMayBeTheEnginesOwn(t *testing.T) {
	const (
		its     = "arn:aws:sts::123456789012:assumed-role/read-only/x"
		another = "arn:aws:sts::123456789012:assumed-role/engine/x"
	)
	refused := failed{errRefused, "AccessDenied"}
	for name, c := range map[string]struct {
		err          error    // of assuming the role
		answers      []string // of STS
		signs        []string // who signs each call, "" for nobody
		tried, asked int
	}{
		"it can be assumed":               {nil, []string{its}, []string{"assumed", "assumed"}, 2, 0},
		"the engine's":                    {refused, []string{its}, []string{"engine", "engine"}, 1, 1},
		"the engine's, STS answered late": {refused, []string{"", its}, []string{"", "engine", "engine"}, 2, 2},
		"not the engine's":                {refused, []string{another, its}, []string{"", ""}, 2, 1},
		"AWS cannot be reached":           {errDown, []string{its}, []string{"", ""}, 2, 0},
		"STS is off in the Region":        {failed{errRefused, "RegionDisabledException"}, []string{its}, []string{"", ""}, 2, 0},
	} {
		who, tried := &whoSTS{answers: c.answers}, 0
		creds := &roleToRead{
			arn: "arn:aws:iam::123456789012:role/read-only", sts: who,
			assumed: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				tried++
				return aws.Credentials{AccessKeyID: "assumed"}, c.err
			}),
			engine: credentials.NewStaticCredentialsProvider("engine", "secret", ""),
		}
		for call, want := range c.signs {
			got, err := creds.Retrieve(context.Background())
			if want == "" && !errors.Is(err, c.err) || want != "" && (err != nil || got.AccessKeyID != want) {
				t.Errorf("%s: call %d: %q, %v, want %q", name, call+1, got.AccessKeyID, err, want)
			}
		}
		if tried != c.tried || who.asked != c.asked {
			t.Errorf("%s: tried the role %d times and asked %d times, want %d and %d", name, tried, who.asked, c.tried, c.asked)
		}
	}
}

// STS names a session by its account and the name of its role, without the path.
func TestASessionIsKnownByAccountAndRoleName(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/read-only"
	for _, c := range []struct {
		who, role string
		want      bool
	}{
		{"arn:aws:sts::123456789012:assumed-role/read-only/x", role, true},
		{"arn:aws:sts::123456789012:assumed-role/read-only/x", "arn:aws:iam::123456789012:role/a/path/read-only", true},
		{"arn:aws-cn:sts::123456789012:assumed-role/read-only/x", "arn:aws-cn:iam::123456789012:role/read-only", true},
		{"arn:aws:sts::210987654321:assumed-role/read-only/x", role, false},
		{"arn:aws-cn:sts::123456789012:assumed-role/read-only/x", role, false},
		{"arn:aws:sts::123456789012:assumed-role/read-only-2/x", role, false},
		{"arn:aws:sts::123456789012:assumed-role/a/x", "arn:aws:iam::123456789012:role/a/path/read-only", false},
		{"arn:aws:iam::123456789012:user/read-only", role, false},
		{"arn:aws:iam::123456789012:root", role, false},
		{"arn:aws:sts::123456789012:assumed-role/read-only/x", "read-only", false},
		{"", role, false},
		{"", "", false},
	} {
		if got := isSessionOf(c.who, c.role); got != c.want {
			t.Errorf("%q a session of %q: %v", c.who, c.role, got)
		}
	}
}

// signInWith leaves the SDK nothing to sign in with but what env says, whatever the machine the
// test runs on is set up for.
func signInWith(t *testing.T, env map[string]string) {
	t.Helper()
	none := t.TempDir() + "/none"
	for _, vars := range []map[string]string{{
		"AWS_PROFILE": "", "AWS_DEFAULT_PROFILE": "", "AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none,
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "", "AWS_ROLE_ARN": "",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "", "AWS_CONTAINER_CREDENTIALS_FULL_URI": "",
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
		"AWS_ACCESS_KEY": "", "AWS_SECRET_KEY": "", "AWS_USE_FIPS_ENDPOINT": "", "AWS_USE_DUALSTACK_ENDPOINT": "",
		"AWS_DEFAULTS_MODE": "", "AWS_CA_BUNDLE": "",
	}, env} {
		for name, value := range vars {
			t.Setenv(name, value)
		}
	}
}

// An instance's credentials stay in use past their end while its metadata service gives no
// others: that is the SDK's answer to an outage of that service, and not to be undone.
func TestAnInstanceKeepsItsCredentialsThroughAnOutage(t *testing.T) {
	var out atomic.Bool
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/token"):
			w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
			_, _ = fmt.Fprint(w, "token")
		case strings.HasSuffix(r.URL.Path, "/security-credentials/"):
			_, _ = fmt.Fprint(w, "engine")
		case out.Load():
			http.NotFound(w, r)
		default:
			_, _ = fmt.Fprintf(w, `{"Code":"Success","AccessKeyId":"instance","SecretAccessKey":"s","Token":"t","Expiration":%q}`,
				time.Now().Add(-time.Minute).UTC().Format(time.RFC3339))
		}
	}))
	defer metadata.Close()
	signInWith(t, map[string]string{"AWS_EC2_METADATA_DISABLED": "false", "AWS_EC2_METADATA_SERVICE_ENDPOINT": metadata.URL})
	tr, err := newSDK(context.Background(), Config{Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	creds := tr.(*sdkTransport).ec2.(*ec2.Client).Options().Credentials
	for call := range 3 {
		if got, err := creds.Retrieve(context.Background()); err != nil || got.AccessKeyID != "instance" {
			t.Errorf("call %d: %q, %v, want the credentials it has", call+1, got.AccessKeyID, err)
		}
		out.Store(true)
	}
}

// Every client signs through a session, with a role and without, and a provider that is no
// cache of the SDK's is left as it is.
func TestEveryClientSignsWithASession(t *testing.T) {
	signInWith(t, map[string]string{"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret"})
	for _, role := range []string{"", "arn:aws:iam::123456789012:role/read-only"} {
		tr, err := newSDK(context.Background(), Config{Region: "eu-west-1", RoleARN: role})
		if err != nil {
			t.Fatalf("role %q: %v", role, err)
		}
		s := tr.(*sdkTransport)
		for name, creds := range map[string]aws.CredentialsProvider{
			"ec2":          s.ec2.(*ec2.Client).Options().Credentials,
			"iam":          s.iam.(*iam.Client).Options().Credentials,
			"eks":          s.eks.(*eks.Client).Options().Credentials,
			"lambda":       s.lambda.(*lambda.Client).Options().Credentials,
			"ecs":          s.ecs.(*ecs.Client).Options().Credentials,
			"elb":          s.elb.(*elb.Client).Options().Credentials,
			"apigateway":   s.apigw.(*apigateway.Client).Options().Credentials,
			"apigatewayv2": s.apigwV2.(*apigatewayv2.Client).Options().Credentials,
			"sts":          s.sts.(*sts.Client).Options().Credentials,
		} {
			engine, assumed := creds, creds
			if r, ok := creds.(*roleToRead); ok && r.arn == role {
				engine, assumed = r.engine, r.assumed
			}
			if held, ok := engine.(session); !ok || held.IsCredentialsProvider(&stscreds.AssumeRoleProvider{}) {
				t.Errorf("role %q: as the engine, the %s client signs with a %T", role, name, engine)
			}
			if held, ok := assumed.(session); !ok || held.IsCredentialsProvider(&stscreds.AssumeRoleProvider{}) != (role != "") {
				t.Errorf("role %q: the %s client signs with a %T", role, name, assumed)
			}
		}
	}
	if got, ok := sessionOf(credentials.NewStaticCredentialsProvider("key", "secret", "")).(credentials.StaticCredentialsProvider); !ok {
		t.Errorf("a provider that is no cache became a %T", got)
	}
	if got, ok := sessionOf(aws.NewCredentialsCache(endpointcreds.New("http://127.0.0.1:1"))).(session); !ok {
		t.Errorf("a container's credentials are held by a %T", got)
	}
}

// The call that asks for a role is signed with a session too, whether the engine makes the
// client (AWS_ROLE_ARN) or the SDK does (a profile that takes its role from another's session).
// STS gives a session that is over already, then a good one.
func TestARoleIsAssumedWithASession(t *testing.T) {
	const role = "arn:aws:iam::210987654321:role/read-only"
	for name, c := range map[string]struct{ profile, role string }{
		"the engine's client": {"web", role},
		"the SDK's client":    {"chain", ""},
	} {
		t.Run(name, func(t *testing.T) {
			asked, by, named := 0, "", ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				op, ends := r.FormValue("Action"), time.Now().Add(time.Hour)
				if op == "AssumeRole" {
					by, named = r.Header.Get("Authorization"), r.FormValue("RoleArn")
				} else if asked++; asked == 1 {
					ends = time.Now().Add(-time.Minute)
				}
				_, _ = fmt.Fprintf(w, `<%[1]sResponse><%[1]sResult><Credentials><AccessKeyId>pod%[2]d</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%[3]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
					op, asked, ends.UTC().Format(time.RFC3339))
			}))
			defer srv.Close()
			dir := t.TempDir()
			for file, text := range map[string]string{"token": "token", "config": "[profile web]\nweb_identity_token_file = " + dir + "/token\nrole_arn = arn:aws:iam::123456789012:role/pod\n" +
				"[profile chain]\nrole_arn = " + role + "\nsource_profile = web\n"} {
				if err := os.WriteFile(dir+"/"+file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			signInWith(t, map[string]string{"AWS_PROFILE": c.profile, "AWS_CONFIG_FILE": dir + "/config", "AWS_ENDPOINT_URL_STS": srv.URL})
			tr, err := newSDK(context.Background(), Config{Region: "eu-west-1", RoleARN: c.role})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tr.(*sdkTransport).ec2.(*ec2.Client).Options().Credentials.Retrieve(context.Background()); err != nil || !strings.Contains(by, "Credential=pod2/") || named != role {
				t.Errorf("the role %q was asked for with %.60q, %v, want %q with the pod's second session", named, by, err, role)
			}
		})
	}
}

// The engine reads each account with the role given for it, the one it has already among them. A
// pod on EKS has one, by IRSA - where EKS puts the role in AWS_ROLE_ARN, which is where the engine
// takes its roles from too - or by Pod Identity.
func TestTheEngineReadsWithTheRoleItHas(t *testing.T) {
	const (
		pod   = "arn:aws:iam::123456789012:role/eks/reader"
		other = "arn:aws:iam::210987654321:role/reader" // the same name in another account
	)
	dir := t.TempDir()
	for file, text := range map[string]string{"token": "token",
		"config": "[profile web]\nweb_identity_token_file = " + dir + "/token\nrole_arn = arn:aws:iam::123456789012:role/profile\n"} {
		if err := os.WriteFile(dir+"/"+file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	irsa := map[string]string{"AWS_ROLE_ARN": pod, "AWS_WEB_IDENTITY_TOKEN_FILE": dir + "/token"}
	podIdentity := map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "the server's", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": dir + "/token"}
	keys := map[string]string{"AWS_ACCESS_KEY_ID": "key", "AWS_SECRET_ACCESS_KEY": "secret"}
	profile := map[string]string{"AWS_PROFILE": "web", "AWS_CONFIG_FILE": dir + "/config"}
	for _, c := range []struct {
		name  string
		env   []map[string]string
		roles string
		want  []string // for each account, who signs: a role, and before it who assumed it
	}{
		{"IRSA, no role named", []map[string]string{irsa}, "", []string{pod}},
		{"IRSA, the pod's own", []map[string]string{irsa}, pod, []string{pod}},
		{"IRSA, another account's", []map[string]string{irsa}, other, []string{pod + " > " + other}},
		{"IRSA, both", []map[string]string{irsa}, pod + ", " + other, []string{pod, pod + " > " + other}},
		{"Pod Identity, no role named", []map[string]string{podIdentity}, "", []string{pod}},
		{"Pod Identity, the pod's own", []map[string]string{podIdentity}, pod, []string{pod}},
		{"Pod Identity, both", []map[string]string{podIdentity}, other + "," + pod, []string{pod + " > " + other, pod}},
		{"IRSA, but keys that the SDK takes first", []map[string]string{irsa, keys}, pod, []string{"key > " + pod}},
		{"keys", []map[string]string{keys, {"AWS_ROLE_ARN": pod}}, pod, []string{"key > " + pod}},
		{"a profile's web identity", []map[string]string{profile, {"AWS_ROLE_ARN": pod}}, pod, []string{"arn:aws:iam::123456789012:role/profile > " + pod}},
		{"a list with blanks around one role", []map[string]string{keys}, " " + other + " ,", []string{"key > " + other}},
		{"a list that names none", []map[string]string{keys}, " ,", []string{"nobody"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Each session's key is named after who asked for it, so the key of a call says it all.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ends := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
				if r.Method == http.MethodGet { // what hands a pod its credentials with Pod Identity
					_, _ = fmt.Fprintf(w, `{"AccessKeyId":%q,"SecretAccessKey":"s","Token":"t","Expiration":%q}`, pod, ends)
					return
				}
				_, by, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
				by, _, _ = strings.Cut(by, "/20") // the date the key's scope starts with
				op, who := r.FormValue("Action"), r.FormValue("RoleArn")
				switch op {
				case "GetCallerIdentity":
					as := "arn:aws:iam::123456789012:user/" + by
					if account, name, ok := strings.Cut(by, ":role/"); ok {
						as = strings.Replace(account, ":iam:", ":sts:", 1) + ":assumed-role/" + path.Base(name) + "/session"
					}
					_, _ = fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>%s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, as)
					return
				case "AssumeRole":
					if who == by || !strings.HasPrefix(who, "arn:") {
						w.WriteHeader(http.StatusForbidden)
						_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`)
						return
					}
					who = by + " > " + who
				}
				_, _ = fmt.Fprintf(w, `<%[1]sResponse><%[1]sResult><Credentials><AccessKeyId>%[2]s</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%[3]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
					op, strings.ReplaceAll(who, ">", "&gt;"), ends)
			}))
			defer srv.Close()
			env := map[string]string{"AWS_ENDPOINT_URL_STS": srv.URL}
			for _, vars := range c.env {
				maps.Copy(env, vars)
			}
			if env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] != "" {
				env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = srv.URL
			}
			signInWith(t, env)
			src, err := NewFromConfig(context.Background(), Config{Mode: "sdk", Region: "eu-west-1", RoleARN: c.roles})
			if err != nil {
				t.Fatal(err)
			}
			accounts := []*Connector{}
			switch s := src.(type) {
			case *Connector:
				accounts = append(accounts, s)
			case *multiConnector:
				accounts = s.accounts
			}
			var got []string
			for _, a := range accounts {
				held, err := a.t.(*sdkTransport).ec2.(*ec2.Client).Options().Credentials.Retrieve(context.Background())
				if err != nil {
					held.AccessKeyID = "nobody"
				}
				got = append(got, held.AccessKeyID)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("read as %q, want %q", got, c.want)
			}
		})
	}
}

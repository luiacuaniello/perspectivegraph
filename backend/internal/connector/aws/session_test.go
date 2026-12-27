package aws

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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
// provider can by asking it: session has to answer for the cache it wraps.
func TestASessionRefusedByAWSIsReplacedAtOnce(t *testing.T) {
	client := &roleSTS{lasts: []time.Duration{time.Hour, time.Hour}, err: errDown}
	creds := sessionOf(aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(client, "arn:aws:iam::123456789012:role/read-only")))
	first, err := creds.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cache, ok := creds.(interface{ InvalidateCredentials(aws.Credentials) })
	if !ok {
		t.Fatal("the SDK cannot tell the session that its credentials were refused")
	}
	cache.InvalidateCredentials(first)
	if got, err := creds.Retrieve(context.Background()); err != nil || got.AccessKeyID != "session2" {
		t.Errorf("after the refusal: %q, %v, want session2", got.AccessKeyID, err)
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
			held, ok := creds.(session)
			if !ok {
				t.Errorf("role %q: the %s client signs with a %T", role, name, creds)
				continue
			}
			if assumed := held.IsCredentialsProvider(&stscreds.AssumeRoleProvider{}); assumed != (role != "") {
				t.Errorf("role %q: the %s client signs as the role: %v", role, name, assumed)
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

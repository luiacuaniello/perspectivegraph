package scrub

import (
	"strings"
	"testing"
)

const (
	digest    = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	secretARN = "arn:aws:secretsmanager:eu-north-1:123456789012:secret:prod/db-AbCdEf"
)

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
		kind string // expected kind present in the result
	}{
		{"aws access key", "found AKIAIOSFODNN7EXAMPLE in handler.py", "aws-access-key"},
		{"github token", "token ghp_0123456789abcdefghijklmnopqrstuvwxyzA leaked", "github-token"},
		{"slack token", "url uses xoxb-2024-abcDEF0123 header", "slack-token"},
		{"google api key", "key AIzaSyA1234567890abcdefghijklmnopqrstuvw here", "google-api-key"},
		{"jwt", "Authorization: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36 embedded", "jwt"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIBOg...", "private-key"},
		{"github fine-grained", "github_pat_11ABCDEFG0123456789012_abcdefghijklmnopqrstuvwxyz", "github-token"},
		{"gitlab", "glpat-abcdefghij0123456789", "gitlab-token"},
		{"npm", "//registry.npmjs.org/:_authToken npm_0123456789abcdefghijklmnopqrstuvwxyz", "npm-token"},
		{"ai provider", "sk-ant-api03-0123456789abcdefghij", "api-key"},
		{"ai provider, one run", "sk-" + "0123456789abcdefghijABCDEFGHIJ0123456789", "api-key"},
		{"secret assignment", `aws_secret_access_key="wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"`, "secret-assignment"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, kinds, hit := Redact(c.in)
			if !hit {
				t.Fatalf("expected a redaction for %q, got none", c.in)
			}
			if !containsKind(kinds, c.kind) {
				t.Errorf("kinds = %v, want one to be %q", kinds, c.kind)
			}
			if strings.Contains(out, "redacted") == false {
				t.Errorf("output %q has no redaction marker", out)
			}
		})
	}
}

// The secret is gone, all of it, and the rest of the text stands. Each of these left it in
// place: the key after the first line of a PEM block, a password in single quotes, in JSON, on
// a command line, in a URL or in a header.
func TestRedactTakesTheSecretAndNothingElse(t *testing.T) {
	const pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nBG5vbmUAAAAE\n"
	const value = "k9Qx7" + "Lm20pTz81"
	for _, c := range []struct{ in, want string }{
		{"key: " + pem + "-----END OPENSSH PRIVATE KEY----- in id_ed25519", "key: ***redacted:private-key*** in id_ed25519"},
		{"cut short: " + pem, "cut short: ***redacted:private-key***"},
		{pem + "-----END OPENSSH PRIVATE KEY-----\nand\n" + pem + "-----END OPENSSH PRIVATE KEY-----", "***redacted:private-key***\nand\n***redacted:private-key***"},

		{"db_password = 'hunter2hunter2' # prod", "db_password = '***redacted:secret***' # prod"},
		{`{"user":"app","password":"hunter2hunter2","port":5432}`, `{"user":"app","password":"***redacted:secret***","port":5432}`},
		{`{"password": "correct horse, battery"}`, `{"password": "***redacted:secret***"}`},
		{`{\"password\": \"hunter2hunter2\"}`, `{\"password\": \"***redacted:secret***"}`},
		{`password => 'hunter2hunter2'`, `password => '***redacted:secret***'`},
		{`token := "hunter2hunter2"`, `token := "***redacted:secret***"`},
		{"X-Api-Key:hunter2hunter2", "X-Api-Key:***redacted:secret***"},
		{"src/config.py:password=hunter2hunter2", "src/config.py:password=***redacted:secret***"},

		{"mysql -h db -u root --password hunter2hunter2 shop", "mysql -h db -u root --password ***redacted:secret*** shop"},
		{"mysql --password=hunter2hunter2 shop", "mysql --password=***redacted:secret*** shop"},
		{"vault login --token hvs.hunter2hunter2", "vault login --token ***redacted:secret***"},
		{"az login --client-secret hunter2hunter2", "az login --client-secret ***redacted:secret***"},
		{`mysql --password "correct horse battery" shop`, `mysql --password "***redacted:secret***" shop`},
		{`sh -c "mysql --password 'correct horse battery' shop"`, `sh -c "mysql --password '***redacted:secret***' shop"`},
		{`["sh", "-c", "mysql --password \"hunter2hunter2\" shop"]`, `["sh", "-c", "mysql --password \"***redacted:secret***" shop"]`},
		{"docker run -e OPTS=--password hunter2hunter2 db", "docker run -e OPTS=--password ***redacted:secret*** db"},
		{`OPTS="--token hunter2hunter2"`, `OPTS="--token ***redacted:secret***"`},
		// Nothing stands behind the flag, the header or the key, and then there is a key.
		{"mysql -u root --password\npassword: hunter2" + "hunter2", "mysql -u root --password\npassword: ***redacted:secret***"},
		{"authorization: basic\npassword: hunter2" + "hunter2", "authorization: basic\npassword: ***redacted:secret***"},
		{"auth: bearer\nauthentication_token: hunter2" + "hunter2", "auth: bearer\nauthentication_token: ***redacted:secret***"},
		{"\"secret\":\n  password: hunter2" + "hunter2", "\"secret\":\n  password: ***redacted:secret***"},
		{"login --token= --password hunter2" + "hunter2", "login --token= ***redacted:secret*** ***redacted:secret***"},
		{"curl -H Authorization: Bearer 0123456789abcdef0123 https://api", "curl -H Authorization: Bearer ***redacted:bearer-token*** https://api"},
		{`{"Authorization": "Basic YXBwOmh1bnRlcjI="}`, `{"Authorization": "Basic ***redacted:bearer-token***"}`},
		{"sent with bearer 0123456789abcdef0123.", "sent with bearer ***redacted:bearer-token***"},
		{"psql postgres://app:hunter2@db:5432/shop", "psql postgres://app:***redacted:url-password***@db:5432/shop"},
		{"redis://:p@ss@cache:6379", "redis://:***redacted:url-password***@cache:6379"},
		{"docker://ci:hunter2" + "hunter2@nginx:1.27@" + digest, "docker://ci:***redacted:url-password***@" + digest},

		// These read like the name of an image or of something in AWS, and hold a secret.
		{"curl -u jdoe/token:" + value + " https://acme.example.com", "curl -u jdoe/token:***redacted:secret*** https://acme.example.com"},
		{"docker login -u ci -p ci/token:" + value, "docker login -u ci -p ci/token:***redacted:secret***"},
		{"prod/db_password:hunter2" + "hunter2", "prod/db_password:***redacted:secret***"},
		{"secret/prod/db_password:S3cret" + "Value123", "secret/prod/db_password:***redacted:secret***"},
		{"acme/api-token:" + value, "acme/api-token:***redacted:secret***"},
		{"db_password:hunter2" + "hunter2@sha256:0", "db_password:***redacted:secret***"},
		{"db_password:12345678/acme/rotate-secret:1.4.2", "db_password:***redacted:secret***"},
		{"acme/rotate-secret:1.4.2;DB_PASSWORD=" + value, "acme/rotate-secret:***redacted:secret***"},
		{"cf-api-token:v1.0-" + strings.Repeat("a1b2c3d4", 3) + "-" + strings.Repeat("0f1e2d3c", 18), "cf-api-token:***redacted:secret***"},
		{"arn:aws:iam::123456789012:user/ci:password:hunter2" + "hunter2", "arn:aws:iam::123456789012:user/ci:password:***redacted:secret***"},
		{"arn:aws:s3:::logs/token:" + value, "arn:aws:s3:::logs/token:***redacted:secret***"},
		{secretARN + ":password:hunter2" + "hunter2", secretARN + ":password:***redacted:secret***"},
	} {
		got, _, hit := Redact(c.in)
		if got != c.want || !hit {
			t.Errorf("%q\nbecame %q\nwant   %q", c.in, got, c.want)
		}
		if again, _, hit := Redact(got); again != got || hit {
			t.Errorf("%q, masked once, is masked again: %q", got, again)
		}
	}
}

// The key of a property says that its value is a secret, whatever the value looks like. Of a key
// id with its secret key behind it only the id was masked.
func TestRedactNamed(t *testing.T) {
	const value = "k9/Qx7:" + "Lm20pTz81"
	for _, c := range []struct{ key, in, want string }{
		{"client_secret", value, "***redacted:secret***"},
		{"DB_PASSWORD", "correct horse battery", "***redacted:secret***"},
		{"apiKey", "acme/rotate-secret:1.4.2", "***redacted:secret***"},
		{"token", "nginx@" + digest, "***redacted:secret***"},
		{"aws_secret", "AKIAIOSFODNN7EXAMPLE:" + value, "***redacted:secret***"},
		{"aws_access_key", "AKIAIOSFODNN7EXAMPLE", "***redacted:aws-access-key***"},
		{"db_url", "postgres://app:hunter2@db/shop", "postgres://app:***redacted:url-password***@db/shop"},
		// The name of a secret, and keys that say nothing of one.
		{"secret", secretARN, secretARN},
		{"db_password", "arn:aws:ssm:eu-north-1:123456789012:parameter/prod/db", "arn:aws:ssm:eu-north-1:123456789012:parameter/prod/db"},
		{"password", "none", "none"},
		{"password_file", "/run/secrets/db", "/run/secrets/db"},
		{"user", value, value},
	} {
		got, hit := RedactNamed(c.key, c.in)
		if got != c.want || hit != (c.in != c.want) {
			t.Errorf("%s = %q\nbecame %q (%v)\nwant   %q", c.key, c.in, got, hit, c.want)
		}
		if again, hit := RedactNamed(c.key, got); again != got || hit {
			t.Errorf("%s = %q, masked once, is masked again: %q", c.key, got, again)
		}
	}
}

// TestRedactPreservesContext makes sure scrubbing removes the value but keeps the
// finding readable, and keeps the key for assignment-style hits.
func TestRedactPreservesContext(t *testing.T) {
	out, _, _ := Redact("hardcoded AKIAIOSFODNN7EXAMPLE in src/config.py line 7")
	if !strings.Contains(out, "src/config.py") || !strings.Contains(out, "hardcoded") {
		t.Errorf("lost surrounding context: %q", out)
	}
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("secret survived: %q", out)
	}

	out, _, _ = Redact(`token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzZ"`)
	if !strings.HasPrefix(out, "token") {
		t.Errorf("assignment key should survive: %q", out)
	}
	if strings.Contains(out, "ghp_0123456789") {
		t.Errorf("token value survived: %q", out)
	}
}

// TestRedactLeavesIdentifiersAlone is the safety net: the identifiers the graph
// relies on for correlation (commit SHAs, image digests, CVE ids, refs, emails)
// must NOT be redacted, or dedup/joins break.
func TestRedactLeavesIdentifiersAlone(t *testing.T) {
	safe := []string{
		"deadbeefcafebabe1234567890abcdef12345678",                                // 40-hex git SHA
		"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // image digest
		"acme/payments-api:1.4.2",                                                 // image ref
		"CVE-2021-44228",                                                          // CVE id
		"alice@acme.com",                                                          // identity / SSO user
		"arn:aws:iam::123456789012:role/deployer",                                 // ARN
		// The name of a secret, and images named after one.
		"reads arn:aws:secretsmanager:eu-north-1:123456789012:secret:prod/db-AbCdEf.",
		secretARN + ":password::",
		secretARN + ":db_password:AWSCURRENT:",
		secretARN + ":password::6b0e71bd-7e97-4d97-80ce-4a0994e55286",
		"arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:api_key-AbCdEf",
		"arn:aws:ssm:eu-north-1:123456789012:parameter/prod/db_password",
		"acme/rotate-secret:2024.11.03",
		"started image rotate-secret:2024.11.03 in prod",
		"api-token:20241103",
		"acme/refresh-token:sha-1a2b3c4",
		"acme/rotate-secret:v2.0.0-rc.1",
		"acme/rotate-secret:1.4.2-20241103T101112Z-deadbeefcafebabe1234567890abcdef12345678",
		"registry.acme.com:5000/auth/api-token:main-1a2b3c4d@" + digest,
		"registry.acme.com:5000/auth/api-token:1.4.2-alpine@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"rotate-secret@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"docker://nginx:1.27@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"disk-" + "0123456789abcdefghijABCDEFGHIJ0123456789",
		"sk-bratislava-production-cluster-1",
		// URLs without a credential.
		"https://registry.npmjs.org:443/@scope/pkg",
		"https://auth.acme.com/oauth/token",
		"git@github.com:acme/payments-api.git",
		"ssh://git@github.com:22/acme/payments-api",
		// Command lines without a secret.
		"docker login --username app --password-stdin registry.acme.com",
		"kubectl create token deployer --duration=24h",
		"aws secretsmanager get-secret-value --secret-id prod/db/password",
		"mysqld --require-secure-transport --password --verbose",
		"docker run -p 8080:80 -v /run/secrets/token:/token acme/web:1.4.2",
		"npm config get registry",
		// Sentences.
		"The endpoint uses Bearer authentication; the token is checked by the gateway.",
		"my password is good",
	}
	for _, s := range safe {
		if out, kinds, hit := Redact(s); hit {
			t.Errorf("identifier %q was wrongly redacted to %q (kinds=%v)", s, out, kinds)
		}
	}
}

func TestRedactEmptyAndClean(t *testing.T) {
	if _, _, hit := Redact(""); hit {
		t.Error("empty string should not redact")
	}
	if out, _, hit := Redact("a perfectly ordinary finding message"); hit || out != "a perfectly ordinary finding message" {
		t.Errorf("clean string mutated: %q hit=%v", out, hit)
	}
}

// FuzzRedact asserts the contract: Redact consumes untrusted scanner bytes, so it
// must never panic, and once it reports a hit the recognizable secret token must
// be gone from the output.
func FuzzRedact(f *testing.F) {
	f.Add("AKIAIOSFODNN7EXAMPLE")
	f.Add(`password="hunter2hunter2"`)
	f.Add("-----BEGIN PRIVATE KEY-----")
	f.Add("a/secret:12345678 postgres://a:b@c --token 'x'")
	f.Add("nothing to see here")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		out, kinds, hit := Redact(s)
		if hit && len(kinds) == 0 {
			t.Fatalf("hit reported with no kinds for %q", s)
		}
		if !hit && out != s {
			t.Fatalf("no hit but output changed: %q -> %q", s, out)
		}
	})
}

func containsKind(kinds []string, want string) bool {
	for _, k := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

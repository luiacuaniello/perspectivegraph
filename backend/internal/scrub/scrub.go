// Package scrub redacts secret-looking values out of free text before it is
// persisted.
//
// PerspectiveGraph ingests the raw output of scanners (Trivy, Semgrep, Falco, …)
// and cloud exports. That output can incidentally carry a live credential - an
// AWS key in a finding's message, a token on a Falco command line, a private key
// in a config asset. The graph is a map of how to attack the org, so
// the one thing it must never become is a *store of the secrets themselves*: a
// single read of the attack map would then hand an attacker working credentials.
//
// Redact masks high-precision secret patterns (and `secret=…` style assignments)
// while leaving the surrounding finding intact - you still learn "an AWS key is
// hardcoded in config.py:7", you just don't learn the key. Patterns are kept
// deliberately specific so they never collide with the git SHAs, image digests,
// and refs the graph legitimately stores for correlation. It is best-effort: it
// masks the forms listed here, and no others.
package scrub

import (
	"regexp"
	"sort"
)

type pattern struct {
	kind string
	re   *regexp.Regexp
	// repl is the replacement template (regexp.ReplaceAllString semantics, so $1
	// etc. refer to capture groups). Empty means replace the whole match with the
	// standard marker for this kind.
	repl string
	// not, when set, matches what re finds and is no secret.
	not *regexp.Regexp
}

// marker is what a redacted secret is replaced with. It records *that* a secret
// was present (and its class) without disclosing the value.
func marker(kind string) string { return "***redacted:" + kind + "***" }

// words name a secret when what stands beside them is its value.
const words = `(?:password|passwd|secret|api[_-]?key|access[_-]?key|token)`

// key is such a name with what code, JSON and headers write between it and the value. Where
// the value is missing the next key follows, as in "secret:\n  password: …", so there can be more
// than one before the value.
const key = `(?:[\w./:@-]*?` + words + `\\*["']?\s*(?::=|=>|==|=|:)\s*\\*)`

// names reads like an assignment and is none: the ARN of a secret, also with the key, the stage
// and the version that ECS writes behind it, an image with its digest, and an image named after a
// secret with a version or a date behind it ("acme/rotate-secret:1.4.2-alpine"). What else stands
// behind such a name is masked: "ci/token:…" may well be a user, and then a password.
var names = regexp.MustCompile(`^(?:` +
	`arn:aws[\w-]*:secretsmanager:[\w-]+:\d{12}:secret:[\w/.@+*-]+(?::[\w.-]*:(?:AWS[A-Z]+)?:[0-9a-f-]*)?` +
	`|[\w./-]+(?::\d{1,5}/[\w./-]+)?(?::[\w.-]+)?@sha256:[0-9a-f]{64}` +
	`|(?:[\w.-]+(?::\d{1,5})?/)?[\w./-]*[\w]-(?:secret|token|password|api-?key):` + tag + `)[).;\]]*$`)

// tag is what a release or a build calls an image: 1.4.2-alpine, v2.0.0, 20241103, sha-1a2b3c4.
// Some keys start like a version too, so what follows one is no longer than a time and a commit.
const tag = `(?:v?\d+(?:\.\d+)+(?:[-+_][\w.-]{0,60})?|20\d\d(?:0[1-9]|1[0-2])(?:[0-2]\d|3[01])|sha-[0-9a-f]{7,40})`

// named is an ARN and nothing else: a property called "secret" may hold the name of one.
var named = regexp.MustCompile(`^arn:aws[\w-]*:[\w-]+:[\w-]*:(?:\d{12}|aws)?:[\w:/.@+*-]+$`)

// onlyMarker is a value that is masked already, all of it.
var onlyMarker = regexp.MustCompile(`^\*\*\*redacted:[\w-]+\*\*\*$`)

// patterns are ordered most-specific first. Each is anchored on a structural
// signature (a vendor prefix, a PEM header, a JWT shape, or an explicit
// key/secret/token assignment) - never a bare "looks like base64/hex", which
// would shred commit SHAs and sha256 digests.
var patterns = []pattern{
	// AWS access key id (AKIA…) and temporary id (ASIA…).
	{kind: "aws-access-key", re: regexp.MustCompile(`\bA[SK]IA[0-9A-Z]{16}\b`)},
	// GitHub personal/OAuth/server/refresh tokens, and the fine-grained ones.
	{kind: "github-token", re: regexp.MustCompile(`\bgh[posru]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{20,}`)},
	{kind: "gitlab-token", re: regexp.MustCompile(`\bglpat-[\w-]{20,}`)},
	{kind: "npm-token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	// The keys of the AI providers. A plain "sk-" may start a name, so what follows is
	// either one of their prefixes or one long run without a hyphen.
	{kind: "api-key", re: regexp.MustCompile(`\bsk-(?:(?:ant|proj|svcacct|admin|or-v1)-[\w-]{20,}|[A-Za-z0-9]{32,})`)},
	// Slack bot/user/app tokens.
	{kind: "slack-token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	// Google API key (AIza + 35 chars).
	{kind: "google-api-key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`)},
	// JSON Web Token (header.payload.signature).
	{kind: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	// PEM private key: the whole block, or what there is of one that was cut short.
	{kind: "private-key", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`)},
	// The password in a URL. What stands there in an image pinned by digest is its tag.
	{
		kind: "url-password",
		re:   regexp.MustCompile(`(://[^\s/:@"']*:)[^\s/"']+(@(?:sha256:)?)`),
		repl: "$1" + marker("url-password") + "$2",
		not:  regexp.MustCompile(`^[^@]*@sha256:$`),
	},
	// An Authorization header, on one line: on the next one there can be a key. A shorter word
	// after a bare "Bearer" is one of a sentence.
	{
		kind: "bearer-token",
		re:   regexp.MustCompile(`(?i)(authorization\\*["']?\s*[:=]\s*\\*["']?(?:bearer|basic|token)[ \t]+)[^\s"',]{8,}|(\bbearer[ \t]+)[\w.~+/=-]{16,}`),
		repl: "$1$2" + marker("bearer-token"),
	},
	// `--password VALUE` on a command line, the flag's name at its end: --password-file
	// takes no password. In quotes the value goes on to the closing one.
	{
		kind: "secret-flag",
		re: regexp.MustCompile(`(?i)((?:^|[\s"'=])--?[\w-]*(?:password|passwd|token|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret)\s+\\*` + key + `*)` +
			`(?:(")[^"]{8,}"?|(')[^']{8,}'?|[^\s"'-][^\s"']{7,})`),
		repl: "$1$2$3" + marker("secret") + "$2$3",
	},
	// Generic `password|secret|api_key|access_key|token = VALUE` assignment, as code, JSON
	// and headers write it: mask only the value, keep the key + separator so the finding
	// still reads. The keyword is routinely embedded in a snake_case identifier
	// (aws_secret_access_key, db_password). The trailing separator+value structure
	// is what gates a match, so prose like "my password is good" is left alone.
	// Value must be 8+ chars to avoid eating version tags and short flags; without quotes
	// it ends at a space.
	{
		kind: "secret-assignment",
		re: regexp.MustCompile(`(?i)(` + key + `+)` +
			`(?:(")[^"]{8,}"?|(')[^']{8,}'?|[^\s"',]{8,})`),
		repl: "$1$2$3" + marker("secret") + "$2$3",
		not:  names,
	},
}

// secretKey is the key of a property whose value is a secret.
var secretKey = regexp.MustCompile(`(?i)` + words + `$`)

// RedactNamed is Redact for a value whose key says what it is: the password in
// {"password": "…"} looks like nothing on its own. All of it is masked, also where Redact
// knows a part: in {"secret": "AKIA…:…"} what stands behind the key id is the secret.
func RedactNamed(key, value string) (string, bool) {
	out, _, hit := Redact(value)
	if len(value) >= 8 && secretKey.MatchString(key) && !named.MatchString(value) && !onlyMarker.MatchString(out) {
		return marker("secret"), true
	}
	return out, hit
}

// Redact masks every secret-looking substring in s. It returns the cleaned
// string, the sorted, deduplicated kinds of secret that were found, and whether
// anything was masked. It is a pure function - safe to call on untrusted input,
// and it never panics.
func Redact(s string) (string, []string, bool) {
	if s == "" {
		return s, nil, false
	}
	out := s
	seen := map[string]bool{}
	for _, p := range patterns {
		repl := p.repl
		if repl == "" {
			repl = marker(p.kind)
		}
		masked := p.re.ReplaceAllStringFunc(out, func(found string) string {
			if p.not != nil && p.not.MatchString(found) {
				return found
			}
			return p.re.ReplaceAllString(found, repl)
		})
		if masked != out {
			seen[p.kind] = true
			out = masked
		}
	}
	if len(seen) == 0 {
		return s, nil, false
	}
	kinds := make([]string, 0, len(seen))
	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return out, kinds, true
}

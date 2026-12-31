package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/cloudnet"
)

// The labs build things on a real AWS account, so no test can run them there. Their shell can
// be run: with commands of the same name first on the PATH, which write down how they were
// called and answer what the case needs, AWS's refusals among them.
//
// The scripts are outside the Go module, where the test cache does not look: after a change to
// one, run these with -count=1. CI's coverage gate does.
type labRun struct {
	script string
	args   []string
	env    []string
	stubs  map[string]string // command -> what it does, in bash
}

// Every stand-in starts with this: a log of the calls, and what most of them need. $LAB is a
// folder of the run's own, where they can keep what they were told.
const stubPrologue = `#!/bin/bash
refuse() { printf '\nAn error occurred (%s) when calling the operation: refused\n' "$1" >&2; exit 254; }
option() { local want="$1"; shift; while [ $# -gt 0 ]; do [ "$1" = "$want" ] && echo "$2"; shift; done; }
profile=$(option --profile "$@")
echo "${0##*/} [${profile:-${AWS_PROFILE:-}}] $*" >>"$LAB/calls"
for word in "$@"; do case " ${REFUSED:-} " in *" $word "*) refuse ExpiredToken ;; esac; done
`

type labResult struct {
	exit  int
	out   string   // what it printed, stdout and stderr in the order written
	calls []string // the stand-ins it ran, "command [AWS profile] arguments"
	tree  string   // the copy of the repository it ran in
}

func (r labRun) run(t *testing.T) labResult {
	t.Helper()
	bash := "/bin/bash" // on a Mac 3.2, the oldest one the scripts have to run on
	if _, err := os.Stat(bash); err != nil {
		t.Skip("no /bin/bash")
	}
	// A copy, because a lab writes its record beside the engine's source.
	tree := t.TempDir()
	if err := os.CopyFS(filepath.Join(tree, "scripts"), os.DirFS("../../../scripts")); err != nil {
		t.Fatal(err)
	}
	bin, state, tmp := filepath.Join(tree, "bin"), filepath.Join(tree, "state"), filepath.Join(tree, "tmp")
	for _, dir := range []string{bin, state, tmp, filepath.Join(tree, "backend", "internal", "labrecord", "records")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A Mac's mktemp does not look at TMPDIR, where the check for files left behind looks.
	stubs := map[string]string{"sleep": "", "git": "exit 1", "mktemp": `exec /usr/bin/mktemp "$@" "$TMPDIR/tmp.XXXXXX"`}
	for name, body := range r.stubs {
		stubs[name] = body
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stubPrologue+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, append([]string{filepath.Join(tree, "scripts", r.script)}, r.args...)...)
	cmd.Dir, cmd.WaitDelay = tree, time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a stand-in can press Ctrl-C: kill -INT 0
	cmd.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin", "HOME="+tree, "TMPDIR="+tmp, "LAB="+state,
		"PROFILE=", "AWS_PROFILE=", "REGION=", "KEEP=", "TAG=", "PREFIX=", "STATE_DIR=", "GO=")
	cmd.Env = append(cmd.Env, r.env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s did not end\n%s", r.script, out.String())
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(filepath.Join(state, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(tmp); len(left) > 0 {
		t.Errorf("%s left %d temporary file(s) behind, %s first", r.script, len(left), left[0].Name())
	}
	exit := cmd.ProcessState.ExitCode()
	if end, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && end.Signaled() {
		exit = 128 + int(end.Signal()) // as a shell reports it
	}
	return labResult{exit: exit, out: out.String(), calls: strings.Split(strings.TrimSpace(string(calls)), "\n"), tree: tree}
}

// called counts the calls that contain all the words.
func (r labResult) called(words ...string) int {
	n := 0
	for _, call := range r.calls {
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(call, w) }) {
			n++
		}
	}
	return n
}

// expect checks the exit code, that the output has each of says in this order, that its last
// lines have ends, and that it never says never.
func (r labResult) expect(t *testing.T, exit int, says []string, ends, never string) {
	t.Helper()
	if r.exit != exit {
		t.Errorf("exit %d, want %d", r.exit, exit)
	}
	rest := r.out
	for _, want := range says {
		_, after, found := strings.Cut(rest, want)
		if !found {
			t.Errorf("it does not say %q, or says it too early", want)
			continue
		}
		rest = after
	}
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if last := strings.Join(lines[max(0, len(lines)-4):], "\n"); !strings.Contains(last, ends) {
		t.Errorf("its last lines do not say %q", ends)
	}
	if never != "" && strings.Contains(r.out, never) {
		t.Errorf("it says %q", never)
	}
	if t.Failed() {
		t.Logf("%s\ncalls:\n%s", r.out, strings.Join(r.calls, "\n"))
	}
}

// The harness opens port 22 of a machine built to be broken into, and closes it. It may say
// CLOSED only when AWS confirmed it.
func TestTheHarnessSaysWhetherItsWindowIsClosed(t *testing.T) {
	const byHand = "AWS_PROFILE=mine aws ec2 revoke-security-group-ingress --region us-east-1 --group-id sg-0lab --protocol tcp --port 22 --cidr 0.0.0.0/0"
	const noAnswer = `echo 'Could not connect to the endpoint URL: "https://ec2.us-east-1.amazonaws.com/"' >&2; exit 255`
	for _, c := range []struct {
		name              string
		seed              string // what AWS answers when asked for the instance's name
		authorize, revoke string // what AWS answers; nothing is yes
		exit, revokes     int
		says              []string
		ends, never       string
	}{
		{name: "opened and closed", exit: 0, revokes: 1, says: []string{"internet window OPEN", "internet window CLOSED"}, never: "there before"},
		{name: "AWS refuses to close it", revoke: "refuse ExpiredToken", exit: 1, revokes: 6,
			says: []string{"internet window OPEN", "may still be OPEN", "AWS said: An error occurred (ExpiredToken)"}, ends: byHand, never: "CLOSED"},
		{name: "a call that is throttled", revoke: `[ "$(grep -c revoke "$LAB/calls")" -lt 3 ] && refuse RequestLimitExceeded`, exit: 0, revokes: 3,
			says: []string{"internet window CLOSED"}, never: "may still be"},
		{name: "a rule that was there before", authorize: "refuse InvalidPermission.Duplicate", exit: 0, revokes: 1,
			says: []string{"already allowed on sg-0lab:22", "internet window CLOSED", "there before this run", "AWS_PROFILE=mine aws ec2 authorize-security-group-ingress --region us-east-1 --group-id sg-0lab"}},
		{name: "AWS refuses to open it", authorize: "refuse UnauthorizedOperation", exit: 1, revokes: 0,
			ends: "AWS refused to open the window: An error occurred (UnauthorizedOperation)", never: "OPEN"},
		{name: "no answer to the opening, and no rule", authorize: noAnswer, revoke: "refuse InvalidPermission.NotFound", exit: 1, revokes: 1,
			says: []string{"AWS did not say whether the window opened", "internet window CLOSED"}, never: "may still be"},
		{name: "no answer to the opening, nor to the closing", authorize: noAnswer, revoke: noAnswer, exit: 1, revokes: 3,
			says: []string{"AWS did not say whether the window opened", "may still be OPEN"}, ends: byHand, never: "CLOSED"},
		// AWS's own failure is no refusal: the rule may be there.
		{name: "AWS breaks off while it opens", authorize: "refuse InternalError", exit: 1, revokes: 1,
			says: []string{"AWS broke off while opening the window: An error occurred (InternalError)", "internet window CLOSED"}, never: "refused to open"},
		{name: "AWS is unavailable, and stays so", authorize: "refuse ServiceUnavailable", revoke: "refuse ServiceUnavailable", exit: 1, revokes: 3,
			says: []string{"AWS broke off while opening the window", "may still be OPEN"}, ends: byHand, never: "CLOSED"},
		{name: "AWS fails without a name for it", authorize: "refuse 503", exit: 1, revokes: 1,
			says: []string{"AWS broke off while opening the window: An error occurred (503)", "internet window CLOSED"}, never: "refused to open"},
		{name: "the last of several tries is refused", authorize: `refuse 'RequestLimitExceeded) when calling the operation (reached max retries: 4'`, exit: 1, revokes: 1,
			says: []string{"AWS broke off while opening the window", "internet window CLOSED"}, never: "refused to open"},
		// Ctrl-C reaches the script and what it runs. The second one comes while it closes.
		{name: "a second Ctrl-C", authorize: "kill -INT 0; sleep 1", revoke: `[ "$(grep -c revoke "$LAB/calls")" -lt 2 ] && { kill -INT 0; refuse RequestLimitExceeded; }`, exit: 130, revokes: 2,
			says: []string{"closing the internet window", "internet window CLOSED"}, never: "may still be"},
		{name: "a warning beside the answer", seed: "echo 'a Python too old' >&2; echo cg-web", exit: 0, revokes: 1,
			says: []string{"scenario seed: cg-web", "no scored path from the scenario's instance ('cg-web')"}, never: "a Python too old"},
		{name: "AWS does not say which instance it is", seed: "refuse ExpiredToken", exit: 1, revokes: 0,
			ends: "AWS did not say which instance is behind sg-0lab: An error occurred (ExpiredToken)", never: "OPEN"},
		{name: "an instance without a name", seed: "echo None", exit: 1, revokes: 0, ends: "no running instance with a Name tag behind sg-0lab", never: "OPEN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := labRun{script: "validate-harness-aws.sh",
				env: []string{"AWS_PROFILE=mine", "REGION=us-east-1", "ROLE_ARN=" + accountPrefix + "reader", "CONFIRM=i-understand-internet-exposure"},
				stubs: map[string]string{
					"aws": `case "$*" in
						*SecurityGroups*) echo sg-0lab ;;
						*describe-instances*) ` + cmp.Or(c.seed, "echo cg-web") + `
							;;
						*authorize-security-group-ingress*) ` + c.authorize + `
							;;
						*revoke-security-group-ingress*) ` + c.revoke + `
							;;
						esac
						exit 0`,
					"curl": "",
					"jq":   "cat >/dev/null; echo 0",
					"go":   `out=$(option -o "$@"); printf '#!/bin/bash\n' >"$out"; chmod +x "$out"`,
				}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			if n := r.called("aws", "revoke-security-group-ingress"); n != c.revokes {
				t.Errorf("AWS was asked to close it %d time(s), want %d", n, c.revokes)
			}
			// A first build takes minutes, and the machine is open to everyone meanwhile.
			at := func(words string) int {
				return slices.IndexFunc(r.calls, func(call string) bool { return strings.Contains(call, words) })
			}
			if opened := at("authorize-security-group-ingress"); opened >= 0 && opened < at(" build ") {
				t.Errorf("it builds the CLI with the window open\n%s", strings.Join(r.calls, "\n"))
			}
		})
	}
}

// The target of the local harness runs the code of whoever reaches it.
func TestTheVulnerableTargetIsPublishedOnThisMachineOnly(t *testing.T) {
	r := labRun{script: "validate-harness.sh", stubs: map[string]string{
		"curl": "", "jq": "", "docker": `[ "$1" != run ]`,
	}}.run(t)
	if r.called("docker", " run ") != 1 || r.called("docker", " run ", " -p 127.0.0.1:8888:8080 ") != 1 {
		t.Errorf("want one container, on 127.0.0.1:8888 alone\ncalls:\n%s\n%s", strings.Join(r.calls, "\n"), r.out)
	}
}

// No callback means "not exploitable" only when one could have been heard, and when the app got
// the request: otherwise the harness records nothing. A refuted verdict takes the priority away
// from the path, and counts against the engine.
func TestSilenceIsAVerdictOnlyWhenACallbackCouldBeHeard(t *testing.T) {
	if _, err := os.Stat("/usr/bin/jq"); err != nil {
		t.Skip("no /usr/bin/jq")
	}
	const calls = `(exec 3<>"/dev/tcp/127.0.0.1/$CALLBACK_PORT") 2>/dev/null`
	for _, c := range []struct {
		name            string
		control, attack string // what the target's network does with the first connection, and the app with the exploit
		taken           bool   // another program has the callback port
		exit            int
		says            []string
		ends, never     string
		outcome         string // of the verdict recorded, "" for none
	}{
		{name: "exploitable", control: calls, attack: calls + "; echo 200",
			says: []string{"a connection from the target's network arrives", "CONFIRMED - callback from 127.0.0.1"}, never: "REFUTED", outcome: "confirmed"},
		{name: "exploitable, and it hangs", control: calls, attack: calls + "; printf 000; exit 28",
			says: []string{"CONFIRMED"}, never: "nothing measured", outcome: "confirmed"},
		{name: "patched", control: calls, attack: "echo 400",
			says: []string{"arrives", "REFUTED - no callback within 1s, and the app answered HTTP 400"}, never: "CONFIRMED", outcome: "refuted"},
		{name: "the app died", control: calls, attack: "printf 000; exit 7", exit: 1,
			says: []string{"arrives"}, ends: "nothing measured: no callback within 1s, but the app did not answer the request", never: "REFUTED"},
		{name: "a firewall here", control: "echo 'nc: Connection timed out' >&2; exit 1", attack: "echo 200", exit: 1,
			ends: "nothing measured: a connection from the target's network does not arrive on port", never: "firing"},
		{name: "the port is taken", control: calls, attack: calls + "; echo 200", taken: true, exit: 1,
			ends: "nothing measured: cannot listen on port", never: "firing"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			_, port, _ := net.SplitHostPort(l.Addr().String())
			if !c.taken {
				_ = l.Close()
			}
			r := labRun{script: "validate-harness.sh",
				env: []string{"CALLBACK_PORT=" + port, "ORACLE_TIMEOUT=1", "ANALYZER_WAIT=0"},
				stubs: map[string]string{
					"docker": `case "$*" in *"--network container:pg-harness-target "*) ` + c.control + ` ;; esac`,
					"curl": `case "$*" in
						*graphql*) echo '{"data":{"attackPaths":[{"id":"ap-1","score":0.69,"priority":61,"nodes":[{"name":"internet-lb (log4shell demo)"},{"name":"secrets-vault (sensitive asset)"}]}]}}' ;;
						*jndi*) ` + c.attack + ` ;;
						*validations*) echo '{}' ;;
						esac`,
					// Listens on this machine alone: a test does not open a port to the network.
					"python3": `sed 's/"0\.0\.0\.0"/"127.0.0.1"/' | /usr/bin/python3 "$@"`,
					"trivy":   "",
					"go": `out=$(option -o "$@"); printf '%s\n' '#!/bin/bash' '[ "$1" != importverdicts ] || cp "$3" "$LAB/report.json"' >"$out"
						chmod +x "$out"`,
				}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			var report struct {
				Findings []struct{ PathID, Outcome string }
			}
			sent, err := os.ReadFile(filepath.Join(r.tree, "state", "report.json"))
			switch {
			case c.outcome == "":
				if err == nil {
					t.Errorf("it recorded a verdict: %s", sent)
				}
			case err != nil || json.Unmarshal(sent, &report) != nil || len(report.Findings) != 1 ||
				report.Findings[0].PathID != "ap-1" || report.Findings[0].Outcome != c.outcome:
				t.Errorf("recorded %s (%v), want one %s verdict on ap-1", sent, err, c.outcome)
			}
		})
	}
}

// The harness for Kubernetes tests two paths. A pod, the network or the API server can fail on
// either: that is no verdict on its path, and what the other one showed is recorded all the same.
func TestTheKubernetesHarnessRecordsWhatItMeasured(t *testing.T) {
	if _, err := os.Stat("/usr/bin/jq"); err != nil {
		t.Skip("no /usr/bin/jq")
	}
	const paths = `{"data":{"attackPaths":[
		{"id":"ap-reader","score":0.5,"priority":60,"nodes":[{"name":"reader"},{"name":"cluster-admin"}]},
		{"id":"ap-reader-2","score":0.3,"priority":40,"nodes":[{"name":"reader"},{"name":"other"},{"name":"cluster-admin"}]},
		{"id":"ap-webapp","score":0.4,"priority":50,"nodes":[{"name":"webapp"},{"name":"cluster-admin"}]}]}}`
	for _, c := range []struct {
		name           string
		reader, webapp string // what each pod's attack does
		exit           int
		says           []string
		ends, never    string
		recorded       []string
	}{
		{name: "both answered", reader: "echo 200", webapp: "echo 403", never: "nothing measured", ends: "done.",
			says: []string{"HTTP 200 -> CONFIRMED", "HTTP 403 -> REFUTED"}, recorded: []string{"ap-reader confirmed", "ap-webapp refuted"}},
		{name: "a pod that is gone", reader: "echo 200", webapp: "echo 'pod not found' >&2; exit 1", ends: "done.",
			says: []string{"CONFIRMED", "HTTP none -> nothing measured"}, recorded: []string{"ap-reader confirmed"}},
		{name: "no way to the API server", reader: "printf 000; exit 7", webapp: "echo 403", ends: "done.",
			says: []string{"HTTP 000 -> nothing measured", "REFUTED"}, recorded: []string{"ap-webapp refuted"}},
		{name: "an API server that fails", reader: "echo 500", webapp: "echo 403", ends: "done.",
			says: []string{"HTTP 500 -> nothing measured", "REFUTED"}, recorded: []string{"ap-webapp refuted"}},
		{name: "a binding from an earlier run", reader: "echo 200", webapp: "echo 409", never: "nothing measured", ends: "done.",
			says: []string{"HTTP 409 -> CONFIRMED"}, recorded: []string{"ap-reader confirmed", "ap-webapp confirmed"}},
		{name: "neither", reader: "exit 1", webapp: "exit 1", exit: 1, ends: "no verdict to record", never: "calibration"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := labRun{script: "validate-harness-k8s.sh", stubs: map[string]string{
				"docker": "",
				"kind":   `[ "$1 $2" != "get clusters" ] || echo pg-goat`,
				"kubectl": `case "$*" in
					*"get pod -l app="*) echo "pod-$(option -l "$@" | cut -d= -f2)" ;;
					*"exec pod-reader "*) ` + c.reader + ` ;;
					*"exec pod-webapp "*) ` + c.webapp + ` ;;
					*"get ingress"*) echo '{}' ;;
					esac`,
				"curl": `case "$*" in
					*graphql*) echo '` + paths + `' ;;
					*ingest/k8s*) cat >/dev/null; echo '{"nodes":9,"edges":9}' ;;
					*validations*) echo '{}' ;;
					esac`,
				"go": `out=$(option -o "$@"); printf '%s\n' '#!/bin/bash' '[ "$1" != importverdicts ] || cp "$3" "$LAB/report.json"' >"$out"
					chmod +x "$out"`,
			}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			var report struct {
				Findings []struct{ PathID, Scope, Outcome string }
			}
			sent, err := os.ReadFile(filepath.Join(r.tree, "state", "report.json"))
			if err == nil {
				err = json.Unmarshal(sent, &report)
			}
			var got []string
			for _, f := range report.Findings {
				got = append(got, f.PathID+" "+f.Outcome)
			}
			if !slices.Equal(got, c.recorded) || (err == nil) != (c.recorded != nil) {
				t.Errorf("recorded %q (%v), want %q\n%s", got, err, c.recorded, sent)
			}
		})
	}
}

// A lab that builds on a real account says that it is gone when AWS says so, and only then.
func TestALabAsksAWSWhetherItIsGone(t *testing.T) {
	const listed = `case "$*" in
		*get-caller-identity*) echo 111111111111 ;;
		*describe-instances*) echo "$INSTANCES" ;;
		*describe-vpcs*) echo "$VPC" ;;
		*list-roles*) echo "$ROLES" ;;
		*"get-role "*) [ -n "$ROLES" ] || refuse NoSuchEntity; echo "arn:$ROLES" ;;
		*"get-policy "*) refuse NoSuchEntity ;;
		*list-buckets*) echo "$BUCKETS" ;;
		*"s3control get-public-access-block"*) [ -n "$BLOCK" ] || refuse NoSuchPublicAccessBlockConfiguration; echo "$BLOCK" ;;
		*describe-load-balancers*) echo "$BALANCERS" ;;
		*describe-internet-gateways*) echo "$GATEWAYS" ;;
		*list-open-id-connect-provider-tags*) refuse NoSuchEntity ;;
		esac`
	const again = " ./scripts/%s --teardown"
	for _, c := range []struct {
		name, script string
		env          []string
		exit         int
		says         []string
		ends, never  string
	}{
		{name: "boundary, gone", script: "boundary-lab-aws.sh", ends: "verified: the lab's two roles and its policy are gone (profile mine)"},
		{name: "boundary, a role that stays", script: "boundary-lab-aws.sh", env: []string{"ROLES=pg", "REFUSED=delete-role"}, exit: 1,
			says: []string{"LEFT BEHIND: role pg-boundary-lab-bounded: arn:pg", "LEFT BEHIND: role pg-boundary-lab-unbounded", "NOT CLEANED UP"},
			ends: "PROFILE=mine PREFIX=pg-boundary-lab" + again, never: "verified"},
		{name: "boundary, a session that ended", script: "boundary-lab-aws.sh", env: []string{"REFUSED=iam"}, exit: 1,
			says: []string{"COULD NOT VERIFY: role pg-boundary-lab-bounded: An error occurred (ExpiredToken)", "NOT CLEANED UP"}, ends: again, never: "verified"},

		{name: "reachability, gone", script: "reachability-lab-aws.sh", env: []string{"VPC=None"}, ends: "verified: no instance, VPC or internet gateway of the lab is left in eu-north-1 (profile mine)"},
		{name: "reachability, deletes refused", script: "reachability-lab-aws.sh", exit: 1,
			env:  []string{"INSTANCES=i-0lab", "VPC=vpc-0lab", "REFUSED=terminate-instances delete-vpc"},
			says: []string{"LEFT BEHIND: instances: i-0lab", "LEFT BEHIND: VPC: vpc-0lab", "NOT CLEANED UP"},
			ends: "PROFILE=mine REGION=eu-north-1 TAG=pg-reach-test" + again, never: "verified"},
		{name: "reachability, a session that ended", script: "reachability-lab-aws.sh", env: []string{"REFUSED=ec2"}, exit: 1,
			says: []string{"COULD NOT VERIFY: instances: An error occurred (ExpiredToken)", "COULD NOT VERIFY: VPC", "NOT CLEANED UP"}, ends: again, never: "verified"},

		{name: "terraform, gone", script: "terraform-lab-aws.sh", says: []string{"destroyed the stack"}, ends: "verified: no instance of the lab is left in eu-north-1, and no role (profile mine)"},
		{name: "terraform, a destroy that fails", script: "terraform-lab-aws.sh", env: []string{"DESTROY=1"}, exit: 1,
			says: []string{"could not destroy the stack", "NOT CLEANED UP", "PROFILE=mine REGION=eu-north-1 PREFIX=pg-tf-lab STATE_DIR='", "' ./scripts/terraform-lab-aws.sh --teardown"}, never: "verified"},
		{name: "terraform, an instance that stays", script: "terraform-lab-aws.sh", env: []string{"INSTANCES=i-0lab"}, exit: 1,
			says: []string{"LEFT BEHIND: instances: i-0lab", "NOT CLEANED UP"}, never: "verified"},
		{name: "terraform, a session that ended", script: "terraform-lab-aws.sh", env: []string{"REFUSED=describe-instances list-roles"}, exit: 1,
			says: []string{"destroyed the stack", "COULD NOT VERIFY: instances: An error occurred (ExpiredToken)", "COULD NOT VERIFY: roles", "NOT CLEANED UP"}, never: "verified"},

		{name: "public access, gone", script: "public-access-lab-aws.sh", ends: "verified: no bucket of the lab is left, nor its setting on the account (profile mine)", never: "deleted"},
		{name: "public access, deletes refused", script: "public-access-lab-aws.sh", exit: 1,
			env:  []string{"BUCKETS=pg-bpa-lab-1", "BLOCK=" + labsBlock, "REFUSED=delete-bucket delete-public-access-block"},
			says: []string{"LEFT BEHIND: buckets: pg-bpa-lab-1", "LEFT BEHIND: Block Public Access on the account", "NOT CLEANED UP"},
			ends: "PROFILE=mine REGION=eu-north-1 PREFIX=pg-bpa-lab" + again, never: "verified"},
		{name: "public access, a session that ended", script: "public-access-lab-aws.sh", env: []string{"REFUSED=s3api s3control"}, exit: 1,
			says: []string{"COULD NOT VERIFY: buckets: An error occurred (ExpiredToken)", "COULD NOT VERIFY: Block Public Access on the account", "NOT CLEANED UP"}, ends: again, never: "verified"},
		{name: "public access, a setting the lab did not make", script: "public-access-lab-aws.sh", env: []string{"BLOCK=" + theirBlock}, ends: "verified", never: "deleted"},

		{name: "entry points, gone", script: "entrypoints-lab-aws.sh", env: []string{"VPC="}, ends: "verified: nothing of the lab that costs or opens anything is left in eu-north-1 (profile mine)"},
		{name: "entry points, deletes refused", script: "entrypoints-lab-aws.sh", exit: 1,
			env:  []string{"BALANCERS=arn:lb", "GATEWAYS=igw-0lab", "REFUSED=delete-load-balancer delete-internet-gateway"},
			says: []string{"LEFT BEHIND: load balancers: arn:lb", "LEFT BEHIND: internet gateway: igw-0lab", "NOT CLEANED UP"},
			ends: "PROFILE=mine REGION=eu-north-1 PREFIX=pg-entry-lab" + again, never: "verified"},
		{name: "entry points, a session that ended", script: "entrypoints-lab-aws.sh", exit: 1,
			env:  []string{"REFUSED=ecs elbv2 apigateway apigatewayv2 lambda s3api iam ec2"},
			says: []string{"COULD NOT VERIFY: load balancers: An error occurred (ExpiredToken)", "COULD NOT VERIFY: GitHub OIDC provider", "COULD NOT VERIFY: VPC", "NOT CLEANED UP"}, ends: again, never: "verified"},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := t.TempDir()
			if err := os.MkdirAll(filepath.Join(state, "stack"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "stack", "terraform.tfstate"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(c.ends, "%s") {
				c.ends = fmt.Sprintf(c.ends, c.script)
			}
			labRun{script: c.script, args: []string{"--teardown"},
				env: append([]string{"AWS_PROFILE=mine", "STATE_DIR=" + state, "INSTANCES=", "VPC=", "ROLES=", "BUCKETS=", "BLOCK=", "BALANCERS=", "GATEWAYS="}, c.env...),
				stubs: map[string]string{
					"aws":       listed,
					"terraform": `case "$*" in *destroy*) exit "${DESTROY:-0}" ;; esac`,
				}}.run(t).expect(t, c.exit, c.says, c.ends, c.never)
		})
	}
}

// The configuration of Block Public Access the lab puts on the account, and one of its owner's.
const (
	labsBlock  = `{"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": true}`
	theirBlock = `{"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}`
)

// The public access lab sets Block Public Access on the whole account and deletes it again, so
// it may run only where AWS says that there is none: a refused question is no such answer. And
// the exit code of a lab that stops halfway stays, once what it built is gone.
func TestThePublicAccessLabTouchesNoSettingButItsOwn(t *testing.T) {
	for _, c := range []struct {
		name        string
		env         []string
		exit        int
		says        []string
		ends, never string
		puts        int // how often it sets the account's configuration
		left        string
	}{
		{name: "AWS does not say", env: []string{"REFUSED=get-public-access-block"}, exit: 1,
			says: []string{"An error occurred (ExpiredToken)", "AWS did not say whether this account has"}, ends: "nothing was changed", never: "building"},
		{name: "an account that has one", env: []string{"BLOCK=" + theirBlock}, exit: 2, left: theirBlock,
			says: []string{"already has account-level Block Public Access", "nothing was changed"}, ends: "--teardown", never: "building"},
		{name: "stopped halfway", exit: 254, puts: 1, says: []string{"RestrictPublicBuckets and IgnorePublicAcls on", "(TooManyBuckets)", "deleted bucket"}, ends: "verified"},
		// A bucket that stays, or may, is open to anyone without the account's setting.
		{name: "a bucket cannot be deleted", env: []string{"REFUSED=delete-bucket"}, exit: 1, puts: 1, left: labsBlock,
			says: []string{"LEFT BEHIND: buckets: pg-bpa-lab-1", "LEFT BEHIND: Block Public Access on the account", "NOT CLEANED UP", "goes only after them"},
			ends: "./scripts/public-access-lab-aws.sh --teardown", never: "deleted"},
		{name: "AWS does not list the buckets", env: []string{"REFUSED=list-buckets"}, exit: 1, puts: 1, left: labsBlock,
			says: []string{"COULD NOT VERIFY: buckets", "LEFT BEHIND: Block Public Access on the account", "NOT CLEANED UP"},
			ends: "./scripts/public-access-lab-aws.sh --teardown", never: "deleted"},
		{name: "stopped halfway, and a delete is refused", env: []string{"REFUSED=delete-public-access-block"}, exit: 1, puts: 1, left: labsBlock,
			says: []string{"LEFT BEHIND: Block Public Access on the account", "NOT CLEANED UP"}, ends: "./scripts/public-access-lab-aws.sh --teardown", never: "verified"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := labRun{script: "public-access-lab-aws.sh", env: append([]string{"AWS_PROFILE=mine", "BLOCK=", "REFUSED="}, c.env...),
				stubs: map[string]string{"aws": `
					[ -e "$LAB/block" ] || printf '%s' "$BLOCK" >"$LAB/block"
					case "$*" in
					*get-caller-identity*) echo 111111111111 ;;
					*"s3control get-public-access-block"*) [ -s "$LAB/block" ] || refuse NoSuchPublicAccessBlockConfiguration; cat "$LAB/block" ;;
					*"s3control put-public-access-block"*) printf '%s' '` + labsBlock + `' >"$LAB/block" ;;
					*"s3control delete-public-access-block"*) : >"$LAB/block" ;;
					*"create-bucket "*) [ ! -e "$LAB/bucket" ] || refuse TooManyBuckets; touch "$LAB/bucket" ;;
					*"delete-bucket "*) rm -f "$LAB/bucket" ;;
					*list-buckets*) [ ! -e "$LAB/bucket" ] || echo pg-bpa-lab-1 ;;
					esac`}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			if n := r.called("s3control put-public-access-block"); n != c.puts {
				t.Errorf("it set the account's configuration %d time(s), want %d", n, c.puts)
			}
			if left, _ := os.ReadFile(filepath.Join(r.tree, "state", "block")); string(left) != c.left {
				t.Errorf("the account is left with %q, want %q", left, c.left)
			}
		})
	}
}

// What an entry-points lab that stops halfway has built costs by the hour, so it goes, or is
// said to be there.
func TestTheEntryPointsLabThatStopsHalfway(t *testing.T) {
	for _, c := range []struct {
		name        string
		env         []string
		role        string // what AWS answers when asked for a service-linked role; nothing is yes
		deletes     int    // how many of those roles it deletes
		says        []string
		ends, never string
	}{
		{name: "goes", says: []string{"tearing down", "deleted load balancer"}, ends: "verified"},
		{name: "with the role it created", role: "refuse NoSuchEntity", deletes: 1, says: []string{"deleted Elastic Load Balancing's service-linked role"}, ends: "verified"},
		{name: "without one AWS did not tell of", role: "refuse Throttling", says: []string{"deleted load balancer"}, ends: "verified", never: "service-linked role"},
		{name: "KEEP=1", env: []string{"KEEP=1"}, says: []string{"KEEP=1: the lab is still up"},
			ends: "PROFILE=mine REGION=eu-north-1 PREFIX=pg-entry-lab ./scripts/entrypoints-lab-aws.sh --teardown", never: "tearing down"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := labRun{script: "entrypoints-lab-aws.sh", env: append([]string{"AWS_PROFILE=mine", "REFUSED=create-target-group"}, c.env...),
				stubs: map[string]string{"aws": `case "$*" in
					*"get-role --role-name AWSServiceRoleFor"*) ` + c.role + `
						;;
					*get-service-linked-role-deletion-status*) echo SUCCEEDED ;;
					*get-caller-identity*) echo 111111111111 ;;
					*create-load-balancer*) touch "$LAB/lb"; echo arn:lb ;;
					*"delete-load-balancer "*) rm -f "$LAB/lb" ;;
					*describe-load-balancers*) [ ! -e "$LAB/lb" ] || echo arn:lb ;;
					*list-open-id-connect-provider-tags*) refuse NoSuchEntity ;;
					esac`}}.run(t)
			r.expect(t, 254, c.says, c.ends, c.never)
			if n := r.called("delete-service-linked-role"); n != c.deletes {
				t.Errorf("it deleted %d service-linked role(s), want %d", n, c.deletes)
			}
		})
	}
}

// A lab runs with the profile the shell is set to: only the author's is called pg-admin.
func TestALabUsesTheReadersProfile(t *testing.T) {
	for _, script := range []string{"boundary-lab-aws.sh", "entrypoints-lab-aws.sh", "public-access-lab-aws.sh", "reachability-lab-aws.sh", "terraform-lab-aws.sh"} {
		for _, c := range []struct{ env, want string }{{"AWS_PROFILE=mine", "mine"}, {"PROFILE=theirs", "theirs"}, {"", "pg-admin"}} {
			t.Run(script+" "+c.env, func(t *testing.T) {
				r := labRun{script: script, args: []string{"--teardown"}, env: []string{"STATE_DIR=" + t.TempDir(), c.env},
					stubs: map[string]string{"aws": "", "terraform": ""}}.run(t)
				if n := r.called("aws [" + c.want + "]"); n == 0 || n != r.called("aws [") {
					t.Errorf("%d of %d calls used the profile %s\n%s\n%s", n, r.called("aws ["), c.want, strings.Join(r.calls, "\n"), r.out)
				}
			})
		}
	}
}

// theEngine runs the command of this very package in place of `go run ./cmd/perspectivegraph`.
func theEngine(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return `PG_TEST_MAIN_ARGS="${*:3}" exec "` + self + `" '-test.run=^TestFirstContactWithTheBinary$'`
}

// The boundary lab passes when both sides said what the lab was built to make them say. Two
// sides that read nothing do not disagree either.
func TestTheBoundaryLabPassesOnAnswersOnly(t *testing.T) {
	const control, bounded = "pg-boundary-lab-unbounded", "pg-boundary-lab-bounded"
	lab := awsAccount{named: []string{control, bounded}, grants: map[string][]string{control: {"iam:CreateAccessKey"}}}
	unread, unbound := lab, lab
	unread.refuse = []string{"GetAccountAuthorizationDetails", "SimulatePrincipalPolicy"}
	unbound.grants = map[string][]string{control: {"iam:CreateAccessKey"}, bounded: {"iam:CreateAccessKey"}}
	for _, c := range []struct {
		name        string
		account     awsAccount
		refused     string
		git         string
		exit        int
		says        []string
		ends, never string
		record      bool
	}{
		{name: "the control escalates, the bounded role does not", account: lab, says: []string{"PASS: the engine and AWS agree on BOTH roles"}, ends: "verified", record: true},
		{name: "neither side could read", account: unread, exit: 1, says: []string{"not collected", "NOT SETTLED"}, ends: "verified", never: "PASS:"},
		{name: "a boundary that does not hold", account: unbound, exit: 1, says: []string{"2 agree, 0 disagree", "FAIL:"}, ends: "verified", never: "PASS:", record: true},
		{name: "a role that cannot be deleted", account: lab, refused: "delete-role", exit: 1, says: []string{"PASS:", "NOT CLEANED UP"}, ends: "--teardown", never: "verified", record: true},
		// Whoever changes a rule runs the lab before the commit, and gets the answers but no record.
		{name: "an engine with uncommitted changes", account: lab, git: `case "$*" in *describe*) echo v1.2.3 ;; *) echo " M rule.go" ;; esac`,
			says: []string{"no record: the engine is v1.2.3 with uncommitted changes", "PASS:"}, ends: "verified"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.account.signIn(t)
			config := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(config, []byte("[profile mine]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := labRun{script: "boundary-lab-aws.sh", env: []string{"AWS_PROFILE=mine", "AWS_CONFIG_FILE=" + config, "REFUSED=" + c.refused},
				stubs: map[string]string{"go": theEngine(t), "git": cmp.Or(c.git, "exit 1"), "aws": `
					role="$LAB/$(option --role-name "$@")"
					case "$*" in
					*get-caller-identity*) echo 111111111111 ;;
					*create-policy*) touch "$LAB/policy" ;;
					*create-role*) touch "$role" ;;
					*"delete-policy "*) rm -f "$LAB/policy" ;;
					*"delete-role "*) rm -f "$role" ;;
					*"get-role "*) [ -e "$role" ] || refuse NoSuchEntity; echo arn ;;
					*"get-policy "*) [ -e "$LAB/policy" ] || refuse NoSuchEntity; echo arn ;;
					esac`}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			if _, err := os.Stat(filepath.Join(r.tree, "backend", "internal", "labrecord", "records", "boundary-lab-aws.json")); (err == nil) != c.record {
				t.Errorf("a record was written: %t, want %t", err == nil, c.record)
			}
		})
	}
}

// A record names the version that was checked, and the page prints it: one ended in -dirty, a
// build that nobody can repeat. A lab writes two files into the tree itself, so those do not count.
func TestALabRecordNamesAVersionThatCanBeBuilt(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tree := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		path = filepath.Join(tree, filepath.FromSlash(path))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(body), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir = tree
		// In a git hook the environment names the repository that the hook is for.
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "GIT_") }),
			"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	script, err := os.ReadFile("../../../scripts/lab-record.py")
	if err != nil {
		t.Fatal(err)
	}
	const record, cluster, rule = "backend/internal/labrecord/records/lab.json", "backend/testdata/kubehound/cluster.json", "backend/internal/analyzer/rule.go"
	for path, body := range map[string]string{"scripts/lab-record.py": string(script), record: "{}", cluster: "{}", rule: "package analyzer",
		"rows.jsonl": `{"case": "a", "question": "b", "referee": "c", "aws": "d", "engine": "e", "verdict": "agree"}`} {
		write(path, body)
	}
	run("git", "init", "-q")
	run("git", "add", ".")
	run("git", "-c", "user.name=lab", "-c", "user.email=lab@example.com", "commit", "-q", "-m", "engine")
	run("git", "tag", "v1.2.3")
	for _, c := range []struct {
		name, changed string
		written       bool
	}{
		{"a clean checkout", "", true},
		{"another lab's record, not committed yet", record, true},
		{"the cluster that the lab has just read", cluster, true},
		{"a file git does not know", "notes.txt", true},
		{"a rule", rule, false},
	} {
		write(record, "{}")
		write(cluster, "{}")
		if c.changed != "" {
			write(c.changed, "changed")
		}
		before, _ := os.ReadFile(filepath.Join(tree, record))
		said := run("python3", "scripts/lab-record.py", "--lab", "lab", "--title", "t", "--command", "make lab", "--region", "r", "--cost", "free", "--rows", "rows.jsonl")
		after, _ := os.ReadFile(filepath.Join(tree, record))
		if written := !bytes.Equal(before, after); written != c.written || written != strings.Contains(string(after), `"engine": "v1.2.3"`) {
			t.Errorf("%s: written %t, want %t: %s\n%s", c.name, written, c.written, said, after)
		}
	}
}

// labBoxes is what the engine makes of the reachability lab's two instances, read by the
// collector the live connector feeds. Without the network layer it goes by the group alone.
func labBoxes(t *testing.T, addresses, network bool) string {
	t.Helper()
	public := ""
	if addresses {
		public = "198.51.100.7"
	}
	box := func(name, subnet string) map[string]any {
		return map[string]any{"InstanceId": "i-" + name, "SubnetId": subnet, "VpcId": "vpc-0lab", "PrivateIpAddress": "10.42.1.4", "PublicIpAddress": public,
			"SecurityGroups": []any{map[string]any{"GroupId": "sg-0lab"}}, "Tags": []any{map[string]any{"Key": "Name", "Value": "pg-reach-test-" + name + "-box"}}}
	}
	bundle := map[string]any{
		"security_groups": []any{map[string]any{"GroupId": "sg-0lab", "IpPermissions": []any{map[string]any{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
			"IpRanges": []any{map[string]any{"CidrIp": "0.0.0.0/0"}}}}}},
		"instances": []any{box("public", "subnet-public"), box("private", "subnet-private")},
	}
	if network {
		bundle["subnets"] = []any{map[string]any{"SubnetId": "subnet-public", "RouteTableId": "rtb-public"}, map[string]any{"SubnetId": "subnet-private", "RouteTableId": "rtb-private"}}
		bundle["route_tables"] = []any{map[string]any{"RouteTableId": "rtb-public", "Routes": []any{map[string]any{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0lab"}}},
			map[string]any{"RouteTableId": "rtb-private", "Routes": []any{map[string]any{"DestinationCidrBlock": "10.42.0.0/16", "GatewayId": "local"}}}}
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	events, err := cloudnet.New().Parse(bytes.NewReader(raw), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err = json.Marshal(events); err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The reachability lab builds, reads the account with the engine, grades what it says and
// takes the lab down. Its two boxes differ in the route table alone, so both need a public
// address: without one the engine rightly calls neither exposed, whatever the route.
func TestTheReachabilityLabGradesTheEngine(t *testing.T) {
	read := func(events string) string { return "cat <<'EVENTS'\n" + events + "\nEVENTS\n" }
	asBuilt := `if [ "$(grep -c 'run-instances .*--associate-public-ip-address' "$LAB/calls")" = 2 ]; then
` + read(labBoxes(t, true, true)) + "else\n" + read(labBoxes(t, false, true)) + "fi"
	for _, c := range []struct {
		name, engine string
		env          []string
		exit         int
		says         []string
		ends, never  string
		up           bool // the lab is left up
	}{
		{name: "the engine reads the route", engine: asBuilt,
			says: []string{"PASS  pg-reach-test-public-box", "PASS  pg-reach-test-private-box", "no internet-gateway route", "PASS: behind one open security group"}, ends: "verified"},
		{name: "one that goes by the group alone", engine: read(labBoxes(t, true, false)), exit: 1,
			says: []string{"FAIL  pg-reach-test-private-box", "FAIL: the engine must"}, ends: "verified", never: "PASS:"},
		{name: "one that read no instance", engine: "echo null", exit: 1, says: []string{"not read", "FAIL: the engine must"}, ends: "verified", never: "PASS"},
		{name: "one that cannot sign in", engine: "exit 1", exit: 1, ends: "verified", never: "PASS"},
		{name: "stopped before the gateway was attached", env: []string{"REFUSED=attach-internet-gateway"}, exit: 254, says: []string{"tearing down"}, ends: "verified", never: "PASS"},
		{name: "instances that cannot be terminated", engine: asBuilt, env: []string{"REFUSED=terminate-instances"}, exit: 1, up: true,
			says: []string{"PASS: behind one", "LEFT BEHIND: instances: i-0lab", "NOT CLEANED UP"}, ends: "TAG=pg-reach-test ./scripts/reachability-lab-aws.sh --teardown", never: "verified"},
		{name: "KEEP=1", engine: asBuilt, env: []string{"KEEP=1"}, up: true,
			says: []string{"PASS: behind one", "KEEP=1: the lab is still up"}, ends: "PROFILE=mine REGION=eu-north-1 TAG=pg-reach-test ./scripts/reachability-lab-aws.sh --teardown", never: "tearing down"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := labRun{script: "reachability-lab-aws.sh", env: append([]string{"AWS_PROFILE=mine"}, c.env...),
				stubs: map[string]string{"go": c.engine, "aws": `case "$*" in
					*create-vpc*) touch "$LAB/vpc"; echo vpc-0lab ;;
					*run-instances*) touch "$LAB/boxes"; echo i-0lab ;;
					*terminate-instances*) rm -f "$LAB/boxes" ;;
					*"delete-vpc "*) rm -f "$LAB/vpc" ;;
					*create-internet-gateway*) touch "$LAB/igw"; echo igw-0lab ;;
					*delete-internet-gateway*) rm -f "$LAB/igw" ;;
					*describe-internet-gateways*attachment*) ;;
					*describe-internet-gateways*) [ ! -e "$LAB/igw" ] || echo igw-0lab ;;
					*describe-instances*) [ ! -e "$LAB/boxes" ] || echo i-0lab ;;
					*describe-vpcs*) if [ -e "$LAB/vpc" ]; then echo vpc-0lab; else echo None; fi ;;
					*) echo id-0lab ;;
					esac`}}.run(t)
			r.expect(t, c.exit, c.says, c.ends, c.never)
			if _, err := os.Stat(filepath.Join(r.tree, "state", "boxes")); (err == nil) != c.up {
				t.Errorf("the lab's instances are up: %t, want %t", err == nil, c.up)
			}
		})
	}
}

// The engine runs no second pass over a graph nobody changed, so the scale test may not wait
// for one. The clock is the stand-ins': a sleep moves it, five times as far as it was asked to,
// and the backend's ticks go by it.
func TestTheScaleTestEnds(t *testing.T) {
	// A tick every 30 s: those in PASSES compute a pass, the others find nothing new. The load's
	// two events are in the graph APPLIED seconds after it was accepted. A second tenant has
	// ticks of its own.
	const backend = `now=$(cat "$LAB/clock" 2>/dev/null || echo 0); tick=$((now / 30))
		case "$*" in
		*/healthz) exit 0 ;;
		*) [ "$2" = "$SERVED" ] || exit 22 ;;
		esac
		passes=4; for at in $PASSES; do [ "$tick" -lt "$at" ] || passes=$((passes + 1)); done
		[ "$tick" -lt "$RESTART" ] || passes=1
		accepted=3 applied=7
		if [ -e "$LAB/loaded" ]; then accepted=5; [ "$now" -lt "$APPLIED" ] || applied=9; fi
		cat <<METRICS
perspectivegraph_ingest_events_total{source="genload"} $accepted
perspectivegraph_normalize_events_total{result="error"} $((50 + now))
perspectivegraph_normalize_events_total{result="ok"} $applied
perspectivegraph_analyzer_passes_total $passes
perspectivegraph_analyzer_checks_total{tenant="default"} $((9 + tick * CHECKING))
perspectivegraph_analyzer_checks_total{tenant="other"} $now
perspectivegraph_analyzer_graph_nodes{tenant="default"} $((passes * 1000))
perspectivegraph_analyzer_pass_seconds_sum $((passes * 2))
perspectivegraph_analyzer_pass_seconds_count $passes
METRICS`
	const api, apart = "http://localhost:8080/metrics", "http://localhost:9090/metrics"
	for _, c := range []struct {
		name, passes string
		env          []string
		exit         int
		says         []string
		ends         string
	}{
		{name: "one pass sees it all", passes: "1", says: []string{"5000 nodes", "avg pass time:    2.00 s   (over 1 passes since the load)", "ingest -> ready:  30 s wall"}},
		{name: "the first pass saw a part", passes: "1 2", says: []string{"6000 nodes", "(over 2 passes since the load)", "ingest -> ready:  60 s wall"}},
		{name: "a tick between two parts of the load", passes: "1 3", env: []string{"APPLIED=70"}, says: []string{"6000 nodes", "(over 2 passes since the load)", "ingest -> ready:  90 s wall"}},
		{name: "a load the graph had already", says: []string{"4000 nodes", "avg pass time:    2.00 s   (over 4 passes since the backend started)", "ingest -> ready:  n/a", "ran no new pass"}, ends: "restart it and run this again."},
		{name: "a load that is not applied", env: []string{"APPLIED=9999"}, exit: 1, ends: "no full pass over the new graph after 600s (0 pass(es) since the load)"},
		{name: "an analyzer that stopped", passes: "1", env: []string{"CHECKING=0", "WAIT=90"}, exit: 1, ends: "after 90s (1 pass(es) since the load). A bigger graph or a longer ANALYZER_INTERVAL needs more: WAIT=270"},
		{name: "a backend that restarts", passes: "1", env: []string{"RESTART=2"}, exit: 1, ends: "the backend restarted during the test"},
		{name: "metrics on a port of their own", passes: "1", env: []string{"SERVED=" + apart}, exit: 1, ends: "no metrics at " + api + ". A backend with METRICS_ADDR set"},
		{name: "and the script told so", passes: "1", env: []string{"SERVED=" + apart, "METRICS_URL=" + apart}, says: []string{"5000 nodes"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := []string{"PASSES=" + c.passes, "APPLIED=5", "CHECKING=1", "RESTART=99", "SERVED=" + api, "METRICS_URL=", "API_URL=", "WAIT="}
			labRun{script: "scale-test.sh", env: append(env, c.env...),
				stubs: map[string]string{
					"curl":  backend,
					"go":    `touch "$LAB/loaded"`,
					"sleep": `now=$(cat "$LAB/clock" 2>/dev/null || echo 0); echo $((now + 5 * $1)) >"$LAB/clock"`,
					"date":  `cat "$LAB/clock" 2>/dev/null || echo 0`,
				}}.run(t).expect(t, c.exit, c.says, c.ends, "")
		})
	}
}

// What `make` runs for the reader, without running it: with the shell's own AWS profile, and a
// self-test that has no engine to talk to.
func TestTheMakefileRunsWhatItSays(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("no make")
	}
	for _, c := range []struct {
		target      string
		has, hasNot []string
	}{
		{target: "redteam-aws", has: []string{"redteam", "-region eu-north-1", "-roles"}, hasNot: []string{"AWS_PROFILE", "-limit"}},
		{target: "redteam-aws PROFILE=theirs COMPARE=1 LIMIT=0", has: []string{"AWS_PROFILE=theirs", "-roles -limit 0", "-compare"}},
		{target: "calibration-selftest SCENARIO=per-basis", has: []string{"genverdicts --local --scenario per-basis"}, hasNot: []string{"curl", "reset"}},
		{target: "reachability-lab-aws", has: []string{"./scripts/reachability-lab-aws.sh"}, hasNot: []string{"KEEP", "--teardown"}},
	} {
		t.Run(c.target, func(t *testing.T) {
			cmd := exec.Command("make", append([]string{"-n"}, strings.Fields(c.target)...)...)
			cmd.Dir = "../../.."
			cmd.Env = append(os.Environ(), "AWS_PROFILE=mine", "MAKEFLAGS=", "PROFILE=", "REGION=", "AWS_REGION=", "LIMIT=", "COMPARE=", "PRINCIPAL=", "ROLE_ARN=", "KEEP=")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, want := range c.has {
				if !strings.Contains(string(out), want) {
					t.Errorf("it does not run %q:\n%s", want, out)
				}
			}
			for _, never := range c.hasNot {
				if strings.Contains(string(out), never) {
					t.Errorf("it runs %q:\n%s", never, out)
				}
			}
		})
	}
}

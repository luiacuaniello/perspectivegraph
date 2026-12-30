package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// What a downloaded binary says to the first things people type at it. Each case runs the
// real main() in a child process, because what is being checked - the exit code, and which
// stream the answer goes to - exists only there.
func TestFirstContactWithTheBinary(t *testing.T) {
	if args, ok := os.LookupEnv("PG_TEST_MAIN_ARGS"); ok {
		os.Args = append([]string{"perspectivegraph"}, strings.Fields(args)...)
		main()
		return
	}

	for _, tc := range []struct {
		args    string
		exit    int
		stdout  string // must appear on stdout
		stderr  string // must appear on stderr
		refused string // must appear on neither
	}{
		{args: "--help", stdout: "Commands:", refused: "unknown subcommand"},
		{args: "-h", stdout: "Commands:"},
		{args: "help", stdout: "perspectivegraph <command> -h"},
		{args: "help help", stdout: "Commands:"},
		{args: "version", stdout: "perspectivegraph "},
		{args: "--version", stdout: "perspectivegraph ", refused: "unknown subcommand"},

		// A command's flags, asked for either way, are an answer and not a failure.
		{args: "help redteam", stderr: "Usage of redteam", refused: "help requested"},
		{args: "redteam -h", stderr: "Usage of redteam", refused: "help requested"},
		{args: "mcp -h", stderr: "Usage of mcp", refused: "help requested"},
		// An agent keeps what its servers print: the engine's host, and no password.
		{args: "mcp -api http://bot:s3cret@127.0.0.1:1", stderr: "against http://127.0.0.1:1\n", refused: "s3cret"},
		{args: "mcp -api bot:s3cret@127.0.0.1:1", stderr: "against an address that cannot be read", refused: "s3cret"},
		{args: "ingest -h", stderr: "usage: perspectivegraph ingest", refused: "help requested"},
		{args: "verify-audit -h", stderr: "Usage of verify-audit", refused: "help requested"},
		{args: "copy-graph -h", stdout: "usage: perspectivegraph copy-graph", refused: "help requested"},
		// healthz takes no flags; -h must describe it, not go and probe a server.
		{args: "healthz -h", stdout: "usage: perspectivegraph healthz", refused: "connection refused"},

		// The gate's exit code is a verdict, so printing its flags is not a clean one.
		{args: "gate -h", exit: gateExitError, stderr: "Usage of gate"},
		// And a name nobody answers to is still refused, also when asked for its help.
		{args: "frobnicate", exit: gateExitError, stderr: `unknown subcommand "frobnicate"`},
		{args: "help frobnicate", exit: gateExitError, stderr: `unknown subcommand "frobnicate"`},
	} {
		t.Run(tc.args, func(t *testing.T) {
			exit, stdout, stderr := runBinary(t, tc.args)
			if exit != tc.exit {
				t.Errorf("exit %d, want %d\nstdout: %s\nstderr: %s", exit, tc.exit, stdout, stderr)
			}
			if tc.stdout != "" && !strings.Contains(stdout, tc.stdout) {
				t.Errorf("stdout lacks %q:\n%s", tc.stdout, stdout)
			}
			if tc.stderr != "" && !strings.Contains(stderr, tc.stderr) {
				t.Errorf("stderr lacks %q:\n%s", tc.stderr, stderr)
			}
			if tc.refused != "" && strings.Contains(stdout+stderr, tc.refused) {
				t.Errorf("it said %q:\nstdout: %s\nstderr: %s", tc.refused, stdout, stderr)
			}
		})
	}
}

// runBinary runs the real main() in a child process, by TestFirstContactWithTheBinary.
func runBinary(t *testing.T, args string) (exit int, stdout, stderr string) {
	t.Helper()
	// A case that fell through to the server would wait on NATS; do not wait with it.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFirstContactWithTheBinary$")
	cmd.Env = append(os.Environ(), "PG_TEST_MAIN_ARGS="+args)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()

	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("could not run it: %v", err)
	}
	return exit, out.String(), errs.String()
}

// The gate's exit code is its verdict, whichever way it prints it, and the JSON of an unknown
// one says what would settle it, as the prose does: a workflow has nothing else to show.
func TestTheGatesExitCodeIsItsVerdict(t *testing.T) {
	const plans = "../../internal/ingestion/terraform/testdata/"
	local := "gate -local -slug " + localSlug + " -sha " + localSHA + " "
	scan := "trivy=" + trivySampleSpec(t).path
	for _, c := range []struct {
		name, args string
		exit       int
		says       string // on stdout, printed as prose
		advice     string // in the JSON, "" for none
		warns      string // on stderr
	}{
		{name: "a plan that opens a route", args: "-source terraform -report " + plans + "web-create.json", exit: gateExitBlocked, says: "BLOCKED"},
		{name: "one that opens none", args: "-source terraform -report " + plans + "mainrt-private.json", exit: gateExitClean, says: "CLEAN"},
		{name: "one that may open one", args: "-source terraform -report " + plans + "nosg-create.json", exit: gateExitUnknown, says: "UNKNOWN", advice: ", or pass -allow-unknown"},
		{name: "one that may, let through", args: "-allow-unknown -source terraform -report " + plans + "nosg-create.json", exit: gateExitClean, says: "UNKNOWN", advice: ", or pass -allow-unknown", warns: "-allow-unknown was set"},
		{name: "a scan of what runs already, on an estate", args: "-estate " + writeEstate(t, estateEvents()) + " -reports " + scan + " -base-reports " + scan, exit: gateExitClean, says: "CLEAN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			exit, stdout, stderr := runBinary(t, local+c.args)
			if exit != c.exit || !strings.Contains(stdout, c.says) || !strings.Contains(stderr, c.warns) {
				t.Errorf("exit %d, want %d, %s and %q\nstdout: %s\nstderr: %s", exit, c.exit, c.says, c.warns, stdout, stderr)
			}
			exit, stdout, stderr = runBinary(t, local+"-json "+c.args)
			var v gateVerdict
			if err := json.Unmarshal([]byte(stdout), &v); err != nil || exit != c.exit {
				t.Fatalf("with -json: exit %d, want %d: %v\nstdout: %s\nstderr: %s", exit, c.exit, err, stdout, stderr)
			}
			if (v.Advice != "") != (c.advice != "") || !strings.HasSuffix(v.Advice, c.advice) {
				t.Errorf("with -json: advice %q, want one that ends in %q", v.Advice, c.advice)
			}
		})
	}
}

// `help` is only as good as its list: a command missing from it does not exist for
// whoever reads it, and one without a description might as well be missing.
func TestHelpDescribesEveryCommand(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out)

	seen := map[string]bool{}
	for _, c := range commands {
		if seen[c.name] {
			t.Errorf("%q is listed twice", c.name)
		}
		seen[c.name] = true
		if strings.TrimSpace(c.does) == "" {
			t.Errorf("%q has no description", c.name)
		}
		if !strings.Contains(out.String(), "  "+c.name+" ") {
			t.Errorf("help does not list %q:\n%s", c.name, &out)
		}
	}
	if !strings.HasPrefix(out.String(), versionLine()) {
		t.Errorf("help does not open with the version:\n%s", &out)
	}
}

// A release build is stamped with its tag; whatever the build, the answer is never empty,
// because "which version?" is the first question of every report.
func TestVersionLineNamesTheBuild(t *testing.T) {
	if got := versionLine(); !strings.HasPrefix(got, "perspectivegraph "+buildVersion()+" (go") {
		t.Errorf("versionLine() = %q", got)
	}
	if buildVersion() == "" {
		t.Error("buildVersion() is empty")
	}

	old := releaseVersion
	t.Cleanup(func() { releaseVersion = old })
	releaseVersion = "v9.9.9"
	if got := versionLine(); !strings.HasPrefix(got, "perspectivegraph v9.9.9 (") {
		t.Errorf("a stamped build answers %q", got)
	}
}

// docs/API-STABILITY.md promises what will not break without a major version, and it
// names the scanner endpoints and the subcommands one by one. It had fallen four
// collectors and five subcommands behind the binary - the gate among them, whose exit
// code is the most depended-on interface the project has. A promise that does not list
// what ships covers nothing, so the list is held to the code here.
func TestAPIStabilityNamesWhatTheBinaryAnswersTo(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/API-STABILITY.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)

	for _, c := range ingestCollectors() {
		if !strings.Contains(doc, "`"+c.Source()+"`") {
			t.Errorf("POST /ingest/%s is served and docs/API-STABILITY.md does not name it", c.Source())
		}
	}
	for _, c := range commands {
		if !strings.Contains(doc, "`"+c.name+"`") {
			t.Errorf("`perspectivegraph %s` exists and docs/API-STABILITY.md does not name it", c.name)
		}
	}
	// The change report the gate reads and the ingest webhook does not.
	if !strings.Contains(doc, "`terraform`") {
		t.Error("the gate reads Terraform plans and docs/API-STABILITY.md does not name the source")
	}
}

package config

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The two forms of release-please's marker: at the end of the line that names the version,
// and on the lines around a block that does.
const (
	lineMarker  = "x-release-please-version"
	blockMarker = "x-release-please-start-version"
	blockEnd    = "x-release-please-end"
)

// forEachText calls visit with every file a release rewrites or a reader pastes from: docs,
// manifests, compose files.
func forEachText(t *testing.T, root string, visit func(rel, text string)) {
	t.Helper()
	// Generated or third-party trees: the docs site copies docs/ at build time and caches
	// what it built in .astro, and dependencies are not ours to mark. .claude is an
	// editor's, ignored by git, and can hold other checkouts of this repository.
	skip := map[string]bool{
		".git": true, ".claude": true, ".astro": true, "node_modules": true, "node_modules.nosync": true, "dist": true, "bin": true,
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skip[d.Name()] || rel == "site/src/content/docs" {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".md", ".yml", ".yaml", ".json":
		default:
			return nil
		}
		b, err := os.ReadFile(path) // #nosec G304 -- a walk of this repository
		if err != nil {
			return err
		}
		visit(rel, string(b))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A version string marked `x-release-please-version` is bumped by a release only when its
// file is listed in release-please-config.json's extra-files; the marker alone does
// nothing. A file that carries one and is not listed keeps naming the version it was
// written against, silently, release after release - in a compose file, that is an image
// nobody is patching any more: the single-VM recipe's backup service runs the database's
// image, and an unlisted pin would have dumped with an ever older pg_dump.
func TestEveryReleaseMarkerIsBumpedByTheRelease(t *testing.T) {
	root := repoRoot(t)

	var cfg struct {
		Packages map[string]struct {
			ExtraFiles []struct {
				Path string `json:"path"`
			} `json:"extra-files"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(mustRead(t, root, "release-please-config.json")), &cfg); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, p := range cfg.Packages {
		for _, f := range p.ExtraFiles {
			listed[f.Path] = true
		}
	}

	var unlisted []string
	forEachText(t, root, func(rel, text string) {
		if (strings.Contains(text, lineMarker) || strings.Contains(text, blockMarker)) && !listed[rel] {
			unlisted = append(unlisted, rel)
		}
	})
	if len(unlisted) > 0 {
		sort.Strings(unlisted)
		t.Errorf("%d file(s) carry a release-please marker but are not in release-please-config.json's "+
			"extra-files, so no release will ever bump them:\n  %s", len(unlisted), strings.Join(unlisted, "\n  "))
	}
}

// What release-please takes for a version, and rewrites: the first one on a marked line, and
// the first one on every line of a block.
var markedVersion = regexp.MustCompile(`\d+\.\d+\.\d+(-[\w.]+)?(\+[-\w.]+)?`)

// Inside a block a release rewrites whatever looks like a version, so the operator's 1.30.1 or
// the 10.0.0 of 10.0.0.0/16 would become this project's; and a block left open runs to the end
// of the file. So everything marked has to name the current version, once a line.
func TestAReleaseRewritesItsOwnVersionOnly(t *testing.T) {
	root := repoRoot(t)
	var manifest map[string]string
	if err := json.Unmarshal([]byte(mustRead(t, root, ".release-please-manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	current := manifest["."]
	if current == "" {
		t.Fatal(".release-please-manifest.json names no version")
	}

	marked := 0
	forEachText(t, root, func(rel, text string) {
		open := 0 // the line the current block starts on, 0 outside one
		for i, line := range strings.Split(text, "\n") {
			n := i + 1
			switch {
			case strings.Contains(line, blockMarker):
				if open > 0 {
					t.Errorf("%s:%d: a block starts inside the one of line %d", rel, n, open)
				}
				open = n
				continue
			case strings.Contains(line, blockEnd):
				if open == 0 {
					t.Errorf("%s:%d: ends a block that no line starts", rel, n)
				}
				open = 0
				continue
			case open == 0 && !strings.Contains(line, lineMarker):
				continue
			}
			versions := markedVersion.FindAllString(line, -1)
			if len(versions) > 1 {
				t.Errorf("%s:%d: a release rewrites only the first version of a line, and this one has %d", rel, n, len(versions))
			}
			for _, v := range versions {
				marked++
				if v != current {
					t.Errorf("%s:%d: %s is marked for the release to rewrite, and the current release is %s", rel, n, v, current)
				}
			}
		}
		if open > 0 {
			t.Errorf("%s:%d: the block is never ended, so a release would rewrite every version below it", rel, open)
		}
	})
	if marked == 0 {
		t.Error("no marked version found at all: the markers have changed, and this test reads nothing")
	}
}

// Commands are pasted. An interactive zsh, the default shell of macOS, has no comments: it
// passes a trailing `# x-release-please-version` on as two more arguments, or leaves the
// variable it follows empty. And in any shell a backslash followed by blanks continues no
// line: the command ends there, one argument too long, and the next line runs on its own.
func TestCommandsSurviveBeingPasted(t *testing.T) {
	shellFence := regexp.MustCompile("^\\s*```(bash|sh|shell|console|zsh)\\b")
	fence := regexp.MustCompile("^\\s*```")
	brokenContinuation := regexp.MustCompile(`\\[ \t]+(#|$)`)
	// zsh, the shell of a Mac, runs a pasted comment as a command: a quote in it that nothing
	// closes swallows the lines behind it, and what follows a ; or an & is a command of its own.
	comment := regexp.MustCompile(`(?:^|[ \t])#(.*)`)
	forEachText(t, repoRoot(t), func(rel, text string) {
		inFence, inShell := false, false
		for i, line := range strings.Split(text, "\n") {
			if filepath.Ext(rel) == ".md" && fence.MatchString(line) {
				inShell = !inFence && shellFence.MatchString(line)
				inFence = !inFence
			}
			if inShell && strings.Contains(line, "x-release-please") {
				t.Errorf("%s:%d: a release marker inside a shell block. Put %s and %s in HTML comments around the block instead",
					rel, i+1, blockMarker, blockEnd)
			}
			if c := comment.FindStringSubmatch(line); inShell && c != nil {
				odd := func(quote string) bool { return strings.Count(c[1], quote)%2 == 1 }
				if odd("'") || odd(`"`) || odd("`") || strings.ContainsAny(c[1], ";&") {
					t.Errorf("%s:%d: a comment that a shell reads as a command, with an open quote, a ; or an & in it. Say it above the block: %s",
						rel, i+1, strings.TrimSpace(line))
				}
			}
			if brokenContinuation.MatchString(line) {
				t.Errorf("%s:%d: a backslash followed by blanks does not continue the line: %s", rel, i+1, strings.TrimSpace(line))
			}
		}
	})
}

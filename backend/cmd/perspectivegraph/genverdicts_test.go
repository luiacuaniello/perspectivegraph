package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// verdictLog stands in for an engine's /validations: it keeps what it is sent, and refuses to
// delete anything when locked.
type verdictLog struct {
	sources []string // of the verdicts held; a verdict's id is its place in the list
	hidden  int      // more of them, on paths the token may not see
	extra   []string // entries of the list, as JSON, that the metrics do not count
	apart   int      // verdicts the metrics count apart: on paths the engine does not list
	locked  bool
	calls   int
}

func (l *verdictLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.calls++
	switch r.Method {
	case http.MethodGet:
		list := []any{}
		for i, source := range l.sources {
			if source != "" {
				list = append(list, map[string]string{"id": fmt.Sprintf("v%d", i), "source": source})
			}
		}
		metrics := validation.Metrics{Tested: len(list) + l.hidden, Unlisted: l.apart}
		for _, entry := range l.extra {
			list = append(list, json.RawMessage(entry))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"validations": list, "metrics": metrics})
	case http.MethodPost:
		var v struct{ Source string }
		_ = json.NewDecoder(r.Body).Decode(&v)
		l.sources = append(l.sources, v.Source)
	case http.MethodDelete:
		var i int
		if _, err := fmt.Sscanf(r.URL.Path, "/validations/v%d", &i); err != nil || l.locked {
			http.Error(w, "admin role required", http.StatusForbidden)
			return
		}
		l.sources[i] = ""
	}
}

// Synthetic verdicts count in the accuracy report of the engine that gets them, so they go only
// to one that holds no others, and clearing up after an earlier run deletes that run's alone.
func TestSyntheticVerdictsStayAwayFromRealOnes(t *testing.T) {
	const earlier, now, team = "genverdicts/overconfident", "genverdicts/calibrated", "redteam-2026Q4"
	for _, c := range []struct {
		name, args  string
		held        []string
		hidden      int
		extra       []string
		apart       int
		locked      bool
		left        []string // what the log holds at the end
		complaint   string
		untouchable bool // nothing but the question what it holds may reach the engine
	}{
		{name: "an empty log", args: "-count 2", left: []string{now, now}},
		{name: "beside a red team's", args: "-count 2", held: []string{team, team}, left: []string{team, team}, complaint: "holds 2 verdict(s) that did not come from this command", untouchable: true},
		{name: "-reset, beside a red team's", args: "-count 2 -reset", held: []string{team, earlier}, left: []string{team, earlier}, complaint: "holds 1 verdict(s) that did not come from this command", untouchable: true},
		{name: "-reset, after an earlier run", args: "-count 1 -reset", held: []string{earlier, earlier}, left: []string{now}},
		{name: "-reset-all", args: "-count 1 -reset-all", held: []string{team, earlier}, left: []string{now}},
		{name: "-reset -count 0, beside a red team's", args: "-count 0 -reset", held: []string{team, earlier, earlier}, left: []string{team}},
		{name: "a token that sees a part", args: "-count 1 -reset-all", hidden: 3, complaint: "sees 0 of the 3 verdicts", untouchable: true},
		{name: "a token that sees a part, and what no figure counts", args: "-count 1 -reset-all", hidden: 2, extra: []string{
			`{"id":"r1","source":"redteam-2026Q4","replaced":true}`, `{"id":"e1","source":"kev-holdout","scope":"edge"}`,
		}, complaint: "sees 0 of the 2 verdicts", untouchable: true},
		{name: "a token that sees none of those counted apart", args: "-count 1 -reset-all", held: []string{earlier}, apart: 1, left: []string{earlier}, complaint: "sees 1 of the 2 verdicts", untouchable: true},
		{name: "-count 0 alone", args: "-count 0", held: []string{earlier}, left: []string{earlier}, complaint: "count must be >= 1, or 0 with -reset"},
		{name: "-reset, refused", args: "-count 1 -reset", held: []string{earlier}, locked: true, left: []string{earlier}, complaint: "reset: DELETE /validations/v0 returned 403"},
	} {
		t.Run(c.name, func(t *testing.T) {
			log := &verdictLog{sources: c.held, hidden: c.hidden, extra: c.extra, apart: c.apart, locked: c.locked}
			srv := httptest.NewServer(log)
			defer srv.Close()
			exit, _, stderr := runBinary(t, "genverdicts -api "+srv.URL+" "+c.args)
			if (exit != 0) != (c.complaint != "") || !strings.Contains(stderr, c.complaint) {
				t.Errorf("exit %d, %q, want %q", exit, stderr, c.complaint)
			}
			if left := slices.DeleteFunc(log.sources, func(s string) bool { return s == "" }); !slices.Equal(left, c.left) {
				t.Errorf("the log holds %q, want %q", left, c.left)
			}
			if c.untouchable && log.calls != 1 {
				t.Errorf("%d calls reached the engine, want one", log.calls)
			}
		})
	}
}

// -local is the self-test: every scenario is graded and named without an engine, so there is no
// instance whose verdicts it could touch. The same scenario gets the same report every time.
func TestTheSelfTestNeedsNoEngine(t *testing.T) {
	engine := &verdictLog{sources: []string{"redteam-2026Q4"}}
	srv := httptest.NewServer(engine)
	defer srv.Close()
	grade := func(scenario string) (int, string, string) {
		exit, stdout, stderr := runBinary(t, "genverdicts -local -count 500 -reset -api "+srv.URL+" -scenario "+scenario)
		_, report, _ := strings.Cut(stdout, "\n")
		report, _, _ = strings.Cut(report, "\n")
		return exit, report, stderr
	}
	for _, s := range validation.Scenarios {
		exit, report, stderr := grade(s.Name)
		if _, again, _ := grade(s.Name); again != report {
			t.Errorf("%s: two runs, two reports:\n%s\n%s", s.Name, report, again)
		}
		var got struct {
			Samples        int
			Discrimination struct{ Verdict string }
			Diagnosis      string
		}
		if err := json.Unmarshal([]byte(report), &got); err != nil {
			t.Fatalf("%s: %v in %q %q", s.Name, err, report, stderr)
		}
		if exit != 0 || got.Samples != 500 || !strings.Contains(got.Diagnosis, s.WantInDiag) || !strings.Contains(got.Diagnosis, "says nothing about the engine's own scores") {
			t.Errorf("%s: exit %d, %+v, want 500 samples, and %q and whose predictions they are in the diagnosis", s.Name, exit, got, s.WantInDiag)
		}
		// What the manual says these two show: the order can be sound while the scores are not.
		if want := map[string]string{"overconfident": "discriminates", "low-resolution": "indistinguishable-from-chance"}[s.Name]; want != "" && got.Discrimination.Verdict != want {
			t.Errorf("%s: the order is %q, want %q", s.Name, got.Discrimination.Verdict, want)
		}
	}
	if engine.calls != 0 {
		t.Errorf("%d calls reached the engine", engine.calls)
	}
}

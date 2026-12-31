// Package basimport maps a BAS or red-team report onto the engine's attack paths.
//
// It lives here, rather than inside the CLI subcommand that calls it, because it decides
// which path a tester's verdict is recorded against - and those verdicts are the evidence
// the calibration reports are computed from. Resolve to the wrong path and the engine is
// graded on something the tester never tried; resolve to nothing and a real outcome is
// silently discarded. Neither is visible in the numbers afterwards, which is exactly why
// it belongs somewhere it can be tested.
package basimport

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// PathInfo is the subset of an attack path needed to match a finding to it.
type PathInfo struct {
	ID       string
	From     string   // the entry point's name
	Target   string   // the sensitive asset's name
	TargetID string   // the asset itself: two of them can have the same name. "" where nobody knows it
	Names    []string // of every node, entry first
	Priority float64
	Last     validation.Outcome // of the latest test of this path by the source of the report, or ""
	OnAsset  validation.Outcome // of its latest test of the asset, by whatever path, or ""
	Gone     bool               // the engine does not list it any more (Candidates)
}

// asset tells the asset of a path from the others: by its name, where that is all that is known, and
// where nothing is, by the path. A name is marked as one, for it can be the id of another asset.
func (p PathInfo) asset() string {
	if p.TargetID == "" && p.Target == "" {
		return "of " + p.ID
	}
	return cmp.Or(p.TargetID, "name "+p.Target)
}

// Route is the path as a report names it: where it starts and what it reaches. An asset that is
// open to anyone is both.
func (p PathInfo) Route() string {
	if p.From == p.Target {
		return p.Target
	}
	return p.From + " → " + p.Target
}

// Through is the path by the names of all its nodes, for whoever has to choose: several paths can
// join the same entry and the same asset.
func (p PathInfo) Through() string {
	if len(p.Names) == 0 {
		return p.Route()
	}
	return strings.Join(p.Names, " → ")
}

// Finding is what a report says of one attempt, as far as it takes to find the path.
type Finding struct {
	PathID  string
	Target  string
	From    string
	Outcome validation.Outcome
	Scope   validation.Scope
}

// Candidates are the paths that the findings of a report can be about: those that the engine lists,
// and those it lists no more that the source of the report has tested. A route is walked, fixed and
// tested again, and by then the engine lists the one behind it, between the same two assets, which
// nobody has tried: the second test is about the first of them.
//
// recorded are the verdicts so far, newest first. A path that is gone is known by the names its
// verdict kept. Where a listed one leads to the same asset by the same names, a machine on the way was
// made anew, and what was tested is that one. To another asset of that name it is another path, and
// both stand. Of several that are gone and have the same names, the last one tested stands for all.
//
// A verdict on an asset counts for every path to it. An asset that no listed path reaches any more
// is known by the path that its last test named.
func Candidates(listed []PathInfo, recorded []validation.Record, source string) []PathInfo {
	out, at := slices.Clone(listed), map[string]int{}
	for i, p := range out {
		at[p.ID] = i
	}
	named := map[string]bool{} // the names of those that are gone
	for _, r := range validation.TestedBy(recorded, source, validation.ScopePath) {
		gone, ok := gonePath(r)
		i, known := at[r.PathID]
		if !known && ok && gone.TargetID != "" {
			i = slices.IndexFunc(listed, func(p PathInfo) bool { return p.TargetID == gone.TargetID && p.Through() == gone.Through() })
			known = i >= 0
		}
		if known {
			out[i].Last = cmp.Or(out[i].Last, r.Outcome)
		} else if ok && !named[gone.Through()] {
			gone.Last = r.Outcome
			named[gone.Through()] = true
			out = append(out, gone)
		}
	}
	for _, r := range validation.TestedBy(recorded, source, validation.ScopeTarget) {
		asset, known := r.AssetID, false
		if i, ok := at[r.PathID]; ok {
			asset = out[i].TargetID
		}
		for i, p := range out {
			if p.ID == r.PathID || (asset != "" && p.TargetID == asset) {
				out[i].OnAsset, known = cmp.Or(p.OnAsset, r.Outcome), true
			}
		}
		if gone, ok := gonePath(r); ok && !known {
			gone.OnAsset = r.Outcome
			out = append(out, gone)
		}
	}
	return out
}

// gonePath is the path of a verdict, as far as the verdict has it: ok is false when it has no names.
func gonePath(r validation.Record) (p PathInfo, ok bool) {
	if len(r.RouteNames) == 0 {
		return PathInfo{}, false
	}
	return PathInfo{ID: r.PathID, From: r.RouteNames[0], Target: r.RouteNames[len(r.RouteNames)-1],
		TargetID: r.AssetID, Names: r.RouteNames, Gone: true}, true
}

// Filed says where the verdict of a finding goes.
type Filed struct {
	Path   PathInfo
	Others []PathInfo // the ones that match as well: without OK, those the tester has to choose from
	Why    string     // how Path was chosen, where that needs a word, or what the finding needs without OK
	OK     bool       // false: on no path, so the caller can say so rather than take an arbitrary one
}

// Resolve maps each finding of a report to the path that its verdict is filed on, out of the
// Candidates.
//
// An explicit path id always wins - a tester who names the path has said which one they
// mean. Otherwise the match is on the target's name, optionally narrowed by the entry
// point. The comparison is a case-insensitive substring on purpose: a tester writes
// "account-admin" where the engine holds "account-admin (effective)", and demanding they
// match exactly would throw away real outcomes over a formatting difference. Where one of the
// names is exactly the one given, that is the one they mean, and the longer ones are left out.
// For a verdict on the asset (the target scope) it does not matter which of its paths is taken,
// only which asset.
//
// Several paths can be left. What takes something away from a path is never filed by guess: refute has
// the rule for a finding that was refuted, and gotThrough the one for a finding that got through.
//
// The findings are judged together, whatever their order, since a report often has several attempts
// on one asset, each with its own outcome. Those that give an id go first, and then those that match one
// path. The others go to a path that the rest of the report says nothing else about, if they can. What got
// further counts: a finding gives way where another one of the report got through, or got to the end. And a
// report that is sent again changes nothing of what is listed.
func Resolve(paths []PathInfo, report []Finding) []Filed {
	const confirmed, partial, refuted = validation.Confirmed, validation.Partial, validation.Refuted
	filed, matching := make([]Filed, len(report)), make([]int, len(report))
	all := said{paths, map[string]validation.Outcome{}, map[string]validation.Outcome{}, map[string]bool{}, map[string]bool{}}
	file := func(which func(i int) bool, order ...validation.Outcome) {
		for _, o := range order {
			var now []int
			for i, f := range report {
				if f.Outcome == o && which(i) {
					now = append(now, i)
					filed[i], _ = resolve(paths, f, all)
				}
			}
			for _, i := range now {
				all.add(report[i], filed[i])
			}
		}
	}
	file(func(i int) bool { return report[i].PathID != "" }, confirmed, partial, refuted)
	for i, f := range report {
		if f.Outcome != validation.Missed && (f.PathID == "" || !validation.ValidOutcome(f.Outcome)) {
			filed[i], matching[i] = resolve(paths, f, all) // an outcome that nobody knows stays there, and is refused with the verdict
		}
	}
	file(func(i int) bool { return matching[i] == 1 }, confirmed, partial, refuted)
	file(func(i int) bool { return matching[i] > 1 }, refuted, confirmed, partial)
	for i, f := range report {
		if filed[i].OK {
			filed[i] = all.giveWay(f, filed[i])
		}
	}
	return filed
}

// gotOn is whether a finding got through, to the end or in part.
func gotOn(o validation.Outcome) bool { return o == validation.Confirmed || o == validation.Partial }

// said is what a report says, taken as a whole.
type said struct {
	paths   []PathInfo
	now     map[string]validation.Outcome // of what its findings are about, what got furthest
	byID    map[string]validation.Outcome // of what one of them gives the path id of, what it says
	reached map[string]bool               // the assets that it got to, by a path or by any
	avoid   map[string]bool               // what a refuted finding is about, or may be
}

// about is what a finding is about if it goes to p: the path or, for the target scope, the asset.
func about(f Finding, p PathInfo) string {
	if f.Scope == validation.ScopeTarget {
		return "asset " + p.asset()
	}
	return "path " + p.ID
}

// add takes in where a finding goes. A refuted one that goes to no path, since it has only a part of a
// name, may still mean the only path that matches.
func (s said) add(f Finding, to Filed) {
	refuted, p := f.Outcome == validation.Refuted, to.Path
	if refuted && !to.OK && len(to.Others) == 1 {
		p = to.Others[0]
	} else if !to.OK {
		return
	}
	if refuted && s.works(f, p) {
		return
	}
	further, on := []validation.Outcome{validation.Refuted, validation.Partial, validation.Confirmed}, about(f, p)
	if to.OK && slices.Index(further, f.Outcome) > slices.Index(further, s.now[on]) {
		s.now[on] = f.Outcome
		if f.PathID != "" {
			s.byID[on] = f.Outcome
		}
	}
	if f.Outcome == validation.Confirmed {
		s.reached[p.asset()] = true
	}
	if refuted {
		s.avoid[on] = true
	}
}

// works reports whether another finding shows that what f refutes, on p, does work.
func (s said) works(f Finding, p PathInfo) bool {
	if f.PathID != "" {
		return gotOn(s.byID[about(f, p)])
	}
	asset := gotOn(s.now["asset "+p.asset()])
	if f.Scope == validation.ScopeTarget {
		return asset || s.reached[p.asset()]
	}
	return gotOn(s.now["path "+p.ID]) || (asset && s.onlyWay(p))
}

// onlyWay reports whether p is the one path to its asset that the engine lists. A test that reached
// the asset by whatever route then says that p works.
func (s said) onlyWay(p PathInfo) bool {
	return !p.Gone && !slices.ContainsFunc(s.paths, func(o PathInfo) bool { return !o.Gone && o.ID != p.ID && o.asset() == p.asset() })
}

// giveWay takes a finding off its path, or its asset, if another one got further there.
func (s said) giveWay(f Finding, to Filed) Filed {
	switch {
	case f.Outcome == validation.Refuted && s.works(f, to.Path):
	case f.Outcome == validation.Partial && s.now[about(f, to.Path)] == validation.Confirmed:
	default:
		return to
	}
	const another = "another finding of this report "
	switch asset := f.Scope == validation.ScopeTarget; {
	case f.PathID != "" && asset:
		return Filed{Why: another + "is about the same asset and got further, and that is what counts"}
	case f.PathID != "":
		return Filed{Why: another + "gives the same pathId and got further, and that is what counts"}
	case asset:
		return Filed{Why: another + "reached " + to.Path.Target + ": for one path that did not work, give its pathId and leave out the scope"}
	case !gotOn(s.now["path "+to.Path.ID]):
		return Filed{Others: to.Others, Why: another + "reached " + to.Path.Target + ", and only one live path leads there (" + to.Path.Through() + "): if that one did not work, give its pathId"}
	}
	return Filed{Others: to.Others, Why: another + "got through, and is filed on the path that matches (" + to.Path.Through() + "): if another path was tried, give its pathId"}
}

// match is what a finding can be about: a path or, for the target scope, an asset by the first of the
// paths to it.
type match struct {
	PathInfo
	last  validation.Outcome // of the latest test of it by the source of the report, or ""
	gone  bool               // the engine does not list the path, or no path to the asset
	avoid bool               // a refuted finding of the report is about it, or may be: for an asset, about each of its paths too
}

// resolve finds the path of one finding, and says how many match. all is what the rest of its report
// says.
func resolve(paths []PathInfo, f Finding, all said) (to Filed, matching int) {
	if f.PathID != "" {
		if i := slices.IndexFunc(paths, func(p PathInfo) bool { return p.ID == f.PathID }); i >= 0 {
			return Filed{Path: paths[i], OK: true}, 1
		}
		return Filed{Path: PathInfo{ID: f.PathID}, OK: true}, 1
	}
	found := matches(paths, f, all)
	switch {
	case f.Target == "" || len(found) == 0:
		return Filed{}, 0
	case f.Outcome == validation.Refuted:
		return refute(f, found, all), len(found)
	}
	found = preferred(found, func(m match) bool { return !m.gone })
	return gotThrough(f, found, all), len(found)
}

// matches are the paths, or the assets, that a finding names: the listed ones first, by priority.
func matches(paths []PathInfo, f Finding, all said) []match {
	asset := f.Scope == validation.ScopeTarget
	var named []PathInfo
	for _, p := range paths {
		if p.Gone && !asset && cmp.Or(p.Last, all.now[about(f, p)]) == "" {
			continue // known by a test of its asset alone, by whatever path
		}
		if containsFold(p.Target, f.Target) && containsFold(p.From, f.From) {
			named = append(named, p)
		}
	}
	named = preferred(named, func(p PathInfo) bool { return strings.EqualFold(p.Target, f.Target) })
	named = preferred(named, func(p PathInfo) bool { return strings.EqualFold(p.From, f.From) })
	if f.Outcome != validation.Refuted { // what got through is on a listed one, if there is any
		named = preferred(named, func(p PathInfo) bool { return !p.Gone })
	}
	slices.SortStableFunc(named, func(a, b PathInfo) int {
		if a.Gone != b.Gone {
			return map[bool]int{false: -1, true: 1}[a.Gone]
		}
		return cmp.Compare(b.Priority, a.Priority)
	})
	var found []match
	if !asset {
		for _, p := range named { // to get part of the way agrees with not to reach the asset
			avoid := all.avoid["path "+p.ID] || (f.Outcome != validation.Partial && all.avoid["asset "+p.asset()])
			found = append(found, match{p, p.Last, p.Gone, avoid})
		}
		return found
	}
	// An asset that is known by its name alone is taken for the one with that name that is known by
	// its id, where there is one.
	at, byID := map[string]int{}, map[string]bool{}
	for _, p := range named {
		byID[p.Target] = byID[p.Target] || p.TargetID != ""
	}
	for _, p := range named {
		if p.TargetID == "" && byID[p.Target] {
			continue
		}
		i, ok := at[p.asset()]
		if !ok {
			gone := !slices.ContainsFunc(paths, func(o PathInfo) bool { return !o.Gone && o.asset() == p.asset() })
			i, found = len(found), append(found, match{p, "", gone, true})
			at[p.asset()] = i
		}
		found[i].last, found[i].avoid = cmp.Or(found[i].last, p.OnAsset), found[i].avoid && all.avoid["path "+p.ID]
	}
	for i, m := range found {
		found[i].avoid = m.avoid || all.avoid["asset "+m.asset()]
	}
	return found
}

// refute says where a refuted finding goes. It takes the priority away from its path. A BAS tool sends
// the same report every week, so of several it goes to the path that the same source tested before, if
// that path is gone, or if the test before did not get through either. A listed path that the source did
// get through on is not the one: the same report can have both, of two attempts. Nor is one that another
// finding refutes. Where that leaves no path or several, it goes to none, for nobody said which one they
// tried.
//
// A part of a name, of the target or of the entry, is enough only for a path that is gone: what was
// tried may be on no path, and the longer name that of another.
func refute(f Finding, found []match, all said) Filed {
	part := ""
	switch {
	case !strings.EqualFold(found[0].Target, f.Target):
		part = "asset"
	case f.From != "" && !strings.EqualFold(found[0].From, f.From):
		part = "entry"
	}
	best, before := 0, 0 // before counts the ones that this source tested before
	for i, m := range found {
		now := all.now[about(f, m.PathInfo)]
		if now == validation.Refuted && len(found) > 1 {
			continue // another finding of the report has said so, and this one is about another path
		}
		last := cmp.Or(now, m.last)
		if (m.gone && last != "") || (part == "" && last == validation.Refuted) {
			best, before = i, before+1
		}
	}
	switch {
	case before == 0 && part != "":
		return Filed{Others: infos(found, -1), Why: "only a part of the name matches, so another " + part + " may be meant: give its whole name, or a pathId"}
	case before != 1 && len(found) > 1:
		return Filed{Others: infos(found, -1), Why: unclear(f, found, before)}
	}
	to, live := Filed{Path: found[best].PathInfo, Others: infos(found, best), OK: true}, 0
	for _, m := range found {
		if !m.gone {
			live++
		}
	}
	switch {
	case found[best].gone && live > 0:
		to.Why = fmt.Sprintf("the one that this source tested before, which is not listed any more: if one of the %s that match (%d) was tried, give its pathId", things(f), live)
	case found[best].gone:
		to.Why = "the one that this source tested before: no live path has the names given"
	case live > 1:
		to.Why = fmt.Sprintf("the one that this source tested before and did not get through either, of the %d %s that match", live, things(f))
	case before == 0 && f.From == "" && f.Scope != validation.ScopeTarget:
		to.Why = "the only live path that matches: if another one was tried, which is closed by now, give its pathId, or its entry (from) if that is another"
	}
	return to
}

// gotThrough says where a finding goes that got through, to the end or in part. found are listed, or
// all of them are gone.
//
// It goes to a path that the rest of the report says nothing else about, if it can: to the one that the
// same source tested before, with the same outcome if there are several, or else to the
// HIGHEST-PRIORITY one. A path that another finding gives the id of, with another outcome, is not the one.
//
// One that got part of the way takes the mark away from a path that was walked to the end. So where
// several match, and the source got to the end of one of them, in this report or before, it goes to
// one that the source walked in part, or to none. It does not take the place of a refuted one either.
func gotThrough(f Finding, found []match, all said) Filed {
	matching, among := len(found), found
	found = without(found, func(m match) bool { return cmp.Or(all.byID[about(f, m.PathInfo)], f.Outcome) != f.Outcome })
	if len(found) == 0 {
		return Filed{Others: infos(among, -1), Why: "another finding of this report gives the pathId of what matches (" + among[0].Through() + "), and says otherwise: if another path was tried, give its pathId"}
	}
	if f.Outcome == validation.Partial && matching > 1 {
		if found = without(found, func(m match) bool { return m.avoid }); len(found) == 0 {
			return Filed{Others: infos(among, -1), Why: fmt.Sprintf("other findings of this report say otherwise of each of the %d %s that match: give its pathId", matching, things(f))}
		}
		so := func(m match) validation.Outcome { return cmp.Or(all.now[about(f, m.PathInfo)], m.last) }
		ended := without(among, func(m match) bool { return so(m) != validation.Confirmed })
		partly := without(found, func(m match) bool { return so(m) != validation.Partial })
		if len(ended) > 0 && len(partly) == 0 {
			return Filed{Others: infos(among, -1), Why: unclear(f, among, len(ended))}
		} else if len(ended) > 0 {
			found = partly
		}
	}
	found = preferred(found, func(m match) bool { return !m.avoid })
	found = preferred(found, func(m match) bool { return cmp.Or(all.now[about(f, m.PathInfo)], f.Outcome) == f.Outcome })

	best, before := 0, 0 // before counts the ones that this source tested before
	for i, m := range found {
		if m.last != "" {
			if before++; before == 1 || (m.last == f.Outcome && found[best].last != f.Outcome) {
				best = i
			}
		}
	}
	again := before == 1 || (before > 1 && found[best].last == f.Outcome)
	if !again {
		best = 0
	}
	to, but := Filed{Path: found[best].PathInfo, Others: infos(found, best), OK: true}, ""
	if len(found) < matching {
		but = ", without those that other findings of this report are about"
	}
	switch {
	case found[0].gone && len(found) > 1 && before != 1:
		return Filed{Others: infos(found, -1), Why: unclear(f, found, before)}
	case found[0].gone:
		to.Why = "the one that this source tested before: no live path has the names given"
	case matching == 1 && !strings.EqualFold(found[0].Target, f.Target):
		to.Why = "the only one that matches, by a part of the asset's name: if another asset was tried, give its pathId"
	case matching == 1:
	case again:
		to.Why = fmt.Sprintf("the one that this source tested before, of the %d %s that match", matching, things(f)) + but
	default:
		to.Why = fmt.Sprintf("the highest-priority one of the %d %s that match", matching, things(f)) + but
	}
	return to
}

// things are what a finding is matched to, for whoever reads the answer.
func things(f Finding) string {
	if f.Scope == validation.ScopeTarget {
		return "assets"
	}
	return "live paths"
}

// unclear says why a finding that matches several paths is filed on none, and what it needs so that
// it is. before is how many of them the source of the report tested before, or for a finding that got
// part of the way, how many it got to the end of.
func unclear(f Finding, among []match, before int) string {
	if f.Scope == validation.ScopeTarget {
		return fmt.Sprintf("%d assets match, and nothing says which one is meant: give its whole name, or a pathId", len(among))
	}
	give := "give its pathId"
	joined := !slices.ContainsFunc(among, func(m match) bool { return m.Route() != among[0].Route() })
	if !joined {
		give = "give its entry (from) or its pathId"
	}
	switch {
	case before > 0 && f.Outcome == validation.Partial && !among[0].gone:
		return fmt.Sprintf("of the %d live paths that match, this source got to the end of %d, and nothing says which one this is about: %s", len(among), before, give)
	case before > 0:
		return fmt.Sprintf("of the %d paths that match, this source tested %d before, and nothing says which one this is about: %s", len(among), before, give)
	case joined:
		return fmt.Sprintf("%d live paths join the two, and nothing says which one was refuted: %s, or scope target if no path reaches the asset", len(among), give)
	}
	return fmt.Sprintf("%d live paths match, and nothing says which one was refuted: %s, or scope target if no path reaches the asset", len(among), give)
}

// infos are the paths of the matches, but for the one at but.
func infos(found []match, but int) []PathInfo {
	var out []PathInfo
	for i, m := range found {
		if i != but {
			out = append(out, m.PathInfo)
		}
	}
	return out
}

// preferred leaves the ones that are as wanted, or all of them when none is.
func preferred[T any](all []T, wanted func(T) bool) []T {
	if out := without(all, func(t T) bool { return !wanted(t) }); len(out) > 0 {
		return out
	}
	return all
}

func without[T any](all []T, unwanted func(T) bool) []T {
	return slices.DeleteFunc(slices.Clone(all), unwanted)
}

// MissedRoute is the route of a missed finding: the text the report gives, or else its entry and
// its target. A missed route is counted once for each text, so one without any would count again
// with every import of the same report.
func MissedRoute(route, from, target string) string {
	switch {
	case route != "":
		return route
	case from == "":
		return target
	case target == "":
		return from
	}
	return PathInfo{From: from, Target: target}.Route()
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

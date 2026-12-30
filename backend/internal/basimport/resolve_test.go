package basimport

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

func paths() []PathInfo {
	return []PathInfo{
		{ID: "p-low", From: "edge-alb", Target: "account-admin (effective)", TargetID: "admin-1", Priority: 20},
		{ID: "p-high", From: "public-lb", Target: "account-admin (effective)", TargetID: "admin-1", Priority: 91},
		{ID: "p-other", From: "edge-alb", Target: "secrets-vault", TargetID: "vault", Priority: 55},
	}
}

// alone resolves the only finding of a report.
func alone(paths []PathInfo, f Finding) (match PathInfo, others []PathInfo, why string, ok bool) {
	to := Resolve(paths, []Finding{f})[0]
	return to.Path, to.Others, to.Why, to.OK
}

// confirmed resolves a finding that the attack worked: the id of the path it goes to.
func confirmed(paths []PathInfo, pathID, target, from string) (string, bool) {
	match, _, _, ok := alone(paths, Finding{PathID: pathID, Target: target, From: from, Outcome: validation.Confirmed})
	return match.ID, ok
}

// A tester who names the path has said which one they mean; nothing may second-guess it.
func TestExplicitPathIDWins(t *testing.T) {
	got, ok := confirmed(paths(), "p-low", "secrets-vault", "edge-alb")
	if !ok || got != "p-low" {
		t.Fatalf("got (%q,%v), want the id the tester gave", got, ok)
	}
}

// The formatting difference this exists to absorb: a tester writes what they typed into
// their tool, the engine holds what the cloud calls it. Demanding an exact match would
// discard a real outcome over "(effective)".
func TestTargetMatchesOnASubstringIgnoringCase(t *testing.T) {
	for _, target := range []string{"account-admin", "ACCOUNT-ADMIN", "admin (effective)"} {
		if _, ok := confirmed(paths(), "", target, ""); !ok {
			t.Errorf("%q matched nothing, so a real verdict would be dropped", target)
		}
	}
}

// When several paths reach the same asset, the verdict belongs to the one an operator
// would have been looking at - the highest priority - not to whichever the graph
// happened to list first.
func TestHighestPriorityWinsAmongCandidates(t *testing.T) {
	got, ok := confirmed(paths(), "", "account-admin", "")
	if !ok {
		t.Fatal("no match")
	}
	if got != "p-high" {
		t.Errorf("resolved to %q; the verdict would be recorded against a path the tester was not looking at", got)
	}
}

// A refuted path loses its priority. With two paths to the asset and no entry in the finding,
// nobody said which one was tried, so neither pays for it: the tester gets both to choose from.
func TestARefutedFindingIsNotFiledByGuess(t *testing.T) {
	ids := func(paths []PathInfo) (out []string) {
		for _, p := range paths {
			out = append(out, p.ID)
		}
		slices.Sort(out)
		return out
	}
	twoDBs := []PathInfo{
		{ID: "p-pay", From: "edge-alb", Target: "payments-db", TargetID: "db-1", Priority: 60},
		{ID: "p-pay-2", From: "ops-lb", Target: "payments-db", TargetID: "db-1", Priority: 30},
		{ID: "p-ord", From: "edge-alb", Target: "orders-db", TargetID: "db-2", Priority: 40},
	}
	for name, tc := range map[string]struct {
		paths  []PathInfo
		f      Finding
		filed  string   // on this path, or on none
		others []string // the ones it could have meant
	}{
		"two paths to the asset":     {paths(), Finding{Target: "account-admin (effective)"}, "", []string{"p-high", "p-low"}},
		"the entry says which":       {paths(), Finding{Target: "Account-Admin (effective)", From: "edge-alb"}, "p-low", nil},
		"one path to the asset":      {paths(), Finding{Target: "secrets-vault"}, "p-other", nil},
		"no path to the asset":       {paths(), Finding{Target: "ledger"}, "", nil},
		"the asset, by any path":     {paths(), Finding{Target: "account-admin (effective)", Scope: validation.ScopeTarget}, "p-high", nil},
		"an asset, but which":        {twoDBs, Finding{Target: "db", Scope: validation.ScopeTarget}, "", []string{"p-ord", "p-pay"}},
		"the path id, listed or not": {paths(), Finding{PathID: "p-gone", Target: "account-admin"}, "p-gone", nil},
	} {
		tc.f.Outcome = validation.Refuted
		match, others, _, ok := alone(tc.paths, tc.f)
		if match.ID != tc.filed || ok != (tc.filed != "") || !slices.Equal(ids(others), tc.others) {
			t.Errorf("%s: filed on %q (%v), others %v; want %q and %v", name, match.ID, ok, ids(others), tc.filed, tc.others)
		}
	}
	// Two paths join the same two assets. The report has given both ends, so asking for them again
	// helps nobody: it is told what tells the two apart.
	joined := []PathInfo{
		{ID: "p-web", From: "edge-alb", Target: "customers-db", TargetID: "db-1", Names: []string{"edge-alb", "web", "customers-db"}, Priority: 60},
		{ID: "p-admin", From: "edge-alb", Target: "customers-db", TargetID: "db-1", Names: []string{"edge-alb", "admin", "customers-db"}, Priority: 40},
	}
	both := Finding{Target: "customers-db", From: "edge-alb", Outcome: validation.Refuted}
	_, others, why, ok := alone(joined, both)
	if ok || len(others) != 2 || others[0].Through() != "edge-alb → web → customers-db" || strings.Contains(why, "from") || !strings.Contains(why, "give its pathId") {
		t.Errorf("two paths between the same two: filed %v, %q, others %v", ok, why, others)
	}
	// What worked is still filed, and whoever sent it hears that there were others.
	if match, others, _, ok := alone(paths(), Finding{Target: "account-admin", Outcome: validation.Confirmed}); !ok || match.ID != "p-high" || !slices.Equal(ids(others), []string{"p-low"}) {
		t.Errorf("confirmed: filed on %q (%v), others %v; want p-high, and p-low named", match.ID, ok, ids(others))
	}
}

// A BAS tool sends the same report every week. Once a path is refuted, or fixed, the engine lists
// the next one between the same two assets, and the finding matches both. Which one it is about
// depends on what came out of the test, and on what the same source said of each path last.
func TestARepeatedFindingGoesWhereTheLastOneWent(t *testing.T) {
	const confirmed, refuted, partial, asset = validation.Confirmed, validation.Refuted, validation.Partial, validation.ScopeTarget
	path := func(id, over string, priority float64) PathInfo {
		return PathInfo{ID: id, From: "edge-alb", Target: "customers-db", TargetID: "db-1", Names: []string{"edge-alb", over, "customers-db"}, Priority: priority}
	}
	web, admin := path("p-web", "web", 90), path("p-admin", "admin", 40)
	both, behind := []PathInfo{web, admin}, []PathInfo{admin}
	said := func(p PathInfo, o validation.Outcome) validation.Record {
		return validation.Record{PathID: p.ID, Outcome: o, Source: "bas-weekly", PredictedBy: validation.PredictedByEngine, RouteNames: p.Names}
	}
	other := func(r validation.Record) validation.Record { r.Source = "pentest"; return r }
	older := func(r validation.Record) validation.Record { r.PredictedBy, r.RouteNames = "", nil; return r }
	unnamed := func(r validation.Record) validation.Record { r.RouteNames = nil; return r }
	type records = []validation.Record // newest first

	for name, tc := range map[string]struct {
		listed   []PathInfo
		recorded records
		outcome  validation.Outcome
		scope    validation.Scope
		filed    string // on this path, or on none
		why      string
	}{
		"nothing tested":              {both, nil, refuted, "", "", "2 live paths join the two"},
		"not walked before either":    {both, records{said(web, refuted)}, refuted, "", "p-web", "tested before and did not get through either, of the 2 live"},
		"walked before, still listed": {both, records{said(web, confirmed)}, refuted, "", "", "2 live paths join the two"},
		"walked in part before":       {both, records{said(web, partial)}, refuted, "", "", "2 live paths join the two"},
		"walked first, then not":      {both, records{said(web, refuted), said(web, confirmed)}, refuted, "", "p-web", "did not get through either"},
		"neither walked before":       {both, records{said(web, refuted), said(admin, refuted)}, refuted, "", "", "of the 2 paths that match, this source tested 2 before"},
		"another source's test":       {both, records{other(said(web, refuted))}, refuted, "", "", "2 live paths join the two"},
		"by guess, of old":            {both, records{older(said(web, refuted))}, refuted, "", "", "2 live paths join the two"},

		"walked and fixed":              {behind, records{said(web, confirmed)}, refuted, "", "p-web", "not listed any more: if one of the live paths that match (1) was tried, give its pathId"},
		"not walked, and closed since":  {behind, records{said(web, refuted)}, refuted, "", "p-web", "not listed any more"},
		"the next one is refuted too":   {behind, records{said(admin, refuted), said(web, confirmed)}, refuted, "", "", "this source tested 2 before"},
		"the next one was walked too":   {behind, records{said(admin, confirmed), said(web, confirmed)}, refuted, "", "p-web", "not listed any more"},
		"walked, and the only one":      {behind, records{said(admin, confirmed)}, refuted, "", "p-admin", ""},
		"fixed, and nothing behind it":  {nil, records{said(web, confirmed)}, refuted, "", "p-web", "no live path has the names given"},
		"fixed, by another source":      {behind, records{other(said(web, confirmed))}, refuted, "", "p-admin", ""},
		"fixed, and nobody knows which": {behind, records{unnamed(said(web, confirmed))}, refuted, "", "p-admin", ""},
		"the names of the test before":  {behind, records{unnamed(said(web, refuted)), said(web, confirmed)}, refuted, "", "p-web", "not listed any more"},
		"another of the same names":     {[]PathInfo{path("p-web-2", "web", 90)}, records{said(web, confirmed)}, refuted, "", "p-web", "if one of the live paths that match (1) was tried, give its pathId"},
		"another, tested since":         {[]PathInfo{path("p-web-2", "web", 90)}, records{said(path("p-web-2", "web", 0), confirmed), said(web, confirmed)}, refuted, "", "p-web", "not listed any more"},
		"made anew, twice, then fixed":  {behind, records{said(path("p-web-2", "web", 0), refuted), said(web, refuted)}, refuted, "", "p-web-2", "not listed any more"},

		"got through, nothing tested":        {both, nil, confirmed, "", "p-web", "the highest-priority one of the 2 live"},
		"got through, on the other before":   {both, records{said(admin, refuted)}, confirmed, "", "p-admin", "tested before, of the 2 live"},
		"got through, on one of two before":  {both, records{said(web, refuted), said(admin, confirmed)}, confirmed, "", "p-admin", "tested before, of the 2 live"},
		"got through, another of its names":  {[]PathInfo{path("p-web-2", "web", 90)}, records{said(web, confirmed)}, confirmed, "", "p-web-2", ""},
		"in part, nothing tested":            {both, nil, partial, "", "p-web", "the highest-priority one of the 2 live"},
		"in part, on the other before":       {both, records{said(admin, partial)}, partial, "", "p-admin", "tested before, of the 2 live"},
		"in part, and refuted before":        {both, records{said(admin, refuted)}, partial, "", "p-admin", "tested before, of the 2 live"},
		"in part, one was walked before":     {both, records{said(admin, confirmed)}, partial, "", "", "of the 2 live paths that match, this source got to the end of 1, and nothing says which"},
		"in part, both were walked before":   {both, records{said(admin, confirmed), said(web, confirmed)}, partial, "", "", "this source got to the end of 2"},
		"in part, one was, the other so":     {both, records{said(web, confirmed), said(admin, partial)}, partial, "", "p-admin", "tested before, of the 2 live"},
		"in part, the only one was walked":   {behind, records{said(admin, confirmed)}, partial, "", "p-admin", ""},
		"got through, on both before":        {both, records{said(admin, refuted), said(web, refuted)}, confirmed, "", "p-web", "the highest-priority one"},
		"got through, the first is fixed":    {behind, records{said(web, confirmed)}, confirmed, "", "p-admin", ""},
		"got through, and nothing is listed": {nil, records{said(web, confirmed)}, confirmed, "", "p-web", "no live path has the names given"},
		"got through, on which of the two":   {nil, records{said(admin, confirmed), said(web, confirmed)}, confirmed, "", "", "this source tested 2 before"},
		"got through, to that very asset":    {[]PathInfo{{ID: "p-copy", From: "edge-alb", Target: "customers-db-copy", TargetID: "db-2"}}, records{said(web, confirmed)}, confirmed, "", "p-web", "no live path has the names given"},

		// Of an asset nothing was tested by a verdict on one of its paths.
		"the asset, by any path":        {both, records{said(admin, refuted)}, refuted, asset, "p-web", ""},
		"the asset, by what is left":    {behind, records{said(web, confirmed)}, refuted, asset, "p-admin", ""},
		"the asset, with nothing left":  {nil, records{said(admin, confirmed), said(web, confirmed)}, refuted, asset, "p-admin", "no live path has the names given"},
		"reached, with nothing left":    {nil, records{said(web, confirmed)}, confirmed, asset, "p-web", "no live path has the names given"},
		"the asset, by no path at all":  {nil, nil, refuted, asset, "", ""},
		"got through, by no path known": {nil, records{unnamed(said(web, confirmed))}, confirmed, "", "", ""},
	} {
		f := Finding{Target: "customers-db", From: "edge-alb", Outcome: tc.outcome, Scope: tc.scope}
		match, others, why, ok := alone(Candidates(tc.listed, tc.recorded, "bas-weekly"), f)
		if match.ID != tc.filed || ok != (tc.filed != "") || !strings.Contains(why, tc.why) || (tc.why == "") != (why == "") {
			t.Errorf("%s: filed on %q (%v), %q; want %q, %q", name, match.ID, ok, why, tc.filed, tc.why)
		}
		if !ok && why != "" && len(others) != 2 {
			t.Errorf("%s: %d paths to choose from, want both", name, len(others))
		}
	}
	// Two assets that are gone, and which of them is meant: a part of a name says as little of them.
	pay, ord := PathInfo{ID: "p-pay", Names: []string{"edge-alb", "payments-db"}}, PathInfo{ID: "p-ord", Names: []string{"edge-alb", "orders-db"}}
	for _, o := range []validation.Outcome{refuted, confirmed} {
		match, others, why, ok := alone(Candidates(nil, records{said(pay, confirmed), said(ord, confirmed)}, "bas-weekly"), Finding{Target: "db", Outcome: o, Scope: asset})
		if want := map[validation.Outcome]string{refuted: "only a part of the name matches", confirmed: "2 assets match"}[o]; ok || len(others) != 2 || !strings.HasPrefix(why, want) {
			t.Errorf("%s, two assets that are gone: filed on %q (%v), %q", o, match.ID, ok, why)
		}
	}
}

// The route to customers-db is closed, and a tool that has tested nothing yet does not reach it. What
// is left of the estate with that in its name is the replica, which nobody has tried. A part of a name
// says enough of an asset that the same source tested before, and of any where the attack got through.
func TestARefutedFindingNeedsTheWholeName(t *testing.T) {
	const confirmed, refuted, asset = validation.Confirmed, validation.Refuted, validation.ScopeTarget
	replica := PathInfo{ID: "p-rep", From: "edge-two", Target: "customers-db-replica", TargetID: "db-2", Priority: 60}
	second := PathInfo{ID: "p-rep-2", From: "ops-lb", Target: "customers-db-replica", TargetID: "db-2", Priority: 50}
	archive := PathInfo{ID: "p-arc", From: "edge-one", Target: "customers-db-archive", TargetID: "db-3", Priority: 40}
	said := func(p PathInfo, o validation.Outcome, scope validation.Scope) validation.Record {
		return validation.Record{PathID: p.ID, Outcome: o, Scope: scope, Source: "bas", PredictedBy: validation.PredictedByEngine,
			RouteNames: []string{p.From, p.Target}, AssetID: p.TargetID}
	}
	other := func(r validation.Record) validation.Record { r.Source = "pentest"; return r }
	type records = []validation.Record
	const part = "the only one that matches, by a part of the asset's name"
	for name, tc := range map[string]struct {
		listed   []PathInfo
		recorded records
		f        Finding
		filed    string
		why      string
	}{
		"nothing tested":                   {[]PathInfo{replica}, nil, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches"},
		"nor by this source":               {[]PathInfo{replica}, records{other(said(replica, confirmed, ""))}, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches"},
		"the asset alone was tested":       {[]PathInfo{replica}, records{said(replica, confirmed, asset)}, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches"},
		"two that match":                   {[]PathInfo{replica, archive}, nil, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches"},
		"walked before, by its whole name": {[]PathInfo{replica}, records{said(replica, confirmed, "")}, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches, so another asset"},
		"not walked before either":         {[]PathInfo{replica, archive}, records{said(archive, refuted, "")}, Finding{Target: "customers-db", Outcome: refuted}, "", "only a part of the name matches"},
		"tested before, and fixed since":   {nil, records{said(replica, confirmed, "")}, Finding{Target: "customers-db", Outcome: refuted}, "p-rep", "no live path has the names given"},
		"fixed since, with one behind it":  {[]PathInfo{second}, records{said(replica, confirmed, "")}, Finding{Target: "customers-db", Outcome: refuted}, "p-rep", "not listed any more"},
		"a part of the entry":              {[]PathInfo{replica}, nil, Finding{Target: "customers-db-replica", From: "edge", Outcome: refuted}, "", "only a part of the name matches, so another entry"},
		"a part of the entry, tested":      {[]PathInfo{replica}, records{said(replica, confirmed, "")}, Finding{Target: "customers-db-replica", From: "edge", Outcome: refuted}, "", "only a part of the name matches, so another entry"},
		"a part of the entry, and fixed":   {nil, records{said(replica, confirmed, "")}, Finding{Target: "customers-db-replica", From: "edge", Outcome: refuted}, "p-rep", "no live path has the names given"},
		"a part of the entry, it worked":   {[]PathInfo{replica}, nil, Finding{Target: "customers-db-replica", From: "edge", Outcome: confirmed}, "p-rep", ""},
		"the whole name, in any case":      {[]PathInfo{replica}, nil, Finding{Target: "Customers-DB-Replica", Outcome: refuted}, "p-rep", "the only live path that matches: if another one was tried"},
		"it got through":                   {[]PathInfo{replica}, nil, Finding{Target: "customers-db", Outcome: confirmed}, "p-rep", part},
		"it got through in part":           {[]PathInfo{replica}, nil, Finding{Target: "customers-db", Outcome: validation.Partial}, "p-rep", part},
		"asset, nothing tested":            {[]PathInfo{replica}, nil, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "", "only a part of the name matches"},
		"asset, nor by this source":        {[]PathInfo{replica}, records{other(said(replica, confirmed, asset))}, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "", "only a part of the name matches"},
		"asset, one path to it was tested": {[]PathInfo{replica}, records{said(replica, confirmed, "")}, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "", "only a part of the name matches"},
		"asset, tested before":             {[]PathInfo{replica}, records{said(replica, confirmed, asset)}, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "", "only a part of the name matches"},
		"asset, tested, no path left":      {nil, records{said(replica, confirmed, asset)}, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "p-rep", "no live path has the names given"},
		"asset, tested, one path left":     {[]PathInfo{second}, records{said(replica, confirmed, asset)}, Finding{Target: "customers-db", Outcome: refuted, Scope: asset}, "", "only a part of the name matches"},
		"asset, the whole name":            {[]PathInfo{replica}, nil, Finding{Target: "customers-db-replica", Outcome: refuted, Scope: asset}, "p-rep", ""},
		"asset, it was reached":            {[]PathInfo{replica}, nil, Finding{Target: "customers-db", Outcome: confirmed, Scope: asset}, "p-rep", part},
	} {
		match, others, why, ok := alone(Candidates(tc.listed, tc.recorded, "bas"), tc.f)
		if match.ID != tc.filed || ok != (tc.filed != "") || !strings.Contains(why, tc.why) || (tc.why == "") != (why == "") {
			t.Errorf("%s: filed on %q (%v), %q; want %q, %q", name, match.ID, ok, why, tc.filed, tc.why)
		}
		if !ok && len(others) != len(tc.listed) {
			t.Errorf("%s: %d paths to choose from, want %d", name, len(others), len(tc.listed))
		}
	}
}

// The last route to an asset is closed, and the weekly test of the asset names it as ever. It is about
// the asset that the same source tested before, and never about a path: nobody walked that one alone.
func TestAnAssetIsKnownByItsLastTest(t *testing.T) {
	const confirmed, refuted, asset = validation.Confirmed, validation.Refuted, validation.ScopeTarget
	said := func(id, entry, assetID string, scope validation.Scope) validation.Record {
		return validation.Record{PathID: id, Outcome: confirmed, Scope: scope, Source: "bas", PredictedBy: validation.PredictedByEngine,
			RouteNames: []string{entry, "orders-db"}, AssetID: assetID}
	}
	other := func(r validation.Record) validation.Record { r.Source = "pentest"; return r }
	left := []PathInfo{{ID: "p3", From: "edge-three", Target: "orders-db", TargetID: "db-eu", Names: []string{"edge-three", "orders-db"}}}
	type records = []validation.Record // newest first
	for name, tc := range map[string]struct {
		listed   []PathInfo
		recorded records
		scope    validation.Scope
		filed    string
		why      string
	}{
		"tested before":                {nil, records{said("p1", "edge-one", "db-eu", asset)}, asset, "p1", "no live path has the names given"},
		"a path of it was not":         {nil, records{said("p1", "edge-one", "db-eu", asset)}, "", "", ""},
		"by the path of its last test": {nil, records{said("p2", "edge-two", "db-eu", asset), said("p1", "edge-one", "db-eu", asset)}, asset, "p2", "no live path has the names given"},
		"by another source":            {nil, records{other(said("p1", "edge-one", "db-eu", asset))}, asset, "", ""},
		"a path is listed":             {left, records{said("p1", "edge-one", "db-eu", asset)}, asset, "p3", ""},
		"two that have one name":       {nil, records{said("p2", "edge-us", "db-us", asset), said("p1", "edge-eu", "db-eu", asset)}, asset, "", "2 assets match"},
		"two, by tests of their paths": {nil, records{said("p2", "edge-us", "db-us", ""), said("p1", "edge-eu", "db-eu", "")}, asset, "", "2 assets match"},
		// A path that was closed before its test came in has names, and no asset.
		"known by its name on one of two": {nil, records{said("p2", "edge-two", "", ""), said("p1", "edge-one", "db-eu", asset)}, asset, "p1", "no live path has the names given"},
		"and its id is its name":          {nil, records{said("p2", "edge-two", "", ""), said("p1", "edge-one", "orders-db", asset)}, asset, "p1", "no live path has the names given"},
	} {
		match, _, why, ok := alone(Candidates(tc.listed, tc.recorded, "bas"), Finding{Target: "orders-db", Outcome: refuted, Scope: tc.scope})
		if match.ID != tc.filed || ok != (tc.filed != "") || !strings.Contains(why, tc.why) || (tc.why == "") != (why == "") {
			t.Errorf("%s: filed on %q (%v), %q; want %q, %q", name, match.ID, ok, why, tc.filed, tc.why)
		}
	}
	// The name of one asset can be the id of another. They are two all the same.
	two := []PathInfo{
		{ID: "p1", Target: "orders-db", OnAsset: confirmed, Gone: true},
		{ID: "p2", Target: "orders-db-replica", TargetID: "orders-db", OnAsset: confirmed, Gone: true},
	}
	if match, others, why, ok := alone(two, Finding{Target: "orders", Outcome: refuted, Scope: asset}); ok || len(others) != 2 {
		t.Errorf("a name that is an id: filed on %q (%v), %q, with %d to choose from; want 2", match.ID, ok, why, len(others))
	}
}

// One report has two attempts on an asset: one that got through, one that did not. The path that works
// keeps its priority, in whatever order the two come. A finding that says by its entry or its id which
// path did not work is filed there, and then the one that got through is about another.
func TestAReportIsJudgedAsAWhole(t *testing.T) {
	const confirmed, refuted, partial, asset = validation.Confirmed, validation.Refuted, validation.Partial, validation.ScopeTarget
	path := func(id, from string, priority float64) PathInfo {
		return PathInfo{ID: id, From: from, Target: "customers-db", TargetID: "db-1", Priority: priority}
	}
	p1, p2 := path("p1", "edge-one", 90), path("p2", "edge-two", 40)
	fixed := path("p0", "edge-old", 0)
	fixed.Gone, fixed.Last = true, confirmed
	failed := p1
	failed.Last = refuted
	replica := PathInfo{ID: "p3", From: "edge-one", Target: "customers-db-replica", TargetID: "customers-db-replica", Priority: 95}
	replicaToo := replica
	replicaToo.ID, replicaToo.From = "p4", "edge-two"
	twin := PathInfo{ID: "p5", From: "edge-one", Target: "customers-db", TargetID: "db-2", Priority: 30} // of another region
	assetFailed, twinFailed, closed := p1, twin, fixed
	assetFailed.OnAsset = refuted
	twinFailed.OnAsset, twinFailed.Last = refuted, partial
	inPart := p2
	inPart.Last = partial
	closed.OnAsset, closed.Last = refuted, "" // known by a test of its asset alone
	db := func(o validation.Outcome, scope validation.Scope, from string) Finding {
		return Finding{Target: "customers-db", From: from, Outcome: o, Scope: scope}
	}
	byID := func(id string, o validation.Outcome) Finding { return Finding{PathID: id, Outcome: o} }
	called := func(name string, o validation.Outcome, scope validation.Scope) Finding {
		return Finding{Target: name, Outcome: o, Scope: scope}
	}
	const works, reached = "another finding of this report got through, and is filed on the path that matches (edge-", "another finding of this report reached customers-db"
	const but = "that match, without those that other findings of this report are about"
	const only = "the only live path that matches: if another one was tried"
	for name, tc := range map[string]struct {
		paths  []PathInfo
		report []Finding
		filed  []string // the path of each finding, or none
		why    []string
	}{
		"one path":                       {[]PathInfo{p1}, []Finding{db(confirmed, "", ""), db(refuted, "", "")}, []string{"p1", ""}, []string{"", works}},
		"one path, got through in part":  {[]PathInfo{p1}, []Finding{db(partial, "", ""), db(refuted, "", "")}, []string{"p1", ""}, []string{"", works}},
		"one path, given by its id":      {[]PathInfo{p1}, []Finding{db(confirmed, "", ""), byID("p1", refuted)}, []string{"", "p1"}, []string{"gives the pathId of what matches (edge-one → customers-db), and says otherwise", ""}},
		"both by its id":                 {[]PathInfo{p1}, []Finding{byID("p1", refuted), byID("p1", confirmed), byID("p1", partial)}, []string{"", "p1", ""}, []string{"gives the same pathId and got further", "", "gives the same pathId and got further"}},
		"one path, got through by id":    {[]PathInfo{p1}, []Finding{byID("p1", confirmed), db(refuted, "", "")}, []string{"p1", ""}, []string{"", works}},
		"both by the same entry":         {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", "edge-one"), db(refuted, "", "edge-one")}, []string{"p1", ""}, []string{"", works}},
		"each by its entry":              {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", "edge-one"), db(refuted, "", "edge-two")}, []string{"p1", "p2"}, []string{"", ""}},
		"two paths, and nothing says":    {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "")}, []string{"p1", ""}, []string{"the highest-priority one of the 2", "2 live paths match"}},
		"the entry that did not work":    {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "edge-one")}, []string{"p2", "p1"}, []string{but, ""}},
		"the id that did not work":       {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), byID("p1", refuted)}, []string{"p2", "p1"}, []string{but, ""}},
		"the one that failed before":     {[]PathInfo{failed, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "")}, []string{"p2", "p1"}, []string{but, "did not get through either"}},
		"neither entry, and got through": {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "edge-one"), db(refuted, "", "edge-two")}, []string{"p1", "", "p2"}, []string{"the highest-priority one", works, ""}},
		"one entry works, one does not":  {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "edge-one"), db(refuted, "", "edge-two"), db(confirmed, "", "edge-two")}, []string{"p2", "p1", "", "p2"}, []string{but, "", works, ""}},
		"one path was fixed":             {[]PathInfo{p1, fixed}, []Finding{db(confirmed, "", ""), db(refuted, "", "")}, []string{"p1", "p0"}, []string{"", "not listed any more"}},
		"nothing is listed":              {[]PathInfo{fixed}, []Finding{db(confirmed, "", ""), db(refuted, "", "")}, []string{"p0", ""}, []string{"no live path has the names given", works}},

		"the asset, by the only path":          {[]PathInfo{p1}, []Finding{db(confirmed, asset, ""), db(refuted, "", "")}, []string{"p1", ""}, []string{"", reached + ", and only one live path leads there (edge-one → customers-db)"}},
		"the asset, not by its only entry":     {[]PathInfo{p1}, []Finding{db(partial, asset, ""), db(refuted, "", "edge-one")}, []string{"p1", ""}, []string{"", reached + ", and only one live path leads there"}},
		"the asset, by no path that is listed": {[]PathInfo{fixed}, []Finding{db(confirmed, asset, ""), db(refuted, "", "")}, []string{"p0", "p0"}, []string{"no live path has the names given", "no live path has the names given"}},
		"the asset, not by this path":          {[]PathInfo{p1, p2}, []Finding{db(confirmed, asset, ""), db(refuted, "", "edge-one")}, []string{"p1", "p1"}, []string{"", ""}},
		"the asset, reached and not":           {[]PathInfo{p1, p2}, []Finding{db(confirmed, asset, ""), db(refuted, asset, "")}, []string{"p1", ""}, []string{"", reached}},
		"an entry by a part of its name":       {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "one")}, []string{"p2", ""}, []string{but, "only a part of the name matches, so another entry"}},
		"a part of the name of either":         {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(refuted, "", "edge")}, []string{"p1", ""}, []string{"the highest-priority one of the 2", "only a part of the name matches"}},
		"a path works, the asset is safe":      {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", "edge-two"), db(refuted, asset, "")}, []string{"p2", ""}, []string{"", reached}},
		"part of the way, and no further":      {[]PathInfo{p1, p2}, []Finding{db(partial, "", "edge-two"), db(refuted, asset, "")}, []string{"p2", "p1"}, []string{"", ""}},

		"one of two by a part of its name, a path of the other failed":      {[]PathInfo{p1, replica}, []Finding{called("customers", confirmed, ""), called("customers-db-replica", refuted, "")}, []string{"p1", "p3"}, []string{but, only}},
		"one of two by a part of its name, the other is safe":               {[]PathInfo{p1, replica}, []Finding{called("customers", confirmed, ""), called("customers-db-replica", refuted, asset)}, []string{"p1", "p3"}, []string{but, ""}},
		"one of two by a part of its name, the other is safe by any path":   {[]PathInfo{p1, replica, replicaToo}, []Finding{called("customers", confirmed, ""), called("customers-db-replica", refuted, asset)}, []string{"p1", "p3"}, []string{"of the 3 live paths that match, without those", ""}},
		"one of two assets by a part of its name, a path of one failed":     {[]PathInfo{p1, replica}, []Finding{called("customers", confirmed, asset), called("customers-db-replica", refuted, "")}, []string{"p1", "p3"}, []string{but, only}},
		"one of two assets by a part of its name, the other is safe":        {[]PathInfo{p1, replica}, []Finding{called("customers", confirmed, asset), called("customers-db-replica", refuted, asset)}, []string{"p1", "p3"}, []string{but, ""}},
		"part of the way to one, and out of reach, so another was reached":  {[]PathInfo{p1, replica}, []Finding{called("customers", confirmed, ""), called("customers-db-replica", partial, ""), called("customers-db-replica", refuted, asset)}, []string{"p1", "p3", "p3"}, []string{but, "", ""}},
		"by neither of the two paths that are listed, the asset is reached": {[]PathInfo{p1, p2}, []Finding{db(confirmed, asset, ""), db(refuted, "", "edge-one"), db(refuted, "", "edge-two")}, []string{"p1", "p1", "p2"}, []string{"", "", ""}},

		"by one id, and nothing says":               {[]PathInfo{p1, p2}, []Finding{byID("p1", refuted), byID("p1", confirmed), db(confirmed, "", "")}, []string{"", "p1", "p1"}, []string{"gives the same pathId and got further", "", "the highest-priority one of the 2"}},
		"by one entry, and nothing says":            {[]PathInfo{p1, p2}, []Finding{db(refuted, "", "edge-one"), db(confirmed, "", "edge-one"), db(confirmed, "", "")}, []string{"", "p1", "p1"}, []string{works, "", "the highest-priority one of the 2"}},
		"the asset, by a path given by its id":      {[]PathInfo{p1}, []Finding{db(confirmed, asset, ""), byID("p1", refuted)}, []string{"p1", "p1"}, []string{"", ""}},
		"the asset of two that failed before":       {[]PathInfo{assetFailed, twin}, []Finding{db(confirmed, asset, ""), db(refuted, asset, "")}, []string{"p5", "p1"}, []string{but, "did not get through either"}},
		"the asset of two that failed, and a path":  {[]PathInfo{assetFailed, twin}, []Finding{db(refuted, asset, ""), db(confirmed, "", "")}, []string{"p1", "p5"}, []string{"did not get through either", but}},
		"the asset that may have failed":            {[]PathInfo{p1, p2, twin}, []Finding{db(confirmed, asset, ""), db(refuted, asset, "two")}, []string{"p5", ""}, []string{but, "only a part of the name matches, so another entry"}},
		"that asset, and a path to it in part":      {[]PathInfo{p1, twinFailed}, []Finding{db(refuted, asset, ""), db(partial, "", "")}, []string{"p5", "p5"}, []string{"did not get through either", "the one that this source tested before, of the 2 live"}},
		"of two assets, one by a path that is gone": {[]PathInfo{p1, fixed, twin}, []Finding{byID("p1", refuted), db(confirmed, asset, "")}, []string{"p1", "p5"}, []string{"", but}},
		"a path that is gone, given by its id":      {[]PathInfo{replica, closed}, []Finding{db(confirmed, "", ""), byID("p0", partial)}, []string{"", "p0"}, []string{"gives the pathId of what matches (edge-old", ""}},

		"by its entry, and nothing says":       {[]PathInfo{p1, p2}, []Finding{db(refuted, "", "edge-two"), db(refuted, "", "")}, []string{"p2", ""}, []string{"", "2 live paths match"}},
		"by its entry, and what failed before": {[]PathInfo{failed, p2}, []Finding{db(refuted, "", "edge-two"), db(refuted, "", "")}, []string{"p2", "p1"}, []string{"", "did not get through either"}},
		"neither works, and part of the way":   {[]PathInfo{p1, p2}, []Finding{db(refuted, "", "edge-one"), db(refuted, "", "edge-two"), db(partial, "", "")}, []string{"p1", "p2", ""}, []string{"", "", "say otherwise of each of the 2 live paths"}},

		"to the end, and part of the way":            {[]PathInfo{p1}, []Finding{db(confirmed, "", ""), db(partial, "", "")}, []string{"p1", ""}, []string{"", works}},
		"part of the way, given by its id":           {[]PathInfo{p1}, []Finding{db(confirmed, "", ""), byID("p1", partial)}, []string{"", "p1"}, []string{"and says otherwise", ""}},
		"to the end by one, and in part":             {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", "edge-one"), db(partial, "", "")}, []string{"p1", ""}, []string{"", "this source got to the end of 1, and nothing says which"}},
		"in part by one, and to the end":             {[]PathInfo{p1, p2}, []Finding{db(partial, "", "edge-one"), db(confirmed, "", "")}, []string{"p1", "p2"}, []string{"", but}},
		"to the end and in part, and nothing says":   {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", ""), db(partial, "", "")}, []string{"p1", ""}, []string{"the highest-priority one of the 2", "got to the end of 1"}},
		"to the end by both, and in part":            {[]PathInfo{p1, p2}, []Finding{db(confirmed, "", "edge-one"), db(confirmed, "", "edge-two"), db(partial, "", "")}, []string{"p1", "p2", ""}, []string{"", "", "got to the end of 2"}},
		"not by one, in part by the other":           {[]PathInfo{p1, p2}, []Finding{db(refuted, "", "edge-one"), db(partial, "", "edge-two"), db(confirmed, "", "")}, []string{"p1", "", "p2"}, []string{"", works, but}},
		"the asset to the end, and in part":          {[]PathInfo{p1, p2}, []Finding{db(confirmed, asset, ""), db(partial, asset, "")}, []string{"p1", ""}, []string{"", reached}},
		"the asset to the end, a path of it in part": {[]PathInfo{p1}, []Finding{db(confirmed, asset, ""), db(partial, "", "")}, []string{"p1", "p1"}, []string{"", ""}},

		"in part, and the asset not reached":         {[]PathInfo{p1, p2}, []Finding{db(partial, "", ""), db(refuted, asset, "")}, []string{"p1", "p1"}, []string{"the highest-priority one of the 2 live paths that match", ""}},
		"in part as before, and it was not reached":  {[]PathInfo{p1, inPart}, []Finding{db(partial, "", ""), db(refuted, asset, "")}, []string{"p2", "p1"}, []string{"tested before, of the 2 live paths that match", ""}},
		"in part, neither works, it was not reached": {[]PathInfo{p1, p2}, []Finding{db(partial, "", ""), db(refuted, "", "edge-one"), db(refuted, "", "edge-two"), db(refuted, asset, "")}, []string{"", "p1", "p2", "p1"}, []string{"say otherwise of each of the 2 live paths", "", "", ""}},
		"to the end by its id, and in part":          {[]PathInfo{p1, p2}, []Finding{byID("p1", confirmed), db(partial, "", "")}, []string{"p1", ""}, []string{"", "this source got to the end of 1, and nothing says which"}},
		"to the end by its id, in part as before":    {[]PathInfo{p1, inPart}, []Finding{byID("p1", confirmed), db(partial, "", "")}, []string{"p1", "p2"}, []string{"", "tested before, of the 2 live"}},

		"two assets, by paths that nobody knows":  {nil, []Finding{{PathID: "x1", Outcome: confirmed, Scope: asset}, {PathID: "x2", Outcome: refuted, Scope: asset}, {PathID: "x3", Outcome: partial, Scope: asset}}, []string{"x1", "x2", "x3"}, []string{"", "", ""}},
		"one asset, by the ids of its two paths":  {[]PathInfo{p1, p2}, []Finding{{PathID: "p1", Outcome: confirmed, Scope: asset}, {PathID: "p2", Outcome: refuted, Scope: asset}}, []string{"p1", ""}, []string{"", "is about the same asset and got further"}},
		"an outcome that nobody knows, by its id": {[]PathInfo{p1}, []Finding{byID("p1", "walked"), byID("x1", ""), db(refuted, "", "")}, []string{"p1", "x1", "p1"}, []string{"", "", only}},

		"an outcome that nobody knows":    {[]PathInfo{p1}, []Finding{db("walked", "", ""), db(refuted, "", "")}, []string{"p1", "p1"}, []string{"", only}},
		"a route that the engine has not": {[]PathInfo{p1}, []Finding{db(validation.Missed, "", ""), db(refuted, "", "")}, []string{"", "p1"}, []string{"", only}},
	} {
		order := make([]int, len(tc.report))
		for i := range order {
			order[i] = i
		}
		for turn := range 2 * len(order) { // each finding is the first once, forwards and backwards
			report := make([]Finding, len(order))
			for at, i := range order {
				report[at] = tc.report[i]
			}
			for at, to := range Resolve(tc.paths, report) {
				i := order[at]
				if to.Path.ID != tc.filed[i] || to.OK != (tc.filed[i] != "") || !strings.Contains(to.Why, tc.why[i]) || (tc.why[i] == "") != (to.Why == "") {
					t.Errorf("%s, in the order %v: finding %d goes to %q (%v), %q; want %q, %q", name, order, i, to.Path.ID, to.OK, to.Why, tc.filed[i], tc.why[i])
				}
			}
			if order = append(order[1:], order[0]); turn == len(order)-1 {
				slices.Reverse(order)
			}
		}
	}
}

// Whatever paths there are, whatever was tested before and whatever the report says: its order does not
// matter, sent again it changes nothing, and what takes something away from a path is on the right one.
// Of 600,000 more seeds one changes something: a report that says of two assets of one name that each was
// reached, and that it was not.
func TestTheRulesHoldForAnyReport(t *testing.T) {
	const confirmed, refuted, partial, asset = validation.Confirmed, validation.Refuted, validation.Partial, validation.ScopeTarget
	var every []PathInfo // two of the assets have one name, and the name of a third has it in it
	for _, from := range []string{"lb", "lb-two", "vpn"} {
		for _, over := range []string{"web", "api"} {
			for _, to := range [][2]string{{"db", "db-1"}, {"db", "db-2"}, {"db-copy", "db-3"}} {
				every = append(every, PathInfo{ID: from + "/" + over + "/" + to[1], From: from, Target: to[0], TargetID: to[1], Names: []string{from, over, to[0]}})
			}
		}
	}
	type records = []validation.Record // newest first
	const seeds = 4000
	for seed := range uint64(seeds) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		pick := func(of ...string) string { return of[rnd.IntN(len(of))] }
		outcome := func() validation.Outcome { return []validation.Outcome{confirmed, refuted, partial}[rnd.IntN(3)] }
		scope := func() validation.Scope { return []validation.Scope{"", "", "", asset}[rnd.IntN(4)] }
		said := func(p PathInfo, o validation.Outcome, s validation.Scope) validation.Record {
			return validation.Record{PathID: p.ID, Outcome: o, Scope: s, Source: "bas", PredictedBy: validation.PredictedByEngine, RouteNames: p.Names, AssetID: p.TargetID}
		}
		of := rnd.IntN(len(every)) // some reports have many paths to choose from, and some have few
		var listed []PathInfo
		for _, p := range every {
			if rnd.IntN(len(every)) <= of {
				p.Priority = float64(rnd.IntN(4))
				listed = append(listed, p)
			}
		}
		var before records
		for range rnd.IntN(6) {
			before = append(before, said(every[rnd.IntN(len(every))], outcome(), scope()))
			if rnd.IntN(4) == 0 { // with a machine on the way that was made anew since
				before[len(before)-1].PathID += "-old"
			}
		}
		paths := Candidates(listed, before, "bas")
		report := make([]Finding, 1+rnd.IntN(5))
		for i := range report {
			report[i] = Finding{Target: pick("db", "db", "db-copy", "d", "copy"), From: pick("", "", "", "lb", "lb-two", "vpn", "l"), Outcome: outcome(), Scope: scope()}
			if len(paths) > 0 && rnd.IntN(8) == 0 {
				report[i].PathID = paths[rnd.IntN(len(paths))].ID
			}
		}
		filed := Resolve(paths, report)
		show := func() string {
			var b strings.Builder
			for _, p := range paths {
				fmt.Fprintf(&b, "\n  %-14s priority %v, last %q, asset %q, gone %v", p.ID, p.Priority, p.Last, p.OnAsset, p.Gone)
			}
			for i, f := range report {
				fmt.Fprintf(&b, "\n  finding %d: %+v goes to %q: %s", i, f, filed[i].Path.ID, filed[i].Why)
			}
			return b.String()
		}

		order := rnd.Perm(len(report))
		mixed := make([]Finding, len(report))
		for at, i := range order {
			mixed[at] = report[i]
		}
		for at, to := range Resolve(paths, mixed) {
			if i := order[at]; to.Path.ID != filed[i].Path.ID || to.OK != filed[i].OK || to.Why != filed[i].Why {
				t.Fatalf("seed %d, in the order %v finding %d goes to %q, %q:%s", seed, order, i, to.Path.ID, to.Why, show())
			}
		}

		on := func(i int) string { // what the verdict is about
			if report[i].Scope == asset {
				return "to " + filed[i].Path.TargetID
			}
			return filed[i].Path.ID
		}
		state := func(all records) []string { // of what is listed
			var now []string
			for _, p := range Candidates(listed, all, "bas")[:len(listed)] {
				now = append(now, fmt.Sprintf("%s %q, asset %q", p.ID, p.Last, p.OnAsset))
			}
			return now
		}
		sure := func(i int) bool { // no other listed path, or asset, matches the names that finding i gives
			f, p := report[i], filed[i].Path
			return f.PathID != "" || !slices.ContainsFunc(paths, func(o PathInfo) bool {
				return !o.Gone && o.ID != p.ID && (f.Scope != asset || o.TargetID != p.TargetID) && strings.Contains(o.Target, f.Target) && strings.Contains(o.From, f.From) &&
					(p.Target != f.Target || o.Target == f.Target) && (p.From != f.From || o.From == f.From)
			})
		}
		after := slices.Clone(before)
		for i, f := range report {
			if !filed[i].OK {
				continue
			}
			p := filed[i].Path
			after = slices.Insert(after, 0, said(p, f.Outcome, f.Scope))
			if f.PathID != "" {
				continue
			}
			last, said := p.Last, false // said: another finding says the same for sure
			if f.Scope == asset {
				last = p.OnAsset
			}
			for j, g := range report {
				if j == i || !filed[j].OK || on(i) != on(j) {
					continue
				}
				said = said || (g.Outcome == f.Outcome && sure(j))
				if (f.Outcome == refuted && g.Outcome != refuted) || (f.Outcome == partial && g.Outcome == confirmed) {
					t.Fatalf("seed %d, finding %d takes away what finding %d got to:%s", seed, i, j, show())
				}
			}
			switch {
			case p.Gone:
			case f.Outcome == refuted && (p.Target != f.Target || (f.From != "" && p.From != f.From)):
				t.Fatalf("seed %d, finding %d refutes a path of another name:%s", seed, i, show())
			case !sure(i) && !said && ((f.Outcome == refuted && last != refuted) || (f.Outcome == partial && last == confirmed)):
				t.Fatalf("seed %d, finding %d takes something away by guess:%s", seed, i, show())
			}
		}
		first := show()
		for i := range listed {
			listed[i].Priority = float64(rnd.IntN(4))
		}
		paths = Candidates(listed, after, "bas")
		filed = Resolve(paths, report)
		again := slices.Clone(after)
		for i, f := range report {
			if filed[i].OK {
				again = slices.Insert(again, 0, said(filed[i].Path, f.Outcome, f.Scope))
			}
		}
		if was, now := state(after), state(again); !slices.Equal(was, now) {
			t.Fatalf("seed %d, the report sent again: %v, then %v:%s\nand again:%s", seed, was, now, first, show())
		}
	}
}

// A path that is gone is named to whoever sent its id, as a listed one is.
func TestAPathThatIsGoneHasItsNames(t *testing.T) {
	was := validation.Record{PathID: "p-web", Outcome: validation.Confirmed, Source: "bas", RouteNames: []string{"edge-alb", "web", "customers-db"}}
	match, _, why, ok := alone(Candidates(paths(), []validation.Record{was}, "bas"), Finding{PathID: "p-web", Outcome: validation.Refuted})
	if !ok || !match.Gone || match.Route() != "edge-alb → customers-db" || match.Through() != "edge-alb → web → customers-db" || why != "" {
		t.Errorf("%+v (%v), %q", match, ok, why)
	}
}

// A machine on a route is replaced, under its old name, and so the route has another id. What was tested is
// this route. One with the same names that leads to another asset, of another region, is not.
func TestARouteWithANewMachineIsTheSame(t *testing.T) {
	const confirmed, refuted = validation.Confirmed, validation.Refuted
	route := func(id, asset, entry string, priority float64) PathInfo {
		return PathInfo{ID: id, From: entry, Target: "orders-db", TargetID: asset, Names: []string{entry, "web", "orders-db"}, Priority: priority}
	}
	said := func(p PathInfo, o validation.Outcome) validation.Record {
		return validation.Record{PathID: p.ID, Outcome: o, Source: "bas", PredictedBy: validation.PredictedByEngine, RouteNames: p.Names, AssetID: p.TargetID}
	}
	was, now, twin, other := route("p-1", "db-eu", "edge-alb", 0), route("p-2", "db-eu", "edge-alb", 40), route("p-3", "db-us", "edge-alb", 40), route("p-4", "db-eu", "vpn-gw", 60)
	unknown := said(was, confirmed) // by an earlier release, which kept no asset
	unknown.AssetID = ""
	for name, tc := range map[string]struct {
		listed   []PathInfo
		recorded []validation.Record // newest first
		outcome  validation.Outcome
		filed    string
		why      string
	}{
		"it got through again":             {[]PathInfo{other, now}, []validation.Record{said(was, confirmed)}, confirmed, "p-2", "tested before, of the 2 live paths"},
		"it failed again":                  {[]PathInfo{other, now}, []validation.Record{said(was, refuted)}, refuted, "p-2", "did not get through either"},
		"it got through, and now it fails": {[]PathInfo{other, now}, []validation.Record{said(was, confirmed)}, refuted, "", "2 live paths match"},
		"the latest test counts":           {[]PathInfo{other, now}, []validation.Record{said(was, refuted), said(now, confirmed)}, refuted, "p-2", "did not get through either"},
		"to another asset":                 {[]PathInfo{twin}, []validation.Record{said(was, confirmed)}, refuted, "p-1", "not listed any more"},
		"nobody knows to which asset":      {[]PathInfo{now}, []validation.Record{unknown}, refuted, "p-1", "not listed any more"},
	} {
		match, _, why, ok := alone(Candidates(tc.listed, tc.recorded, "bas"), Finding{Target: "orders-db", Outcome: tc.outcome})
		if match.ID != tc.filed || ok != (tc.filed != "") || !strings.Contains(why, tc.why) {
			t.Errorf("%s: filed on %q (%v), %q; want %q, %q", name, match.ID, ok, why, tc.filed, tc.why)
		}
	}
}

// An asset that is open to anyone is a path of one node: its entry is the asset.
func TestAPathOfOneNodeHasOneName(t *testing.T) {
	open := PathInfo{ID: "p1", From: "customer-exports", Target: "customer-exports", Names: []string{"customer-exports"}}
	if open.Route() != "customer-exports" || open.Through() != "customer-exports" {
		t.Errorf("route %q, through %q", open.Route(), open.Through())
	}
}

// Where one asset has exactly the name given, that is the one the tester means, and not
// another whose longer name contains it, however urgent. The same holds for the entry. An exact
// name never costs a match: the entry can say that the longer one is meant.
func TestAnExactNameWinsOverPartOfAName(t *testing.T) {
	estate := []PathInfo{
		{ID: "p-effective", From: "metrics-lb", Target: "cluster-admin (effective)", TargetID: "c-1", Priority: 85},
		{ID: "p-exact", From: "ops-lb", Target: "cluster-admin", TargetID: "c-2", Priority: 40},
		{ID: "p-canary", From: "ops-lb-canary", Target: "cluster-admin", TargetID: "c-2", Priority: 50},
	}
	for _, tc := range []struct{ target, from, want string }{
		{"cluster-admin", "ops-lb", "p-exact"},
		{"Cluster-Admin", "OPS-LB", "p-exact"},
		{"cluster-admin", "canary", "p-canary"},
		{"cluster-admin", "", "p-canary"},
		{"cluster-admin", "metrics-lb", "p-effective"},
	} {
		if got, ok := confirmed(estate, "", tc.target, tc.from); !ok || got != tc.want {
			t.Errorf("target %q from %q: filed on %q (%v), want %q", tc.target, tc.from, got, ok, tc.want)
		}
	}
}

// The text of a missed route is what tells two of them apart, so a report that names only the
// ends of the route gets one from these.
func TestAMissedRouteIsNamedByItsEnds(t *testing.T) {
	for _, tc := range []struct{ route, from, target, want string }{
		{"s3-public -> export", "lb", "db", "s3-public -> export"},
		{"", "lb", "db", "lb → db"},
		{"", "", "db", "db"},
		{"", "lb", "", "lb"},
		{"", "", "", ""},
	} {
		if got := MissedRoute(tc.route, tc.from, tc.target); got != tc.want {
			t.Errorf("MissedRoute(%q, %q, %q) = %q, want %q", tc.route, tc.from, tc.target, got, tc.want)
		}
	}
}

// The entry point narrows the match, so a tester who reached admin from one door is not
// credited against the path through another.
func TestEntryPointNarrowsTheMatch(t *testing.T) {
	got, ok := confirmed(paths(), "", "account-admin", "edge-alb")
	if !ok || got != "p-low" {
		t.Fatalf("got (%q,%v), want the lower-priority path that actually starts at edge-alb", got, ok)
	}
	if _, ok := confirmed(paths(), "", "account-admin", "nonexistent-door"); ok {
		t.Error("matched despite an entry point no path has")
	}
}

// Reporting "no match" is the point of the boolean: recording a verdict against an
// arbitrary path would grade the engine on something nobody tested, and the error would
// be invisible in the calibration numbers afterwards.
func TestNoMatchIsReportedRatherThanGuessed(t *testing.T) {
	for name, tc := range map[string]struct{ target, from string }{
		"unknown target": {"nothing-like-this", ""},
		"empty target":   {"", ""},
		"wrong entry":    {"account-admin", "not-a-door"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := confirmed(paths(), "", tc.target, tc.from); ok {
				t.Errorf("resolved to %q instead of reporting no match", got)
			}
		})
	}
	if _, ok := confirmed(nil, "", "account-admin", ""); ok {
		t.Error("matched against an empty path set")
	}
}

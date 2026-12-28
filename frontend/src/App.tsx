import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { fetchDashboard, fetchGraph, fetchHistory, fetchStatus, statusFingerprint, type Dashboard, type GraphData, type History } from "./api/client";
import { BottomBar, TopBar, type View } from "./components/Navigation";
import ExportMenu from "./components/ExportMenu";
import AttackPathList from "./components/AttackPathList";
import { routeLabel } from "./components/routeChannels";
import TodayView from "./components/TodayView";
import AccuracyView from "./components/AccuracyView";
import AttackPathDetail from "./components/AttackPathDetail";
// Code-split: GraphCanvas pulls in Cytoscape (the heaviest dependency), so it loads
// lazily only when the Graph view is opened - keeping the initial bundle small.
const GraphCanvas = lazy(() => import("./components/GraphCanvas"));
import SearchView from "./components/SearchView";
import AssistantView from "./components/AssistantView";
import IntroBanner from "./components/IntroBanner";
import { useIntroDismissed } from "./components/useIntroDismissed";
import EmptyState from "./components/EmptyState";
import Button from "./components/ui/Button";
import DashboardSkeleton from "./components/DashboardSkeleton";
import EngineVersion from "./components/EngineVersion";
import CommitVerdictView from "./components/CommitVerdictView";
import ShortcutsDialog from "./components/ShortcutsDialog";
import ThemeToggle from "./components/ThemeToggle";
import { InfoIcon } from "./components/icons";
import { hasRuntimeToken, signOut, trouble } from "./api/client";
import { hashFor, parseHash, type CommitRef } from "./routeHash";
import { plainKey } from "./keyboard";

const POLL_MS = 5000;

const VIEW_META: Record<View, { title: string; subtitle: string }> = {
  today: {
    title: "Today",
    subtitle: "What is exploitable right now, and the fewest changes that fix it.",
  },
  paths: {
    title: "Attack paths",
    subtitle: "Ranked end-to-end routes from internet exposure to sensitive assets.",
  },
  accuracy: {
    title: "Accuracy",
    subtitle: "Whether the engine's probabilities match what actually happened.",
  },
  assistant: {
    title: "AI assistant",
    subtitle: "Ask about your attack surface and brief the board - grounded in the live graph (Claude).",
  },
  verdict: {
    title: "Commit verdict",
    subtitle: "What the merge gate says about one commit, and the routes it is answerable for.",
  },
};

export default function App() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Deep-linkable: #paths, #accuracy, … open the app on that section, and #paths/<id> on one
  // route (see routeHash.ts).
  const [view, setViewState] = useState<View>(() => parseHash(window.location.hash).view);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(() => parseHash(window.location.hash).pathId);
  // The route a cold-loaded link named, until the first data arrives - see revealDetail.
  const linkedOnLoad = useRef(parseHash(window.location.hash).pathId);
  // The commit the verdict page shows: #verdict/<owner>/<repo>/<sha>, a pull request
  // check's link. null on that page is the form for asking about one by hand.
  const [commit, setCommit] = useState<CommitRef | null>(() => parseHash(window.location.hash).commit ?? null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  // "" = whole environment; otherwise scope paths + graph to one application.
  const [app, setApp] = useState<string>("");
  const [analyzedAt, setAnalyzedAt] = useState<string | null>(null);
  const [pruned, setPruned] = useState<{ nodes: number; edges: number } | null>(null);
  const [history, setHistory] = useState<History | null>(null);
  // Search is a palette, not a page; the graph is a lens on the selected path,
  // not a destination you navigate away to.
  const [searchOpen, setSearchOpen] = useState(false);
  const [graphOpen, setGraphOpen] = useState(false);
  // The fetched graph is stored WITH the scope and the route it was fetched for, and both
  // are checked on read (graphKey, below). Keeping them apart and clearing the data from an
  // effect on `app` left a window - one render between the scope changing and the effect
  // running - in which the canvas drew the previous application's graph under the new
  // application's label. Deriving closes that window by construction: data for another
  // scope or route simply is not this one's data.
  const [graphFetch, setGraphFetch] = useState<{ key: string; data: GraphData } | null>(null);
  // A fetch that failed, and why: said where the graph would be. The banner is about the
  // dashboard's own data, and goes at the next poll that answers.
  const [graphFailed, setGraphFailed] = useState<{ key: string; why: string } | null>(null);
  // Triage: hide suppressed paths by default; bump reloadKey to refetch after a
  // suppress / un-suppress so the board reflects the decision immediately.
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const reload = () => setReloadKey((k) => k + 1);
  const intro = useIntroDismissed();

  const setView = (v: View) => {
    setViewState(v);
    window.location.hash = hashFor(v, selectedPathId);
  };

  // Choosing a route rewrites the link in place rather than pushing a history entry:
  // clicking down a list of twenty routes must not take twenty presses of back to leave.
  // Moving between views still pushes, through setView.
  const selectPath = (id: string | null) => {
    setSelectedPathId(id);
    if (view === "paths") window.history.replaceState(null, "", `#${hashFor("paths", id)}`);
  };

  // The view lives in the URL hash, so the browser's own back and forward buttons
  // have to move between views. Reading the hash only at mount made deep links work
  // on a cold load while back silently did nothing - which reads as a broken page,
  // because every other tab in the browser honours that button. setViewState (not
  // setView) is deliberate: the hash is already what changed, and writing it back
  // would push a duplicate entry and trap the reader in their own history.
  useEffect(() => {
    const onHashChange = () => {
      const { view, pathId, commit } = parseHash(window.location.hash);
      setViewState(view);
      if (view === "verdict") setCommit(commit ?? null);
      // A hash that names no route leaves the choice alone: back from #accuracy to #paths
      // should find the route that was open, not the top of the list.
      if (pathId) setSelectedPathId(pathId);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  // Command palette shortcuts. Search moved off the nav and onto the keyboard, so
  // it has to answer to the chord people already try (⌘K / Ctrl-K) and close on
  // escape like every other palette they use. "?" lists every key, as it does on most
  // sites that have any; the route list's own keys live in AttackPathList.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((v) => !v);
      } else if (e.key === "Escape") {
        setSearchOpen(false);
        setShortcutsOpen(false);
      } else if (e.key === "?" && plainKey(e)) {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    let alive = true;
    let shown: string | null = null; // the fingerprint of the data on screen
    let loading = false;

    const load = async (fp: string) => {
      if (loading) return; // one at a time: on a large estate a full load outlasts a poll
      loading = true;
      try {
        const d = await fetchDashboard(app || undefined);
        if (!alive) return;
        setData(d);
        setError(null);
        // Only now: a load that failed is owed another, however still the graph is.
        shown = fp;
      } finally {
        loading = false;
      }
    };

    // The temporal view is light and evolves on a steady graph, so poll it on its
    // own cadence rather than only on the (heavy) dashboard refetch.
    const refreshHistory = () =>
      fetchHistory()
        .then((h) => alive && setHistory(h))
        .catch(() => {});

    // Poll the cheap fingerprint; only re-pull the full dashboard when it moves. Asked
    // before the data, never after: a change between the two is then seen by the next poll.
    const poll = () =>
      fetchStatus()
        .then((s) => {
          if (!alive) return;
          if (s.analyzedAt) setAnalyzedAt(s.analyzedAt);
          setPruned({ nodes: s.prunedNodes ?? 0, edges: s.prunedEdges ?? 0 });
          const fp = statusFingerprint(s);
          if (fp !== shown) return load(fp);
          // Nothing moved, and the backend answers: what went wrong before is over.
          setError(null);
        })
        .catch((e) => alive && setError(trouble(e)));

    const refresh = () => {
      poll();
      refreshHistory();
    };
    refresh();
    const t = setInterval(refresh, POLL_MS);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [app, reloadKey]);

  // Derive the selected path from the freshest data (fall back to the top one).
  const selected = useMemo(() => {
    const paths = data?.attackPaths ?? [];
    return paths.find((p) => p.id === selectedPathId) ?? paths[0] ?? null;
  }, [data, selectedPathId]);
  // A link can outlive its route: fixed since, or outside the application scope now shown.
  // Falling back to the top route without a word would show the reader a different route
  // under the link they were sent, which is worse than showing nothing.
  const linkMissed = !!data && !!selectedPathId && !data.attackPaths.some((p) => p.id === selectedPathId);

  // The list hides triaged-off (suppressed) paths unless the analyst opts in.
  const allPaths = useMemo(() => data?.attackPaths ?? [], [data]);
  // In the engine's order. A route a tester disproved used to be sunk here, because the
  // ranking knew nothing of verdicts; it does now (a refuted route drops to P3 server-side),
  // and sinking it again buried the one refuted route that must not be buried - a runtime
  // alert the test contradicts, which the engine keeps in P1 as an evidence conflict.
  const visiblePaths = useMemo(
    () => (showSuppressed ? allPaths : allPaths.filter((p) => !p.suppressed)),
    [allPaths, showSuppressed],
  );
  const suppressedCount = useMemo(() => allPaths.filter((p) => p.suppressed).length, [allPaths]);
  // The routes the list has a page for: what "Other routes to ..." can open.
  const listedIds = useMemo(() => new Set(allPaths.map((p) => p.id)), [allPaths]);

  const { highlightNodes, highlightEdges } = useMemo(() => {
    const n = new Set<string>();
    const e = new Set<string>();
    selected?.nodes.forEach((node) => n.add(node.id));
    selected?.steps.forEach((s) => e.add(`${s.from}->${s.to}`));
    return { highlightNodes: n, highlightEdges: e };
  }, [selected]);

  // The graph is a lens on the selected route, so it renders that route's
  // NEIGHBOURHOOD - its nodes plus everything one hop away - rather than the whole
  // environment. Handing Cytoscape a real estate (thousands of nodes) does not
  // produce a picture: the layout collapses into an unreadable smear and the tab
  // stalls. One hop keeps the answer legible and bounded no matter how big the
  // estate grows, which is the point of showing it beside a path at all.
  // The route's node ids in order, for the graph's left-to-right layout. Memoised on the
  // ids themselves: the dashboard polls with fresh arrays, and a new array every few
  // seconds would re-lay the canvas out under the reader's hands.
  const routeKey = selected?.nodes.map((n) => n.id).join("\u0000") ?? "";
  const routeIds = useMemo(() => (routeKey ? routeKey.split("\u0000") : undefined), [routeKey]);
  const graphKey = `${app}\u0001${routeKey}`;
  const graphData = graphFetch && graphFetch.key === graphKey ? graphFetch.data : null;
  const graphTrouble = graphFailed?.key === graphKey ? graphFailed.why : null;
  const graphLoading = graphOpen && !!routeIds && !graphData && !graphTrouble;

  const pathNeighbourhood = useMemo(() => {
    if (!graphData || !selected) return { nodes: [], edges: [] };
    const core = new Set(selected.nodes.map((n) => n.id));
    const keep = new Set(core);
    for (const e of graphData.edges) {
      if (core.has(e.from)) keep.add(e.to);
      if (core.has(e.to)) keep.add(e.from);
    }
    return {
      nodes: graphData.nodes.filter((n) => keep.has(n.id)),
      edges: graphData.edges.filter((e) => keep.has(e.from) && keep.has(e.to)),
    };
  }, [graphData, selected]);

  // The graph is fetched only when someone opens it on a route, and only that route's
  // neighbourhood: the server sends the route's nodes and the nodes one hop from them
  // (graph(around:)), however large the estate. It used to send the whole environment for
  // this page to cut down - on a real estate, tens of thousands of nodes to draw a dozen.
  // The last neighbourhood is kept, so toggling back to the same route is instant. A
  // response for a route or scope no longer shown is dropped (`stale`), and the effect
  // fetches the one that is.
  useEffect(() => {
    if (!graphOpen || !routeIds || graphData) return;
    let stale = false;
    fetchGraph(app || undefined, routeIds).then(
      (data) => {
        if (!stale) setGraphFetch({ key: graphKey, data });
      },
      (e) => {
        if (!stale) setGraphFailed({ key: graphKey, why: trouble(e) });
      },
    );
    return () => {
      stale = true;
    };
  }, [graphOpen, graphData, graphKey, app, routeIds]);

  // On a phone the list and the detail share one scrolling column, list first - so choosing
  // a route changed something below every other route, and nothing the user could see
  // moved. Bring the detail to them. A counter rather than a flag, so choosing a second
  // route reveals again; and it runs after render, so a detail that is only now mounting
  // (arriving from Today) is there to scroll to. On a desktop both panels are already on
  // screen, and moving the page would only be a jolt.
  const detailRef = useRef<HTMLDivElement>(null);
  const [revealDetail, setRevealDetail] = useState(0);
  const showDetail = () => setRevealDetail((n) => n + 1);
  useEffect(() => {
    if (revealDetail === 0 || window.matchMedia("(min-width: 64rem)").matches) return;
    detailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [revealDetail]);
  // A link to a route opened on a phone lands on the list otherwise, with the route it names
  // a long scroll below. Reveal it once the data it needs has arrived.
  useEffect(() => {
    if (!data || !linkedOnLoad.current) return;
    linkedOnLoad.current = null;
    showDetail();
  }, [data]);

  // From another view: a navigation, so it pushes, and back returns to where it started.
  const openPath = (id: string) => {
    setSelectedPathId(id);
    setViewState("paths");
    window.location.hash = hashFor("paths", id);
    showDetail();
  };

  // The verdict page, for a commit or for the form that asks for one. A navigation like any
  // other, so back returns to where it started.
  const openVerdict = (c: CommitRef | null) => {
    setCommit(c);
    setViewState("verdict");
    window.location.hash = hashFor("verdict", null, c);
  };

  const meta = VIEW_META[view];

  return (
    <div className="flex h-full flex-col">
      <TopBar
        view={view}
        onNavigate={setView}
        pathCount={data?.posture.activePaths ?? 0}
        aiEnabled={data?.aiEnabled ?? false}
        live={!error}
        analyzedAt={analyzedAt}
        pruned={pruned}
        onOpenSearch={data?.searchEnabled ? () => setSearchOpen(true) : undefined}
      >
        {/* Ordered by consequence, not by convenience. The application scope changes what
            every number on the page means, so it leads; exports follow; appearance and
            session are utilities and come last. */}
        {data && data.applications.length > 0 && (
          <label className="flex min-w-0 items-center gap-2 text-[12px] text-muted">
            <span className="sr-only xl:not-sr-only">Scope</span>
            <select
              value={app}
              onChange={(e) => {
                setApp(e.target.value);
                selectPath(null);
              }}
              aria-label="Scope the dashboard to one application"
              // min-w-0 + w-full: on a phone the select gives up width to the buttons beside
              // it. With a fixed max width alone the label shrank but the select did not, and
              // the Export button was drawn over its right edge.
              className={`h-9 w-full min-w-0 max-w-[9.5rem] rounded-lg border bg-panel px-2.5 text-[13px] shadow-card outline-hidden focus:border-accent sm:w-auto sm:max-w-none ${
                app ? "border-accent/60 text-slate-900" : "border-edge text-slate-700"
              }`}
            >
              <option value="">All applications</option>
              {data.applications.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </label>
        )}
        <ExportMenu canExport={!!data && data.posture.nodes > 0} showPlayground={!hasRuntimeToken()} />
        <ThemeToggle />
        {hasRuntimeToken() && (
          // An icon below xl, where the bar has no room for the words beside the tabs, scope,
          // export and theme; the label is still there for assistive technology.
          <Button
            variant="secondary"
            size="md"
            aria-label="Sign out"
            title="Sign out"
            className="shrink-0"
            onClick={() => {
              void signOut();
            }}
            icon={
              <svg viewBox="0 0 20 20" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M8 4H5a1.5 1.5 0 0 0-1.5 1.5v9A1.5 1.5 0 0 0 5 16h3M12.5 13.5 16 10l-3.5-3.5M16 10H8" />
              </svg>
            }
          >
            <span className="hidden xl:inline">Sign out</span>
          </Button>
        )}
      </TopBar>

      {/* On a phone the tab bar is fixed over the bottom of the page, so the page ends above it. */}
      <main className="flex min-h-0 min-w-0 flex-1 flex-col pb-[calc(4rem+env(safe-area-inset-bottom))] md:pb-0">
        <header className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2 px-4 pb-4 pt-6 sm:px-8">
          <div>
            <h1 className="text-[22px] font-bold leading-tight tracking-tight text-slate-900">{meta.title}</h1>
            <p className="mt-0.5 text-[13px] text-muted">{meta.subtitle}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {error && (
              <span className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-[12px] text-amber-700">
                {error}
              </span>
            )}
            {view === "today" && intro.dismissed && (
              <Button variant="secondary" size="md" onClick={intro.reopen} icon={<InfoIcon className="h-4 w-4" />}>
                How to read this
              </Button>
            )}
          </div>
        </header>

        {view === "verdict" && (
          // Not behind the dashboard's own data: it asks for one commit, and a developer who
          // arrives from a check needs the answer, not the estate loading first.
          <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-6 sm:px-8">
            <CommitVerdictView commit={commit} analyzedAt={analyzedAt} onLookup={openVerdict} onOpenPath={openPath} />
          </div>
        )}

        {view !== "verdict" && !data && !error && (
          <div className="min-h-0 flex-1 px-4 pb-6 sm:px-8">
            <DashboardSkeleton />
          </div>
        )}

        {view !== "verdict" && data && data.posture.nodes === 0 && (
          <div className="min-h-0 flex-1 px-4 pb-6 sm:px-8">
            <EmptyState />
          </div>
        )}

        {view !== "verdict" && data && data.posture.nodes > 0 && (
          <div className="min-h-0 flex-1 px-4 pb-6 sm:px-8">
            {view === "today" && (
              <div className="flex h-full min-h-0 flex-col gap-4 overflow-y-auto pr-1">
                {!intro.dismissed && <IntroBanner onDismiss={intro.dismiss} />}
                <TodayView
                  posture={data.posture}
                  risk={data.riskSimulation}
                  paths={visiblePaths}
                  plan={data.remediationPlan}
                  violations={data.invariantViolations}
                  calibration={data.calibration}
                  history={history ?? undefined}
                  onOpenPath={openPath}
                  onSeeAllPaths={() => setView("paths")}
                  onOpenAccuracy={() => setView("accuracy")}
                  coverage={data.ingestCoverage}
                />
              </div>
            )}

            {view === "paths" && (
              // Mobile: one scrolling column (list above detail). Desktop: a 4/8
              // split where each panel scrolls on its own.
              //
              // min-h-0 belongs to the desktop split ONLY. In the mobile column it let
              // both panels shrink to share the screen, their content overflowed the
              // boxes, and the detail - kill chain, "Show in graph" - was painted
              // underneath the list cards instead of after them.
              <div className="flex h-full min-h-0 flex-col gap-4 overflow-y-auto lg:grid lg:grid-cols-12 lg:gap-5 lg:overflow-hidden">
                <div className="lg:col-span-4 lg:min-h-0 lg:overflow-y-auto lg:pr-1">
                  {suppressedCount > 0 && (
                    <label className="mb-2 flex items-center gap-2 text-[12px] text-slate-500">
                      <input
                        type="checkbox"
                        checked={showSuppressed}
                        onChange={(e) => setShowSuppressed(e.target.checked)}
                        className="accent-slate-600"
                      />
                      Show suppressed ({suppressedCount})
                    </label>
                  )}
                  {/* Only where a keyboard is likely: a phone has no use for the hint. */}
                  <p className="mb-2 hidden text-[12px] text-muted lg:block">
                    Press{" "}
                    <kbd className="rounded border border-edge px-1 text-[12px] text-slate-500">?</kbd> for keyboard
                    shortcuts
                  </p>
                  <AttackPathList
                    paths={visiblePaths}
                    selectedId={selected?.id ?? null}
                    onSelect={(p) => {
                      selectPath(p.id);
                      showDetail();
                    }}
                    onMove={(p) => selectPath(p.id)}
                    onChanged={() => setReloadKey((k) => k + 1)}
                  />
                </div>
                <div ref={detailRef} className="lg:col-span-8 lg:min-h-0 lg:overflow-y-auto lg:pr-1">
                  {linkMissed && (
                    <div
                      role="status"
                      className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-edge bg-panel px-3.5 py-2.5 text-[13px] text-slate-700"
                    >
                      <span>
                        The route in this link is not listed any more - it may have been fixed, a likelier
                        route between the same two assets may have taken its place, or it is
                        outside the application scope shown. Showing the top route instead.
                      </span>
                      <button
                        type="button"
                        onClick={() => selectPath(null)}
                        className="text-[12px] font-medium text-accent underline-offset-4 hover:underline"
                      >
                        Dismiss
                      </button>
                    </div>
                  )}
                  {selected && graphOpen ? (
                    // The graph earns its weight only as a lens on a route you have
                    // already chosen - never as a hairball you land on.
                    <div className="flex h-full min-h-0 flex-col gap-2">
                      <div className="flex items-center justify-between">
                        <span className="truncate text-[12px] text-muted">
                          {routeLabel(selected)} in context
                          {pathNeighbourhood.nodes.length > 0 && (
                            <span className="text-slate-500">
                              {" "}· {pathNeighbourhood.nodes.length} of {graphData?.total ?? graphData?.nodes.length ?? 0} assets, one hop out
                            </span>
                          )}
                        </span>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            setGraphOpen(false);
                            showDetail();
                          }}
                        >
                          Back to detail
                        </Button>
                      </div>
                      <div className="min-h-[24rem] flex-1">
                        <Suspense fallback={<div className="grid h-full place-items-center text-xs text-muted">Loading graph…</div>}>
                          {graphLoading && (
                            <div className="grid h-full place-items-center text-xs text-muted">Loading the graph around this route…</div>
                          )}
                          {graphTrouble ? (
                            // Not an empty canvas: that reads as a route with nothing around it.
                            <div role="alert" className="grid h-full place-items-center px-4 text-center text-xs text-flag">
                              The graph around this route could not be loaded: {graphTrouble}
                            </div>
                          ) : (
                            <GraphCanvas
                              nodes={pathNeighbourhood.nodes}
                              edges={pathNeighbourhood.edges}
                              highlightNodes={highlightNodes}
                              highlightEdges={highlightEdges}
                              route={routeIds}
                            />
                          )}
                        </Suspense>
                      </div>
                    </div>
                  ) : selected ? (
                    <AttackPathDetail
                      path={selected}
                      onShowInGraph={() => {
                        // The button sits at the foot of a long detail. The graph that
                        // replaces it is shorter, so without this a phone is left
                        // scrolled past it, looking at nothing. Opening it again is
                        // asking again, after a fetch that failed too.
                        setGraphFailed(null);
                        setGraphOpen(true);
                        showDetail();
                      }}
                      onTriaged={reload}
                      aiEnabled={data.aiEnabled}
                      isListed={(id) => listedIds.has(id)}
                      onOpenPath={(id) => {
                        selectPath(id);
                        showDetail();
                      }}
                    />
                  ) : (
                    <div className="rounded-xl border border-edge bg-panel shadow-card p-6 text-sm text-slate-500">
                      No attack paths yet. Seed the demo with{" "}
                      <code className="text-slate-700">make seed</code>.
                    </div>
                  )}
                </div>
              </div>
            )}

            {view === "accuracy" && (
              <div className="h-full min-h-0 overflow-y-auto pr-1">
                <AccuracyView
                  calibration={data.calibration}
                  trend={data.calibrationTrend}
                  validation={data.validation}
                  paths={allPaths}
                  onOpenPath={openPath}
                />
              </div>
            )}

            {view === "assistant" && (
              // Scrolls inside the content area like every other view, so a long answer
              // does not carry the top bar away with it.
              <div className="h-full min-h-0 overflow-y-auto pr-1">
                <AssistantView />
              </div>
            )}
          </div>
        )}

        <EngineVersion live={!error} />
      </main>

      <BottomBar
        view={view}
        onNavigate={setView}
        pathCount={data?.posture.activePaths ?? 0}
        aiEnabled={data?.aiEnabled ?? false}
      />

      {shortcutsOpen && <ShortcutsDialog onClose={() => setShortcutsOpen(false)} />}

      {searchOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[12vh]"
          onClick={() => setSearchOpen(false)}
        >
          <div
            className="w-full max-w-2xl rounded-2xl border border-edge bg-panel p-4 shadow-lift"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-3 flex items-center justify-between">
              <span className="text-[12px] text-muted">Search assets and findings</span>
              <kbd className="rounded border border-edge px-1.5 py-0.5 text-[12px] text-slate-500">esc</kbd>
            </div>
            <SearchView enabled={data?.searchEnabled ?? false} />
          </div>
        </div>
      )}
    </div>
  );
}

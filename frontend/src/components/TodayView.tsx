import type { AttackPath, Calibration, Dashboard, Fix, History, IngestSource, RiskSimulation, Violation } from "../api/client";
import InfoTip from "./InfoTip";
import { violationTotals } from "../api/client";
import { nothingBetween, routeStatus } from "./routeChannels";
import { isProvisional, orderSays, PROVISIONAL_BELOW } from "./accuracyVerdict";
import { StatusPill, TargetIcon, NodeName } from "./routeChannelViews";
import { onRoutes, planSays, riskBandNote, shareRound } from "./todayNumbers";
import { clock, decidedAlertWords, headline, named, reachableAssets, standing, whoseTraffic, type Estate, type Words } from "./todayHeadline";
import { ZapIcon } from "./icons";
import AttackTechniques from "./AttackTechniques";
import { chance } from "./pathLanguage";
import ViolationList from "./ViolationList";
import { Because } from "./EmptyState";

// Today is the decision surface. The old overview opened with a tutorial, then a
// saturated "100%" that can never move, and buried the product's best sentence -
// "seven fixes eliminate the risk" - six cards down. This inverts that: the page
// answers "what is being exploited, what do I change, and should I believe it",
// in that order, and every headline number is one that MOVES when you do the work.

// A part that is null did not arrive (see Dashboard).
interface Props {
  app?: string; // chosen in the menu: the routes and the plan are of this application
  apps?: string[]; // the applications that the reader's access is limited to
  posture: Dashboard["posture"];
  risk: Dashboard["riskSimulation"];
  paths: AttackPath[]; // the open ones
  suppressed?: AttackPath[];
  capped?: { open: boolean; decided: boolean }; // of which there can be more than arrived
  staleSince?: string; // when the analysis read the graph, if the next one is overdue
  plan: Dashboard["remediationPlan"];
  violations: Dashboard["invariantViolations"];
  calibration?: Dashboard["calibration"];
  validation?: Dashboard["validation"];
  history?: History;
  onOpenPath: (id: string) => void;
  onSeeAllPaths: () => void;
  onOpenAccuracy: () => void;
  coverage?: IngestSource[] | null;
}

// TOP_FIXES is how many actions the page asks for. Three is a decision; ten is
// another backlog, which is what the product exists to eliminate.
const TOP_FIXES = 3;

export default function TodayView({
  app,
  apps = [],
  posture,
  risk,
  paths,
  suppressed,
  capped,
  staleSince,
  plan,
  violations,
  calibration,
  validation,
  history,
  onOpenPath,
  onSeeAllPaths,
  onOpenAccuracy,
  coverage,
}: Props) {
  const topFixes = plan?.slice(0, TOP_FIXES) ?? [];
  // Whole percentages that add up to the total the page prints (see shareRound).
  const shares = shareRound(topFixes.map((f) => f.coveragePct));
  const listed = { open: paths.length, more: capped?.open, decided: suppressed?.length ?? 0, moreDecided: capped?.decided };
  // Everything the reader may see. The headline counts its sensitive assets: that number ticks
  // down as routes are cut, where an "account compromise %" pins at 100.
  const whole: Estate = {
    apps, paths, suppressed, risk, violations, entryPoints: posture?.entryPoints, crownJewels: posture?.crownJewels, staleSince,
    ...(posture ? { open: posture.activePaths, decided: posture.suppressedPaths } : listed),
  };
  // What the page is about. An application has the routes that arrived: the engine counts for
  // everything the reader may see.
  const estate: Estate = app ? { ...whole, app, ...listed } : whole;
  // Each route is under one fix of the plan at most, so what is left has none.
  const noFix = estate.more || !plan ? 0 : estate.open - plan.reduce((a, f) => a + f.pathCount, 0);
  const live = paths.filter((p) => p.runtimeConfirmed);
  // The previous analysis pass, so the briefing can say which way the number moved.
  // The old KPI tile showed this as "+0 since last analysis"; a direction is worth
  // more than a delta of zero dressed as news. Both numbers are the trend's: the open
  // routes above leave out the suppressed ones, and a decision is no change of the estate.
  // The trend is the whole environment's, so nobody gets it beside the figures of a part.
  const [prev, last] = app || apps.length > 0 ? [] : (history?.trend ?? []).slice(-2);
  const delta = last ? last.criticalPaths - prev.criticalPaths : 0;
  // For the labels of the cards that are about more than the rest of the page.
  const everywhere = app || apps.length > 0 ? " · whole environment" : "";

  // The scroll container is the wrapper App renders around this view (it also holds
  // the intro banner); repeating `overflow-y-auto h-full` here nested a second
  // scroller inside the first for no gain.
  return (
    <div className="flex flex-col gap-4">
      {/* The briefing reads best at a sentence's width, which left two thirds of a desktop
          screen empty beside it while the three cards that qualify it sat at the bottom of
          the page. They now take that column; on a phone they follow the briefing. */}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(16rem,22rem)] lg:items-start">
        <div className="flex min-w-0 flex-col gap-4">
          <Briefing
            live={live}
            estate={estate}
            whole={app && posture ? whole : undefined}
            alerted={posture?.runtimeConfirmed ?? live.length}
            fixes={plan && topFixes}
            delta={delta}
            calibration={calibration}
            risk={risk}
            onOpenPath={onOpenPath}
            onOpenAccuracy={onOpenAccuracy}
          />
          <CoverageStrip coverage={coverage} found={headline(estate).kind === "found"} part={everywhere !== ""} />
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-1">
          <AccuracyCard calibration={calibration} foreign={validation?.unlistedCounted} of={everywhere} onOpen={onOpenAccuracy} />
          {calibration?.detection && calibration.detection.tested > 0 && <DetectionCard detection={calibration.detection} of={everywhere} />}
          {violations && violations.length > 0 && <ViolationCard violations={violations} of={app ? ` · ${apps.length > 0 ? "all that you can see" : "whole environment"}` : ""} />}
          <AttackTechniques paths={paths} openRoutes={estate.open} more={estate.more} />
        </div>
      </div>

      {estate.open > 0 && (
        <>
          <section>
            <div className="mb-2 flex items-baseline justify-between gap-3">
              <h2 className="text-[15px] font-semibold text-slate-900">
                {!plan ? "The plan is missing" : topFixes.length === 0 ? "No fix was generated" : topFixes.length === 1 ? "Do this one thing" : `Do these ${topFixes.length} things`}
              </h2>
              <span className="text-right text-[12px] text-muted">
                {[
                  plan && plan.length > topFixes.length && `${plan.length - topFixes.length} more in the plan`,
                  topFixes.length > 0 && noFix > 0 && `${noFix} route${noFix === 1 ? " has" : "s have"} no generated fix`,
                ]
                  .filter(Boolean)
                  .join("; ")}
              </span>
            </div>
            {topFixes.length > 0 ? (
              <>
                <p className="mb-3 text-[12px] text-muted">
                  {topFixes.length === 1 ? "It is" : "They are"} on {onRoutes(topFixes, estate)}, with{" "}
                  <span className="font-semibold text-slate-700">{shares.reduce((a, v) => a + v, 0)}%</span> of {app && "its "}reachable risk.
                </p>
                <ol className="flex flex-col gap-2">
                  {topFixes.map((f, i) => (
                    <FixRow key={f.title} fix={f} rank={i + 1} share={shares[i]} />
                  ))}
                </ol>
              </>
            ) : (
              <p className="rounded-xl border border-edge bg-panel px-4 py-3 text-[12px] text-muted">
                {plan ? "Open a route to see its steps. It is closed when any one of them is cut." : "Open a route to see its own fixes."}
              </p>
            )}
          </section>

          <section>
            <div className="mb-2 flex items-baseline justify-between">
              <h2 className="flex items-center gap-1 text-[13px] font-medium text-slate-700">
                Highest-priority routes
                <InfoTip text="Ranked by composite triage priority, not by exploit score: priority also weighs what the route reaches, whether runtime confirmed it, and how exposed the entry is. So a lower-scoring route can outrank a higher-scoring one." />
              </h2>
              <button onClick={onSeeAllPaths} className="text-xs text-slate-500 transition hover:text-slate-700">
                inspect all ({estate.open}{estate.more && " or more"}) →
              </button>
            </div>
            <ul className="flex flex-col gap-1.5">
              {paths.slice(0, 3).map((p) => (
                <PathRow key={p.id} path={p} onOpen={() => onOpenPath(p.id)} />
              ))}
            </ul>
          </section>
        </>
      )}
    </div>
  );
}

// CoverageStrip is what stops an empty board from reading as good news. Every other
// number on this page qualifies what it SHOWS; this qualifies what the engine could not
// see. A path-finding engine fed by incomplete scanners produces false negatives, and
// those are invisible - nobody chases a route they were never shown - so "0 open routes"
// has to be readable as "none in what I was given", with the given part stated. It gets
// louder when the board is empty AND a source has gone quiet, or a connector could not read,
// because that is exactly when a reader would otherwise relax.
function CoverageStrip({ coverage, found, part }: { coverage?: IngestSource[] | null; found: boolean; part: boolean }) {
  if (!coverage || coverage.length === 0) return null;
  const from = part ? "The whole environment is built from" : "Built from"; // the sources are not told apart by application
  const missing = coverage.filter((c) => c.stale || c.failing);
  const alarming = !found && missing.length > 0;
  // All current: one line, the names on hover. Twelve chips each saying "current" were a row
  // of noise the eye learned to skip - and then skipped the day one of them said "silent".
  if (missing.length === 0) {
    return (
      <p className="text-[12px] text-muted" title={coverage.map((c) => c.source).join(", ")}>
        {from} {coverage.length} source{coverage.length === 1 ? "" : "s"}, all reporting.
      </p>
    );
  }
  return (
    <div
      className={`rounded-xl border px-4 py-2.5 text-[12px] ${
        alarming ? "border-slate-400 bg-panel" : "border-edge bg-panel"
      }`}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className={alarming ? "font-semibold text-slate-900" : "text-muted"}>
          {alarming ? "Nothing found - but some sources are not reporting" : from}
        </span>
        {coverage.map((c) => (
          <span key={c.source} className={missing.includes(c) ? "font-medium text-slate-900" : "text-slate-600"}>
            {c.source}
            <span className={missing.includes(c) ? "text-slate-600" : "text-slate-500"} title={c.lastError || undefined}>
              {" "}
              {[c.stale && `silent ${c.silentFor}`, c.failing && "last run failed"].filter(Boolean).join(", ") || "current"}
            </span>
          </span>
        ))}
      </div>
      {alarming && (
        <p className="mt-1 text-[12px] leading-relaxed text-slate-700">
          An empty board only means "no reachable path" for the parts of the estate that were actually
          reported. A source that is not reporting cannot show you a route it never sent.
        </p>
      )}
    </div>
  );
}

// The briefing: one sentence and one number.
//
// This replaced a red banner plus three competing KPI tiles - "sensitive assets
// reachable", "exposure removable", "open routes" - each with its own colour. Three
// numbers at equal weight is three answers to "how bad is it", and the eye picked
// whichever was reddest rather than whichever was actionable. The same facts are all
// still here; they are a sentence now, so they can only be read in one order.
//
// Red appears here and nowhere else on the page: it means that a sensor saw something on a
// route. Reserving it is what makes it mean something.
function Briefing({
  live,
  estate,
  whole,
  alerted,
  fixes,
  delta,
  calibration,
  risk,
  onOpenPath,
  onOpenAccuracy,
}: {
  live: AttackPath[];
  estate: Estate;
  whole?: Estate; // when estate is one application's: everything the reader may see
  alerted: number; // of all the open routes, those with a runtime alert
  fixes: Fix[] | null;
  delta: number;
  calibration?: Calibration | null;
  risk: RiskSimulation | null;
  onOpenPath: (id: string) => void;
  onOpenAccuracy: () => void;
}) {
  const says = headline(estate);
  const { app, apps = [], open } = estate;
  const all = whole && standing(whole);
  const others = alerted - live.length;
  const { worst } = reachableAssets(whole ?? estate);
  const worstReachable = worst && risk && (
    <>
      {" "}Worst reachable: {worst.name} at {chance(worst.compromiseProbability)}
      {/* The interval beside the number it qualifies. It used to be a section on the
          accuracy page, reachable only by someone who already doubted the figure. */}
      {worst.ciHigh - worst.ciLow >= 0.1 && (
        <span className="tabular-nums" title="The simulation's 95% interval for this asset">
          {" "}({Math.round(worst.ciLow * 100)}-{Math.round(worst.ciHigh * 100)}%)
        </span>
      )}
      . <InfoTip text={riskBandNote(risk)} />
    </>
  );
  const removable = (fixes ?? []).reduce((a, f) => a + f.coveragePct, 0);
  const traffic = whoseTraffic(live);
  const decided = decidedAlertWords(estate);
  // How often detection missed a tested route, beside an alert that came from one of the
  // sensors. The count alone: what it means for this route depends on which sensor fired.
  const det = calibration?.detection;
  const blind = det && det.tested > 0 ? det.tested - det.detected : 0;
  // Provisional carries over from the accuracy verdict. The percentages below are computed
  // from scores the engine itself currently rates mis-scaled, and asserting 61% in bold
  // while that caveat lives two screens away is the page believing its own output more
  // than its own measurement does.
  const provisional = isProvisional(calibration);
  return (
    <section className="flex flex-col gap-2">
      <h1 className="max-w-[34ch] text-[22px] font-semibold leading-[1.25] tracking-[-0.02em] text-slate-900">
        <Linked words={says.title} onOpenPath={onOpenPath} className="text-flag" />
      </h1>

      {estate.staleSince && (
        <p className="max-w-[62ch] text-[13px] font-medium leading-relaxed text-slate-900">
          The engine has not finished an analysis since {clock(estate.staleSince)}. What changed after that is not on
          this page. Look for the reason in the engine's log.
        </p>
      )}

      {live.length > 0 && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed">
          <span className={traffic.mayBeYours ? "text-slate-700" : "text-flag"}>{traffic.text}</span>
          {blind > 0 && det && (
            <span className="text-slate-700">
              {" "}Of the routes tested end to end{(app || apps.length > 0) && " in the whole environment"},{" "}
              <button onClick={onOpenAccuracy} className="font-medium text-slate-900 underline-offset-4 hover:underline">
                {det.detected} of {det.tested}
              </button>{" "}
              {det.detected === 1 ? "was" : "were"} caught by detection.
            </span>
          )}
        </p>
      )}

      {live.length === 0 && says.text && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed text-slate-700">
          <Because says={says} />
        </p>
      )}

      {decided && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed text-slate-700">
          <Linked words={decided} onOpenPath={onOpenPath} className="font-medium text-slate-900" />
        </p>
      )}

      {all && says.kind !== "unknown" && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed text-slate-700">
          <span className="font-medium text-slate-900">{apps.length > 0 ? "All that you can see" : "Whole environment"}:</span>{" "}
          <Linked words={all.title} onOpenPath={onOpenPath} className="font-medium" /> {all.text}
          {others > 0 && ` A runtime alert fired on ${others} other open route${others === 1 ? "" : "s"}.`}
          {worstReachable}
        </p>
      )}

      {apps.length > 0 && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed text-slate-700">
          Your access is limited to {named(apps, apps.length)}. This page is about the part of the environment that
          belongs to {apps.length === 1 ? "it" : "them"}, and what is connected to it.
        </p>
      )}

      {open > 0 && <p className="max-w-[62ch] text-[13px] leading-relaxed text-muted">
        {live.length > 0 && <>{standing(estate).title} </>}
        {!fixes ? (
          "The plan of fixes did not arrive."
        ) : fixes.length > 0 ? (
          <>
            {planSays(fixes, estate)}
            {open > 1 && (
              <>
                {" "}The routes {fixes.length === 1 ? "it cuts" : "they cut"} have {Math.round(removable * 100)}% of {app && "its "}reachable risk
                {provisional ? (
                  <>
                    {" "}
                    <button
                      onClick={onOpenAccuracy}
                      className="underline decoration-dotted underline-offset-2 hover:text-slate-700"
                      title={`That percentage rests on scores the engine currently rates provisional, measured on ${calibration?.samples ?? 0} recorded outcome${calibration?.samples === 1 ? "" : "s"}: how far they are off is not known yet. ${orderSays(calibration)}`}
                    >
                      (provisional)
                    </button>
                  </>
                ) : null}
                .
              </>
            )}
          </>
        ) : open === 1 ? (
          "1 route is open and no fix was generated for it."
        ) : (
          `${open}${estate.more ? " or more" : ""} routes are open and no fix was generated for them.`
        )}
        {!whole && worstReachable}
        {delta !== 0 &&
          ` There ${Math.abs(delta) === 1 ? "is 1 route" : `are ${Math.abs(delta)} routes`} ${delta > 0 ? "more" : "fewer"} than in the previous analysis.`}
      </p>}
    </section>
  );
}

// A sentence in which the names of assets open their routes.
function Linked({ words, onOpenPath, className }: { words: Words; onOpenPath: (id: string) => void; className: string }) {
  return words.map((w) =>
    typeof w === "string" ? (
      w
    ) : (
      <button key={w.route} onClick={() => onOpenPath(w.route)} className={`${className} underline-offset-4 hover:underline`}>
        {w.name}
      </button>
    ),
  );
}

function FixRow({ fix, rank, share }: { fix: Fix; rank: number; share: number }) {
  const pct = share;
  return (
    <li className="flex items-center gap-3 rounded-xl border border-edge bg-panel px-4 py-3 transition hover:border-accent/50 sm:gap-5">
      <span className="w-4 shrink-0 text-[12px] tabular-nums text-muted">{rank}</span>
      <div className="min-w-0 flex-1">
        <div className="truncate text-[13px] font-medium text-slate-900">{fix.title}</div>
        <div className="mt-0.5 truncate text-[12px] text-muted">
          {fix.kind} · cuts {fix.pathCount} route{fix.pathCount === 1 ? "" : "s"}
        </div>
      </div>
      <div className="hidden w-[34%] shrink-0 md:block" aria-hidden="true">
        <div className="h-1.5 overflow-hidden rounded-full bg-panel-2">
          <div className="h-full rounded-full bg-accent/70" style={{ width: `${Math.max(2, pct)}%` }} />
        </div>
      </div>
      <div className="w-14 shrink-0 text-right">
        <div className="text-[15px] font-semibold tabular-nums text-accent">{pct}%</div>
        <div className="text-[12px] text-muted">risk cut</div>
      </div>
    </li>
  );
}

// The section is titled "Highest-priority routes", so the number it shows has to be
// the priority - leading with the exploit score put a 90% below a 55% and made the
// ordering look arbitrary. The score stays, one step quieter and named.
function PathRow({ path, onOpen }: { path: AttackPath; onOpen: () => void }) {
  const from = path.nodes[0]?.name ?? "?";
  const to = path.nodes[path.nodes.length - 1]?.name ?? "?";
  return (
    <li>
      {/* Two lines, like the attack-path list: the target leads, the entry follows, and
          neither is cut. On one line both names were truncated to fit, and on a phone their
          minimum widths alone were wider than the screen, so the row ran off its edge. */}
      <button
        onClick={onOpen}
        className="flex w-full items-center gap-3 rounded-xl border border-edge bg-panel px-4 py-2.5 text-left transition hover:border-accent/50"
      >
        <span className="min-w-0 flex-1">
          <span className="flex items-start gap-1.5 text-[13px] text-slate-800">
            {path.runtimeConfirmed && (
              <ZapIcon className="mt-[3px] h-3.5 w-3.5 shrink-0 text-flag" role="img" aria-hidden={false} aria-label="runtime alert on this route" />
            )}
            <TargetIcon path={path} className="mt-[4px]" />
            <NodeName name={to} className="min-w-0 break-words" />
          </span>
          <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted">
            <StatusPill status={routeStatus(path)} />
            <span className="break-words">
              {path.directAccess ? <>{nothingBetween(path)} · direct access</> : <>from <NodeName name={from} />{path.entry === "credential" && ", if its credentials leak"}</>}
            </span>
          </span>
        </span>
        {/* The priority and its band, as in the list: "60" alone did not say what it measured. */}
        {path.priority != null ? (
          <span className="shrink-0 text-right" title={`Triage priority ${path.priority.toFixed(0)}/100 - what ranks these routes`}>
            <span className="block text-[15px] font-semibold leading-none tabular-nums text-slate-900">{path.priority.toFixed(0)}</span>
            <span className="mt-0.5 block text-[12px] font-semibold text-muted">{path.priorityLabel ?? "priority"}</span>
          </span>
        ) : (
          <span className="shrink-0 text-[13px] font-semibold tabular-nums text-slate-900" title="Exploit score">
            {chance(path.score)}
          </span>
        )}
      </button>
    </li>
  );
}
// foreign says that every outcome is on a route the engine does not list: the verdict is on
// predictions that came with them, as in a self-test, and not on this engine.
function AccuracyCard({ calibration, foreign, of, onOpen }: { calibration?: Calibration | null; foreign?: boolean; of: string; onOpen: () => void }) {
  if (foreign) calibration = undefined;
  const unread = calibration === null;
  const has = calibration?.hasData;
  const verdict = calibration?.verdict ?? "not measured";
  // The same rule as the Accuracy page: below the floor the headline is the sample size, and
  // the direction is stated as a lean. The card used to headline "Underconfident" on
  // fourteen outcomes while the page it links to could not back it.
  const provisional = isProvisional(calibration);
  // A lean needs a direction. Under 8 outcomes the backend gives none, only
  // "insufficient-data", and the card read "leaning insufficient data".
  const lean = verdict === "insufficient-data" ? "" : `leaning ${verdict.replace(/-/g, " ")} · `;
  // Neutral unless the verdict is uncertain: a calibration verdict is not "defended", so it
  // does not get the green that means that everywhere else.
  const tone =
    provisional || verdict === "insufficient-data" || !has
      ? "text-slate-600"
      : verdict === "well-calibrated"
        ? "text-slate-900"
        : "text-amber-700";
  return (
    <button
      onClick={onOpen}
      className="min-w-0 rounded-2xl border border-edge bg-panel px-4 py-3.5 text-left transition hover:border-accent/50"
    >
      <div className="text-[12px] text-muted">How accurate are the scores?{of}</div>
      <div className={`mt-1.5 text-[17px] font-semibold leading-none ${provisional ? "" : "capitalize"} ${tone}`}>
        {unread ? "not known" : provisional ? "Not enough outcomes yet" : verdict.replace(/-/g, " ")}
      </div>
      <div className="mt-1.5 text-[12px] text-muted">
        {unread
          ? "the recorded outcomes did not arrive"
          : !has
            ? `no outcomes recorded ${foreign ? "on routes this engine lists" : "yet"} · see how →`
            : provisional
              ? `${lean}${calibration!.samples} of ${PROVISIONAL_BELOW} tested routes · see how →`
              : `measured against ${calibration!.samples} tested routes · see how →`}
      </div>
    </button>
  );
}

// Of the routes a tester CONFIRMED exploitable, how many the detection stack caught.
//
// A fact about the estate, not about the engine's scores - so it moved here from the
// accuracy page. It needs no statistics to act on: 1 in 10 is a fact at any sample size,
// and it says something no other number does - these routes are real AND invisible to the
// controls meant to catch them.
function DetectionCard({ detection, of }: { detection: NonNullable<Calibration["detection"]>; of: string }) {
  const unseen = detection.tested - detection.detected;
  return (
    <div
      className="min-w-0 rounded-2xl border border-edge bg-panel px-4 py-3.5"
      title="Of the routes a red-team or BAS run confirmed exploitable and that carried a detection report, how many were caught or blocked."
    >
      <div className="text-[12px] text-muted">What detection caught{of}</div>
      <div className="mt-1.5 text-[17px] font-semibold leading-none tabular-nums text-slate-900">
        {detection.detected} of {detection.tested}
      </div>
      <div className="mt-1.5 text-[12px] text-muted">
        proven route{detection.tested === 1 ? "" : "s"} caught
        {unseen > 0 && (
          <>
            {" "}· <span className="text-flag">{unseen} walked unseen</span>
          </>
        )}
      </div>
    </div>
  );
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function ViolationCard({ violations, of }: { violations: Violation[]; of: string }) {
  const totals = violationTotals(violations);
  const count = [...totals.values()].reduce((sum, n) => sum + n, 0);
  const severity = SEVERITIES.find((s) => violations.some((v) => v.severity === s));
  const worst = violations.filter((v) => v.severity === severity);
  const names = [...new Set(worst.flatMap((v) => v.nodes.slice(-1)).map((n) => n.name))]; // the asset is the last node
  const unlisted = [...violationTotals(worst).values()].reduce((sum, n) => sum + n, -worst.length);
  return (
    // Amber now means "New" in the status channel, so it cannot also mean "warning"
    // here - that overload is what made colour unreadable across the page. This is a
    // fact about the estate, not an alarm: it gets the same quiet card as everything
    // else, and earns attention by its number rather than by its border.
    <div className="min-w-0 rounded-2xl border border-edge bg-panel px-4 py-3.5">
      <div className="text-[12px] text-muted">Policy invariants broken{of}</div>
      <div className="mt-1.5 text-[17px] font-semibold leading-none text-slate-900">{count}</div>
      {severity && names.length > 0 && (
        <p className="mt-1.5 break-words text-[12px] text-muted">
          <span className="font-medium text-slate-700">{severity.charAt(0) + severity.slice(1).toLowerCase()}</span>:{" "}
          {named(names, names.length + unlisted)}
        </p>
      )}
      <details className="mt-1.5 text-[12px]">
        <summary className="cursor-pointer text-slate-500 transition hover:text-slate-700">Which rules, and what breaks them</summary>
        <div className="mt-2">
          <ViolationList violations={violations} />
        </div>
      </details>
    </div>
  );
}

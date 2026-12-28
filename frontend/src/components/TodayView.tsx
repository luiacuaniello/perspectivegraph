import type { AttackPath, Calibration, Dashboard, Fix, History, IngestSource, RiskSimulation } from "../api/client";
import InfoTip from "./InfoTip";
import { bareName } from "./pathLanguage";
import { routeStatus, verdictSource } from "./routeChannels";
import { isProvisional, PROVISIONAL_BELOW } from "./accuracyVerdict";
import { StatusPill, TargetIcon, NodeName } from "./routeChannelViews";
import { riskBandNote, shareRound } from "./todayNumbers";
import { ZapIcon } from "./icons";
import AttackTechniques from "./AttackTechniques";

// Today is the decision surface. The old overview opened with a tutorial, then a
// saturated "100%" that can never move, and buried the product's best sentence -
// "seven fixes eliminate the risk" - six cards down. This inverts that: the page
// answers "what is being exploited, what do I change, and should I believe it",
// in that order, and every headline number is one that MOVES when you do the work.

interface Props {
  posture: Dashboard["posture"];
  risk: RiskSimulation;
  paths: AttackPath[];
  plan: Fix[];
  violations: Dashboard["invariantViolations"];
  calibration?: Calibration;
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
  posture,
  risk,
  paths,
  plan,
  violations,
  calibration,
  history,
  onOpenPath,
  onSeeAllPaths,
  onOpenAccuracy,
  coverage,
}: Props) {
  const topFixes = plan.slice(0, TOP_FIXES);
  const removable = topFixes.reduce((a, f) => a + f.coveragePct, 0);
  // Whole percentages that add up to the total the page prints (see shareRound).
  const shares = shareRound(topFixes.map((f) => f.coveragePct));
  const pathsCovered = topFixes.reduce((a, f) => a + f.pathCount, 0);
  // Sensitive assets an attacker can currently reach at all. Unlike an
  // "account compromise %" that pins at 100, this ticks down one by one as
  // routes are cut, so a week of work is visible.
  const reachable = risk.crownJewels.filter((j) => j.compromiseProbability > 0);
  const worst = reachable[0];
  const live = paths.filter((p) => p.runtimeConfirmed);
  // The previous analysis pass, so the briefing can say which way the number moved.
  // The old KPI tile showed this as "+0 since last analysis"; a direction is worth
  // more than a delta of zero dressed as news. Both numbers are the trend's: the open
  // routes above leave out the suppressed ones, and a decision is no change of the estate.
  const [prev, last] = (history?.trend ?? []).slice(-2);
  const delta = last ? last.criticalPaths - prev.criticalPaths : 0;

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
            reachable={reachable.length}
            worst={worst}
            openRoutes={posture.activePaths}
            fixes={topFixes.length}
            closes={pathsCovered}
            removable={removable}
            delta={delta}
            calibration={calibration}
            risk={risk}
            onOpenPath={onOpenPath}
            onOpenAccuracy={onOpenAccuracy}
          />
          <CoverageStrip coverage={coverage} openRoutes={posture.activePaths} />
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-1">
          <AccuracyCard calibration={calibration} onOpen={onOpenAccuracy} />
          {calibration?.detection && calibration.detection.tested > 0 && <DetectionCard detection={calibration.detection} />}
          {violations.length > 0 && <ViolationCard count={violations.length} violations={violations} />}
          <AttackTechniques paths={paths} openRoutes={posture.activePaths} />
        </div>
      </div>

      <section>
        <div className="mb-2 flex items-baseline justify-between">
          <h2 className="text-[15px] font-semibold text-slate-900">
            {topFixes.length > 0 ? `Do these ${topFixes.length === 1 ? "one thing" : `${topFixes.length} things`}` : "Nothing to fix"}
          </h2>
          {plan.length > topFixes.length && (
            <span className="text-[12px] text-muted">
              {plan.length - topFixes.length} more cover the rest
            </span>
          )}
        </div>
        {topFixes.length > 0 ? (
          <>
            <p className="mb-3 text-[12px] text-muted">
              They cut <span className="font-semibold text-slate-700">{shares.reduce((a, v) => a + v, 0)}%</span> of
              reachable risk across {pathsCovered} of your {posture.activePaths} routes.
            </p>
            <ol className="flex flex-col gap-2">
              {topFixes.map((f, i) => (
                <FixRow key={f.title} fix={f} rank={i + 1} share={shares[i]} />
              ))}
            </ol>
          </>
        ) : (
          <p className="rounded-xl border border-edge bg-panel px-4 py-3 text-[12px] text-muted">
            No remediation was generated for the current graph.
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
            inspect all ({posture.activePaths}) →
          </button>
        </div>
        <ul className="flex flex-col gap-1.5">
          {paths.slice(0, 3).map((p) => (
            <PathRow key={p.id} path={p} onOpen={() => onOpenPath(p.id)} />
          ))}
        </ul>
      </section>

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
function CoverageStrip({ coverage, openRoutes }: { coverage?: IngestSource[] | null; openRoutes: number }) {
  if (!coverage || coverage.length === 0) return null;
  const missing = coverage.filter((c) => c.stale || c.failing);
  const alarming = openRoutes === 0 && missing.length > 0;
  // All current: one line, the names on hover. Twelve chips each saying "current" were a row
  // of noise the eye learned to skip - and then skipped the day one of them said "silent".
  if (missing.length === 0) {
    return (
      <p className="text-[12px] text-muted" title={coverage.map((c) => c.source).join(", ")}>
        Built from {coverage.length} source{coverage.length === 1 ? "" : "s"}, all reporting.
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
          {alarming ? "Nothing found - but some sources are not reporting" : "Built from"}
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
// Red appears here and nowhere else on the page: it means a route is being walked in
// runtime, right now. Reserving it is what makes it mean something.
function Briefing({
  live,
  reachable,
  worst,
  openRoutes,
  fixes,
  closes,
  removable,
  delta,
  calibration,
  risk,
  onOpenPath,
  onOpenAccuracy,
}: {
  live: AttackPath[];
  reachable: number;
  worst?: { name: string; compromiseProbability: number; ciLow: number; ciHigh: number };
  openRoutes: number;
  fixes: number;
  closes: number;
  removable: number;
  delta: number;
  calibration?: Calibration;
  risk: RiskSimulation;
  onOpenPath: (id: string) => void;
  onOpenAccuracy: () => void;
}) {
  // Who, if anyone, has a recorded verdict on the routes that runtime says are live.
  //
  // "2 routes are being walked right now" reads as an intrusion, and the reader has no
  // way to tell it from their own purple team exercising the same path - which is very
  // often what runtime traffic on a tested route actually is. Those two readings call
  // for opposite responses, and guessing between them is not something to leave to the
  // person on call at 3am. The engine already stores who recorded each verdict; this
  // just says it out loud.
  const testers = [...new Set(live.map(verdictSource).filter(Boolean))] as string[];
  // The other half of the live sentence, and the half nobody was saying.
  //
  // "2 routes are being walked right now" answers whether it is happening. The accuracy
  // page separately knows that 9 of 10 confirmed-exploitable routes were walked without
  // the detection stack noticing. Put together they mean: it is happening, and probably
  // nobody is watching - which is the thing a reader most needs and neither page said.
  const det = calibration?.detection;
  const blind = det && det.tested > 0 ? det.tested - det.detected : 0;
  // Provisional carries over from the accuracy verdict. The percentages below are computed
  // from scores the engine itself currently rates mis-scaled, and asserting 61% in bold
  // while that caveat lives two screens away is the page believing its own output more
  // than its own measurement does.
  const provisional = isProvisional(calibration);
  // The assets' own names, without the trailing "(AdministratorAccess)" qualifier the
  // engine appends. A headline names the thing; the qualifier belongs in the detail.
  // Every target is counted: naming only the first said "2 routes are being walked into
  // payments-admin" when the second led to a customer database.
  const targets: { name: string; id: string }[] = [];
  for (const p of live) {
    const last = p.nodes?.[p.nodes.length - 1]?.name;
    const name = last ? bareName(last) : "";
    if (name && !targets.some((t) => t.name === name)) targets.push({ name, id: p.id });
  }
  const targetLink = (t: { name: string; id: string }) => (
    <button onClick={() => onOpenPath(t.id)} className="text-flag underline-offset-4 hover:underline">
      {t.name}
    </button>
  );
  return (
    <section className="flex flex-col gap-2">
      {live.length > 0 ? (
        <h1 className="max-w-[34ch] text-[22px] font-semibold leading-[1.25] tracking-[-0.02em] text-slate-900">
          {live.length} route{live.length === 1 ? " is" : "s are"} being walked
          {targets.length > 0 ? (
            <>
              {" "}into {targetLink(targets[0])}
              {targets.length === 2 ? <> and {targetLink(targets[1])}</> : null}
              {targets.length > 2 ? ` and ${targets.length - 1} other assets` : null}
            </>
          ) : null}{" "}
          right now.
        </h1>
      ) : (
        <h1 className="max-w-[34ch] text-[22px] font-semibold leading-[1.25] tracking-[-0.02em] text-slate-900">
          {reachable === 0
            ? "Nothing sensitive is reachable today."
            : `${reachable} sensitive asset${reachable === 1 ? " is" : "s are"} reachable today.`}
        </h1>
      )}

      {live.length > 0 && (
        <p className="max-w-[62ch] text-[13px] leading-relaxed">
          {testers.length > 0 ? (
            <span className="text-slate-700">
              {live.length === 1 ? "It carries" : "They carry"} a recorded verdict from{" "}
              <span className="font-medium text-slate-900">{testers.join(" and ")}</span> - so this
              traffic may be your own test, not an intruder.
            </span>
          ) : (
            <span className="text-flag">
              No test verdict is recorded against {live.length === 1 ? "it" : "them"}. Nobody has
              claimed this traffic.
            </span>
          )}
          {blind > 0 && det && (
            <span className="text-slate-700">
              {" "}Of the routes tested end to end, {det.detected} of {det.tested}{" "}
              {det.detected === 1 ? "was" : "were"} caught by detection - so a route like this one
              is likely to run{" "}
              <button onClick={onOpenAccuracy} className="font-medium text-slate-900 underline-offset-4 hover:underline">
                unseen
              </button>
              .
            </span>
          )}
        </p>
      )}

      <p className="max-w-[62ch] text-[13px] leading-relaxed text-muted">
        {live.length > 0 && reachable > 0 && (
          <>
            {reachable} sensitive asset{reachable === 1 ? " is" : "s are"} reachable in total.{" "}
          </>
        )}
        {fixes > 0 ? (
          <>
            The {fixes === 1 ? "change" : `${fixes} changes`} below close{fixes === 1 ? "s" : ""}{" "}
            <span className="font-medium text-slate-700">{closes}</span> of your{" "}
            <span className="font-medium text-slate-700">{openRoutes}</span> open route
            {openRoutes === 1 ? "" : "s"} - {Math.round(removable * 100)}% of reachable risk
            {provisional ? (
              <>
                {" "}
                <button
                  onClick={onOpenAccuracy}
                  className="underline decoration-dotted underline-offset-2 hover:text-slate-700"
                  title={`That percentage rests on scores the engine currently rates provisional, measured on ${calibration?.samples ?? 0} recorded outcomes. The ranking holds; the scale is what is uncertain.`}
                >
                  (provisional)
                </button>
              </>
            ) : null}
            .
          </>
        ) : (
          <>
            {openRoutes} route{openRoutes === 1 ? " is" : "s are"} open and no fix was generated for them.
          </>
        )}
        {worst ? (
          <>
            {" "}Worst reachable: {worst.name} at {Math.round(worst.compromiseProbability * 100)}%
            {/* The interval beside the number it qualifies. It used to be a section on the
                accuracy page, reachable only by someone who already doubted the figure. */}
            {worst.ciHigh - worst.ciLow >= 0.1 && (
              <span className="tabular-nums" title="The simulation's 95% interval for this asset">
                {" "}({Math.round(worst.ciLow * 100)}-{Math.round(worst.ciHigh * 100)}%)
              </span>
            )}
            . <InfoTip text={riskBandNote(risk)} />
          </>
        ) : null}
        {delta !== 0 ? (
          <>
            {" "}
            {Math.abs(delta)} {delta > 0 ? "more" : "fewer"} than the last analysis.
          </>
        ) : null}
      </p>
    </section>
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
              <ZapIcon className="mt-[3px] h-3.5 w-3.5 shrink-0 text-flag" aria-label="being walked in runtime" />
            )}
            <TargetIcon path={path} className="mt-[4px]" />
            <NodeName name={to} className="min-w-0 break-words" />
          </span>
          <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted">
            <StatusPill status={routeStatus(path)} />
            <span className="break-words">
              {path.directAccess ? <>open to anyone · direct access</> : <>from <NodeName name={from} /></>}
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
            {Math.round(path.score * 100)}%
          </span>
        )}
      </button>
    </li>
  );
}
function AccuracyCard({ calibration, onOpen }: { calibration?: Calibration; onOpen: () => void }) {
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
      <div className="text-[12px] text-muted">How accurate are the scores?</div>
      <div className={`mt-1.5 text-[17px] font-semibold leading-none ${provisional ? "" : "capitalize"} ${tone}`}>
        {provisional ? "Not enough outcomes yet" : verdict.replace(/-/g, " ")}
      </div>
      <div className="mt-1.5 text-[12px] text-muted">
        {!has
          ? "no outcomes recorded yet · see how →"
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
function DetectionCard({ detection }: { detection: NonNullable<Calibration["detection"]> }) {
  const unseen = detection.tested - detection.detected;
  return (
    <div
      className="min-w-0 rounded-2xl border border-edge bg-panel px-4 py-3.5"
      title="Of the routes a red-team or BAS run confirmed exploitable and that carried a detection report, how many were caught or blocked."
    >
      <div className="text-[12px] text-muted">What detection caught</div>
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

function ViolationCard({ count, violations }: { count: number; violations: Dashboard["invariantViolations"] }) {
  const ids = [...new Set(violations.map((v) => v.invariantId))].slice(0, 3).join(", ");
  return (
    // Amber now means "New" in the status channel, so it cannot also mean "warning"
    // here - that overload is what made colour unreadable across the page. This is a
    // fact about the estate, not an alarm: it gets the same quiet card as everything
    // else, and earns attention by its number rather than by its border.
    // min-w-0: a grid item is as wide as its longest unbreakable line by default, and the
    // truncated id list below is one - it pushed both cards past a phone's edge.
    <div className="min-w-0 rounded-2xl border border-edge bg-panel px-4 py-3.5">
      <div className="text-[12px] text-muted">Policy invariants broken</div>
      <div className="mt-1.5 text-[17px] font-semibold leading-none text-slate-900">{count}</div>
      <div className="mt-1.5 truncate text-[12px] text-muted">{ids}</div>
    </div>
  );
}

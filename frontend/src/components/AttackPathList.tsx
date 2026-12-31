import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { AttackPath } from "../api/client";
import { plainKey } from "../keyboard";
import RouteActions, { type OpenMode } from "./RouteActions";
import { useReadOnly } from "../auth/readOnly";
import { ChevronRightIcon, ZapIcon } from "./icons";
import { decidedBefore, groupByTarget, routeStatus } from "./routeChannels";
import { chance, namesakes } from "./pathLanguage";
import { AssetName, RouteStart, StatusPill, TargetIcon } from "./routeChannelViews";
import Button from "./ui/Button";

interface Props {
  paths: AttackPath[];
  selectedId: string | null;
  onSelect: (p: AttackPath) => void;
  // Called after a row action changed something server-side, so the queue reflects the
  // new state immediately rather than at the next poll.
  onChanged?: () => void;
  // j and k: the selection moves without the scroll a click does on a phone. Enter on the
  // focused line opens it as a click does. Absent, they select as a click would.
  onMove?: (p: AttackPath) => void;
  // How many routes are open, and suppressed, in all - those not given here included. null:
  // there may be more, and nobody counted them.
  open?: number | null;
  suppressed?: number | null;
  // Loads the next routes. Without it, every route is here.
  onMore?: () => void;
  loadingMore?: boolean;
  moreFailed?: string | null; // why the last press of its button brought none
}

// A key press asking one line to open its actions. The nonce remounts that line's actions,
// so pressing the key again opens them again.
interface ActionRequest {
  id: string;
  mode: OpenMode;
  nonce: number;
}

function scoreTone(score: number): string {
  if (score >= 0.3) return "bg-red-500/15 text-flag";
  if (score >= 0.1) return "bg-amber-500/15 text-amber-800";
  return "bg-slate-500/15 text-slate-600";
}

// The list arrives sorted by composite priority, not by exploit score. Those two disagree
// often (a 90% score can sit below a 55% one, because priority also weighs blast radius,
// runtime confirmation and exposure) - so a row leads with the priority and its band, and
// the exploit score lives in the detail. The score takes the headline slot only from an
// older backend that sends no priority, because then it is what orders the list.
//
// Rows are grouped by the sensitive asset they reach (see groupByTarget): a group is one
// thing you stand to lose, its lines the ways in, most urgent first.

export default function AttackPathList({ paths, selectedId, onSelect, onChanged, onMove, open, suppressed, onMore, loadingMore, moreFailed }: Props) {
  const readOnly = useReadOnly();
  const uid = useId();
  const list = useRef<HTMLDivElement>(null);
  const [request, setRequest] = useState<ActionRequest | null>(null);

  // The queue from the keyboard: j and k move down and up the lines as they are drawn
  // (asset groups in order, then the refuted ones when that section is open), t and a open
  // the selected line's Triage and Assign. Never while typing, with a modifier held, or
  // inside a dialog (see plainKey).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!plainKey(e) || e.shiftKey) return;
      const lines = Array.from(list.current?.querySelectorAll<HTMLButtonElement>("button[data-route-id]") ?? []);
      if (e.key === "j" || e.key === "k") {
        if (lines.length === 0) return;
        const at = lines.findIndex((b) => b.dataset.routeId === selectedId);
        const step = e.key === "j" ? 1 : -1;
        const next = at < 0 ? (step > 0 ? 0 : lines.length - 1) : Math.min(lines.length - 1, Math.max(0, at + step));
        const p = paths.find((x) => x.id === lines[next].dataset.routeId);
        if (!p) return;
        e.preventDefault();
        (onMove ?? onSelect)(p);
        lines[next].focus();
      } else if ((e.key === "t" || e.key === "a") && !readOnly && selectedId) {
        const line = lines.find((b) => b.dataset.routeId === selectedId);
        if (!line) return;
        e.preventDefault();
        line.scrollIntoView?.({ block: "nearest" });
        setRequest({ id: selectedId, mode: e.key === "t" ? "triage" : "assign", nonce: Date.now() });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [paths, selectedId, onSelect, onMove, readOnly]);
  // The reader's last open/close of the refuted section, and the route chosen when they
  // made it. Their choice holds while they move around the list; a refuted route chosen
  // afresh - a link to it, a click from Today - opens the section, since a selection hidden
  // in a closed section reads as nothing happening.
  const [refutedToggle, setRefutedToggle] = useState<{ open: boolean; at: string | null } | null>(null);

  // Two of one name read alike, in a heading or at the start of a line.
  const among = useMemo(() => namesakes(paths.flatMap((p) => [p.nodes[0], p.nodes[p.nodes.length - 1]])), [paths]);

  // Where the list stops, when that is not where the routes end.
  const end = onMore && (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-1 py-1.5 text-[12px] text-slate-600">
      <p className="min-w-0 flex-1">{whereItStops(paths, open, suppressed)}</p>
      <Button variant="secondary" size="sm" onClick={onMore} disabled={loadingMore}>
        {loadingMore ? "Loading…" : "Show 100 more"}
      </Button>
      {moreFailed && (
        <p role="alert" className="w-full break-words text-flag">
          The next routes could not be loaded: {moreFailed}
        </p>
      )}
    </div>
  );

  if (paths.length === 0) {
    return (
      <div className="rounded-xl border border-edge bg-panel shadow-card p-4 text-sm text-slate-500">
        {end ?? whyEmpty(suppressed)}
      </div>
    );
  }

  const { groups, refuted } = groupByTarget(paths);
  const selectedRefuted = refuted.some((p) => p.id === selectedId);
  const showRefuted = selectedRefuted
    ? refutedToggle?.at === selectedId
      ? refutedToggle.open
      : true
    : (refutedToggle?.open ?? false);
  const line = (p: AttackPath, withTarget: boolean) => (
    <li key={p.id}>
      <RouteLine
        path={p}
        selected={p.id === selectedId}
        withTarget={withTarget}
        among={among}
        readOnly={!!readOnly}
        onSelect={onSelect}
        onChanged={onChanged}
        request={request?.id === p.id ? request : null}
      />
    </li>
  );

  return (
    <div ref={list} className="flex flex-col gap-2">
      {groups.map((g, i) => {
        const headingId = `${uid}-asset-${i}`;
        const holdsSelection = g.routes.some((p) => p.id === selectedId);
        return (
          <section
            key={g.key}
            aria-labelledby={headingId}
            className={`rounded-xl border bg-panel transition ${
              holdsSelection ? "border-accent/60 shadow-lift" : "border-edge"
            }`}
          >
            <h3 id={headingId} className="flex items-start gap-2.5 px-3.5 pt-3 text-[14px] font-medium leading-snug text-slate-800">
              <span className="grid h-6 w-6 shrink-0 place-items-center rounded-md bg-ink text-[12px] font-bold tabular-nums text-slate-500">
                {i + 1}
              </span>
              <TargetIcon path={g.routes[0]} className="mt-[5px]" />
              {/* Never truncated: "(AdministratorAccess)" is what makes it serious. */}
              <span className="min-w-0 flex-1 break-words pt-[2px]">
                <AssetName asset={g.target} among={among} />
              </span>
              {(g.routes.length > 1 || onMore) && (
                <span className="shrink-0 pt-[3px] text-[12px] font-normal text-muted">
                  {g.routes.length} {g.routes.length === 1 ? "route" : "routes"}
                  {onMore && " or more"}
                </span>
              )}
            </h3>
            <ul className="mt-1 flex flex-col gap-0.5 px-1.5 pb-1.5">{g.routes.map((p) => line(p, false))}</ul>
          </section>
        );
      })}

      {refuted.length > 0 && (
        // Set apart and quieter, not hidden: a refuted route is evidence against the engine,
        // and the place to act on it is here - suppress it as a false positive, or re-test.
        <section aria-labelledby={`${uid}-refuted`} className="mt-2">
          <h3 id={`${uid}-refuted`}>
            <button
              type="button"
              aria-expanded={showRefuted}
              aria-controls={`${uid}-refuted-list`}
              onClick={() => setRefutedToggle({ open: !showRefuted, at: selectedId })}
              className="flex w-full items-center gap-1.5 rounded-md px-1 py-1.5 text-left text-[12px] font-medium text-slate-500 transition hover:text-slate-700"
            >
              <ChevronRightIcon className={`h-3.5 w-3.5 transition ${showRefuted ? "rotate-90" : ""}`} />
              Refuted by tests ({refuted.length}{onMore && " or more"})
              <span className="font-normal text-muted">- a tester could not walk these</span>
            </button>
          </h3>
          {showRefuted && (
            <ul id={`${uid}-refuted-list`} className="mt-1 flex flex-col gap-1 rounded-xl border border-edge bg-panel p-1.5">
              {refuted.map((p) => line(p, true))}
            </ul>
          )}
        </section>
      )}
      {end}
    </div>
  );
}

function whyEmpty(suppressed?: number | null): string {
  if (!suppressed && suppressed !== null) return "No route is open.";
  if (suppressed === 1) return 'The only route is suppressed. Tick "Show suppressed" to see it.';
  return `All ${suppressed === null ? "" : `${suppressed} `}routes are suppressed. Tick "Show suppressed" to see them.`;
}

// whereItStops says how much of the ranking the list shows.
function whereItStops(paths: AttackPath[], open: number | null = 0, suppressed: number | null = 0): string {
  const off = paths.filter((p) => p.suppressed).length;
  const on = paths.length - off;
  const parts: string[] = [];
  if (open === null || open > on) {
    if (on === 0) parts.push(`The first routes are all suppressed. Open ones ${open === null ? "may " : ""}come after them.`);
    else if (open === null) parts.push(`Listed: the ${on} most urgent open routes. There may be more.`);
    else parts.push(`Listed: the ${on} most urgent of ${open} open routes.`);
  }
  if (off > 0 && suppressed === null) parts.push(`Listed: the first ${off} suppressed routes. There may be more.`);
  else if (off > 0 && suppressed !== null && suppressed > off) parts.push(`Listed: ${off} of ${suppressed} suppressed routes.`);
  return parts.join(" ");
}

function RouteLine({
  path: p,
  selected,
  withTarget,
  among,
  readOnly,
  onSelect,
  onChanged,
  request,
}: {
  path: AttackPath;
  selected: boolean;
  // Inside an asset group the heading names the target; set apart (refuted) it is named here.
  withTarget: boolean;
  among: Set<string>;
  readOnly: boolean;
  onSelect: (p: AttackPath) => void;
  onChanged?: () => void;
  // A t or a pressed on the list while this line was selected.
  request: ActionRequest | null;
}) {
  const target = p.nodes[p.nodes.length - 1];
  // A suppressed line is quieter by its colour. Not by an opacity: that takes the contrast of
  // everything on it down, its status included.
  const ink = p.suppressed ? "text-muted" : "text-slate-700";
  return (
    <div
      className={`group/row relative rounded-lg transition ${
        selected ? "bg-accent/6 ring-1 ring-accent/50" : "hover:bg-panel-2/60"
      }`}
    >
      <button
        type="button"
        data-route-id={p.id}
        aria-current={selected ? "true" : undefined}
        onClick={() => onSelect(p)}
        className="w-full px-2 py-2 text-left"
      >
        {withTarget ? (
          <span className={`mb-1 flex items-start gap-1.5 text-[13px] font-medium leading-snug ${ink}`}>
            <TargetIcon path={p} className="mt-[4px]" />
            <span className="min-w-0 break-words">
              <AssetName asset={target} among={among} />
            </span>
          </span>
        ) : (
          // The heading carries the target for the eye; the button still needs it for the
          // ear, or every line in a group is announced as the same "from edge-alb". The comma
          // and the space outside the span: a trailing space inside it is dropped from the
          // accessible name, which then read "account-adminfrom edge-alb".
          <>
            <span className="sr-only">{target?.name},</span>{" "}
          </>
        )}
        <span className="flex items-start gap-2">
          <span className={`flex min-w-0 flex-1 items-start gap-1.5 text-[13px] leading-snug ${ink}`}>
            {p.runtimeConfirmed && (
              <ZapIcon className="mt-[2px] h-3.5 w-3.5 shrink-0 text-flag" role="img" aria-hidden={false} aria-label="runtime alert on this route" />
            )}
            <span className="min-w-0 break-words">
              <RouteStart route={p} among={among} />
            </span>
          </span>
          {p.priority != null ? (
            <span
              className="shrink-0 text-right"
              title={
                `Triage priority ${p.priority.toFixed(0)}/100 - this is what ranks the list` +
                (p.priorityFactors && p.priorityFactors.length ? `: ${p.priorityFactors.join(" · ")}` : "")
              }
            >
              <span className={`block text-[15px] font-semibold leading-none tabular-nums ${p.suppressed ? ink : "text-slate-900"}`}>
                {p.priority.toFixed(0)}
              </span>
              <span className="mt-0.5 block text-[12px] font-semibold text-muted">
                {p.priorityLabel ?? "priority"}
              </span>
            </span>
          ) : (
            <span className={`shrink-0 rounded-md px-2 py-0.5 text-xs font-semibold tabular-nums ${scoreTone(p.score)}`}>
              {chance(p.score)}
            </span>
          )}
        </span>
        {!p.ticket && !p.suppressed && decidedBefore(p).map(({ text }) => (
          <span key={text} className="mt-0.5 block text-[12px] text-slate-600">{text}</span>
        ))}
        {/* The lifecycle on a line of its own, so the actions below can overlay its empty
            right end instead of reserving width every line would pay for. */}
        <span className="mt-1 flex">
          <StatusPill status={routeStatus(p)} />
        </span>
      </button>
      {/* Actions sit OUTSIDE the line's button - a button cannot contain buttons, and nesting
          them made the whole row one hit target where a "Triage" click also selected the
          route. Not offered at all when this tab cannot write: they reveal on hover, and a
          control that appears only to refuse is noise in a list. The detail panel still
          shows its actions, disabled, with the reason. */}
      {!readOnly && (
        <div className="absolute bottom-1.5 right-2 flex justify-end">
          <RouteActions
            key={request?.nonce ?? "idle"}
            path={p}
            initialMode={request?.mode}
            onChanged={() => onChanged?.()}
          />
        </div>
      )}
    </div>
  );
}

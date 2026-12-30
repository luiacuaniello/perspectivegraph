import { useEffect, useRef, useState } from "react";
import { createSuppression, createTicket, type AttackPath, type SuppressionReason } from "../api/client";
import { store, stored } from "../stored";
import { REASONS, routeLabel } from "./routeChannels";

// Acting from the row - the other half of the console idea.
//
// Before this the list could only inform: every action lived in the detail panel, so
// triaging ten routes meant ten round trips out of the queue and back. These act in
// place, and because they are what MOVES a route through its lifecycle, they are what
// makes the status channel worth having: a row you assign turns "Fixing" under your
// cursor.
//
// Two steps, always. Both of these are consequential - suppressing hides a finding from
// the board, opening a ticket puts a name against it - so the first click reveals the
// options and the second commits. That is not friction for its own sake: a one-click
// suppress in a dense list is a mis-click away from silently hiding a live route.
//
// Revealed on hover and on keyboard focus. `focus-within` matters more than hover here:
// an action you can only reach with a mouse is not an action for someone tabbing the
// queue. The list's t and a keys open them too (see AttackPathList), as the first of the
// two steps: the options appear, and nothing is saved until one is chosen.

type Mode = "idle" | "triage" | "assign";

export type OpenMode = Exclude<Mode, "idle">;

// Remembered so that the second route does not ask again: a display name, not a credential.
// Two of them, as who accepts a risk is seldom who got the last ticket. And always in the
// field, so nobody records a decision under a name they do not see.
const NAME_KEY: Record<OpenMode, string> = { triage: "pg-decided-by", assign: "pg-owner" };

// How long a decision from the row holds, as the form on the route's page proposes.
const DECISION_DAYS = 30;

export default function RouteActions({
  path,
  onChanged,
  initialMode,
}: {
  path: AttackPath;
  onChanged: () => void;
  // Set when a key on the list opened these options. The list remounts the component for
  // each key press, so this is read once, as the first click would have set it.
  initialMode?: OpenMode;
}) {
  const [mode, setMode] = useState<Mode>(initialMode ?? "idle");
  const group = useRef<HTMLDivElement>(null);
  // Opened from the keyboard, the options take the focus: the name field while it is empty
  // (it focuses itself), otherwise the group, from which Tab reaches the field and the
  // options. Not the first option itself: Enter on "Accept risk" a moment after "t" is the
  // two-step rule reduced to one hurried keystroke.
  useEffect(() => {
    if (initialMode && !group.current?.contains(document.activeElement)) group.current?.focus();
  }, [initialMode]);
  // Read when the options open, not before: another row may have stored it since.
  const [owner, setOwner] = useState(() => (initialMode && stored(NAME_KEY[initialMode])) || "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const route = routeLabel(path);
  const open = (m: OpenMode) => {
    setOwner(stored(NAME_KEY[m]) ?? "");
    setMode(m);
  };
  const close = () => {
    setMode("idle");
    setErr(null);
  };

  const suppress = async (reason: SuppressionReason) => {
    const name = owner.trim();
    // The API requires an owner, and it is right to: a suppression is somebody deciding
    // this exposure is acceptable, and a decision with no name on it is how a finding
    // disappears with nobody answerable for it. An earlier version of this defaulted to
    // "unattributed" to save a keystroke, which quietly defeated that control.
    if (!name) {
      setErr("who is accepting this? a suppression needs a name against it");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await createSuppression({ pathId: path.id, reason, owner: name, ttlDays: DECISION_DAYS });
      store(NAME_KEY.triage, name);
      close();
      onChanged();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "could not suppress");
    } finally {
      setBusy(false);
    }
  };

  const assign = async () => {
    if (busy) return;
    const name = owner.trim();
    if (!name) {
      setErr("a name is required - a ticket nobody owns is a ticket nobody does");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const ticket = await createTicket({ pathId: path.id, owner: name, route });
      store(NAME_KEY.assign, name);
      // A route has one open ticket: asked for another, the engine gives back that one.
      if (ticket.owner === name) close();
      else setErr(`already ticketed to ${ticket.owner} - close that ticket on the route's page to hand it over`);
      onChanged();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "could not open a ticket");
    } finally {
      setBusy(false);
    }
  };

  // Stop a click on the controls from also selecting the row underneath.
  const swallow = (e: React.MouseEvent | React.KeyboardEvent) => e.stopPropagation();

  if (mode === "idle") {
    return (
      <div
        className="flex shrink-0 items-center gap-1 opacity-0 transition group-hover/row:opacity-100 group-focus-within/row:opacity-100 pointer-coarse:opacity-100"
        onClick={swallow}
      >
        <RowButton onClick={() => open("triage")} title="Triage this route: accept, dismiss or note a control">
          Triage
        </RowButton>
        <RowButton
          onClick={() => open("assign")}
          title={path.ticket ? "This route has an open ticket" : "Open an owned remediation ticket for this route"}
        >
          {path.ticket ? `Ticketed · ${path.ticket.owner}` : "Assign"}
        </RowButton>
      </div>
    );
  }

  return (
    <div
      ref={group}
      role="group"
      aria-label={mode === "triage" ? `Triage ${route}` : `Assign ${route}`}
      tabIndex={-1}
      onKeyDown={(e) => e.key === "Escape" && close()}
      className="flex shrink-0 flex-wrap items-center justify-end gap-1 rounded-md bg-panel p-1 outline-hidden focus-visible:ring-1 focus-visible:ring-accent/60"
      onClick={swallow}
    >
      {mode === "triage" ? (
        <>
          <input
            autoFocus={!owner}
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            onKeyDown={(e) => e.key === "Escape" && close()}
            placeholder="your name"
            aria-label="Who is accepting this"
            className="w-24 rounded-md border border-edge bg-panel px-1.5 py-0.5 text-[12px] text-slate-900 outline-none focus:border-accent"
          />
          <span className="text-[12px] text-slate-600">for {DECISION_DAYS} days:</span>
          {REASONS.map((r) => (
            <RowButton
              key={r.value}
              onClick={() => void suppress(r.value)}
              title={`${r.hint} The route is back on the board after ${DECISION_DAYS} days. For another time, use its page.`}
              disabled={busy}
            >
              {r.label}
            </RowButton>
          ))}
        </>
      ) : (
        <>
          <input
            autoFocus
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void assign();
              if (e.key === "Escape") close();
            }}
            placeholder="owner"
            aria-label="Ticket owner"
            className="w-24 rounded-md border border-edge bg-panel px-1.5 py-0.5 text-[12px] text-slate-900 outline-none focus:border-accent"
          />
          <RowButton onClick={() => void assign()} disabled={busy} title="Open the ticket">
            {busy ? "…" : "Open"}
          </RowButton>
        </>
      )}
      <RowButton onClick={close} title="Cancel">
        ✕
      </RowButton>
      {err && <span role="alert" className="w-full text-right text-[12px] text-flag">{err}</span>}
    </div>
  );
}

function RowButton({
  children,
  onClick,
  title,
  disabled,
}: {
  children: React.ReactNode;
  onClick: () => void;
  title: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      disabled={disabled}
      className="rounded-md border border-edge bg-panel px-1.5 py-0.5 text-[12px] text-slate-700 transition hover:border-accent hover:text-accent disabled:opacity-50"
    >
      {children}
    </button>
  );
}

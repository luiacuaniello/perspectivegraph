import { useEffect, useState } from "react";
import { closeTicket, fetchTickets, humanDuration, trouble, type ListedTicket } from "../api/client";
import { useReadOnly } from "../auth/readOnly";
import InfoTip from "./InfoTip";
import Button from "./ui/Button";

const SHOWN = 5;

// First the tickets that look done, by what became of their route.
const rank = (t: ListedTicket) => (t.routeState === "resolved" ? 0 : t.routeState === "unlisted" ? 1 : 2);

const since = (iso?: string) => humanDuration(Math.max(0, Date.now() - new Date(iso ?? "").getTime()) / 1000);

// OpenTickets lists the open tickets, also those whose route is gone. A route's page is where a
// ticket is opened, and that page goes as soon as the fix works: the ticket stayed open, on no
// page. asOf is the dashboard's data: whenever that is new, the list is read again.
export default function OpenTickets({
  asOf,
  app,
  onOpenPath,
  onChanged,
}: {
  asOf: unknown;
  app: string;
  onOpenPath: (id: string) => void;
  onChanged: () => void;
}) {
  const readOnly = useReadOnly();
  const [tickets, setTickets] = useState<ListedTicket[]>([]);
  const [closing, setClosing] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    fetchTickets()
      .then((b) => {
        if (!alive) return;
        setTickets(b.tickets.filter((t) => t.status === "open").sort((a, z) => rank(a) - rank(z)));
        setErr(null);
      })
      .catch((e) => alive && setErr(`The open tickets cannot be read: ${trouble(e)}`));
    return () => {
      alive = false;
    };
  }, [asOf]);

  const close = (id: string) => {
    setClosing(id);
    closeTicket(id)
      .then(() => {
        setTickets((list) => list.filter((t) => t.id !== id));
        setErr(null);
        onChanged();
      })
      .catch((e) => setErr(trouble(e)))
      .finally(() => setClosing(null));
  };

  if (tickets.length === 0 && !err) return null;
  return (
    <section>
      <div className="mb-2 flex items-baseline justify-between">
        <h2 className="flex items-center gap-1 text-[13px] font-medium text-slate-700">
          Open tickets
          <InfoTip text="Nothing closes a ticket by itself. Close it here when the work is done: its route leaves the attack paths as soon as the fix works." />
          {app && <span className="font-normal text-muted">of all applications</span>}
        </h2>
        {tickets.length > SHOWN && (
          <button onClick={() => setAll(!all)} className="text-xs text-slate-500 transition hover:text-slate-700">
            {all ? "show fewer" : `show all (${tickets.length})`}
          </button>
        )}
      </div>
      {err && (
        <p role="alert" className="mb-2 text-[12px] text-flag">
          {err}
        </p>
      )}
      <ul className="flex flex-col gap-1.5">
        {tickets.slice(0, all ? undefined : SHOWN).map((t) => {
          const gone = rank(t) < 2;
          const route = t.route || t.title || t.pathId;
          return (
            <li key={t.id} className="flex items-center gap-3 rounded-xl border border-edge bg-panel px-4 py-2.5">
              <div className="min-w-0 flex-1">
                {gone ? (
                  <span className="break-words text-[13px] text-slate-800">{route}</span>
                ) : (
                  <button
                    onClick={() => onOpenPath(t.pathId)}
                    className="break-words text-left text-[13px] text-slate-800 underline-offset-4 hover:underline"
                  >
                    {route}
                  </button>
                )}
                <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted">
                  {t.routeState === "resolved" && (
                    <span className="font-semibold text-emerald-700">
                      Route resolved{t.routeResolvedAt && ` ${since(t.routeResolvedAt)} ago`}
                    </span>
                  )}
                  {t.routeState === "unlisted" && (
                    <span
                      className="font-semibold text-slate-700"
                      title="It may have been fixed, or a likelier route between the same two assets may have taken its place."
                    >
                      Route not listed now
                    </span>
                  )}
                  <span className="break-words">
                    {t.owner} · opened {since(t.createdAt)} ago
                  </span>
                  {t.externalUrl && (
                    <a href={t.externalUrl} target="_blank" rel="noreferrer" className="underline">
                      open ↗
                    </a>
                  )}
                  {t.sendError && <span className="text-flag">Not sent to the tracker: {t.sendError}</span>}
                </p>
              </div>
              <Button
                onClick={() => close(t.id)}
                disabled={closing !== null || !!readOnly}
                title={readOnly ?? undefined}
                aria-label={`Close the ticket of ${t.owner} on ${route}`}
              >
                {closing === t.id ? "…" : "Close"}
              </Button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

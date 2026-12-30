import { useState } from "react";
import { setSingleKeys, singleKeysOn } from "../keyboard";
import Modal from "./ui/Modal";

// What the keyboard does, opened with "?". The keys are few on purpose: moving through the
// route queue and acting on a route are the jobs done thirty times in a row, and the rest
// of the page is a click away. Triage and Assign keep their second step from the keyboard
// too: the key shows the options, and nothing is saved until one is chosen.

const ANYWHERE: [string[], string][] = [
  [["⌘", "K"], "Search assets and findings (Ctrl K on Windows and Linux)"],
  [["?"], "Show these shortcuts"],
  [["Esc"], "Close the search or this window"],
];

const ON_THE_LIST: [string[], string][] = [
  [["j"], "Next route"],
  [["k"], "Previous route"],
  [["Enter"], "Open the route's detail"],
  [["t"], "Triage it: accept the risk, mark it a false positive, or note a control"],
  [["a"], "Assign it: open a ticket with an owner"],
];

export default function ShortcutsDialog({ onClose }: { onClose: () => void }) {
  const [on, setOn] = useState(singleKeysOn);

  return (
    <Modal labelledBy="shortcuts-title" className="max-w-md p-5" closeKey="?" onClose={onClose}>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 id="shortcuts-title" className="text-[15px] font-semibold text-slate-900">
          Keyboard shortcuts
        </h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close the keyboard shortcuts"
          className="rounded border border-edge px-1.5 py-0.5 text-[12px] text-slate-500 transition hover:border-accent hover:text-accent"
        >
          esc
        </button>
      </div>
      <Keys title="Anywhere" rows={ANYWHERE} />
      <Keys title="On the attack paths list" rows={ON_THE_LIST} />
      <p className="mt-3 text-[12px] leading-snug text-muted">
        Triage and Assign still take a second step: the key shows the options, and nothing is saved until you choose one.
      </p>
      <label className="mt-3 flex cursor-pointer items-start gap-2 border-t border-edge pt-3 text-[13px] text-slate-700">
        <input
          type="checkbox"
          checked={on}
          onChange={(e) => {
            setSingleKeys(e.target.checked);
            setOn(e.target.checked);
          }}
          className="mt-0.5 accent-slate-600"
        />
        <span>
          Use the keys j, k, t, a and ?
          <span className="block text-[12px] text-muted">
            Switch them off if you speak to the computer, or press keys by mistake. This window then opens from the
            link above the list of routes.
          </span>
        </span>
      </label>
    </Modal>
  );
}

function Keys({ title, rows }: { title: string; rows: [string[], string][] }) {
  return (
    <section className="mt-3 first-of-type:mt-0">
      <h3 className="text-[12px] font-semibold text-muted">{title}</h3>
      <dl className="mt-1.5 grid grid-cols-[auto_1fr] items-baseline gap-x-4 gap-y-1.5">
        {rows.map(([keys, what]) => (
          <div key={what} className="contents">
            <dt className="flex gap-1">
              {keys.map((k) => (
                <kbd
                  key={k}
                  className="min-w-6 rounded border border-edge bg-ink px-1.5 py-0.5 text-center text-[12px] tabular-nums text-slate-700"
                >
                  {k}
                </kbd>
              ))}
            </dt>
            <dd className="text-[13px] leading-snug text-slate-700">{what}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

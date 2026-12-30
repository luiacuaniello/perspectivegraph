import { GemIcon, GlobeIcon, ShieldIcon } from "./icons";
import { named, type Headline } from "./todayHeadline";

// Shown on first run when the graph is empty: instead of a blank dashboard, tell
// a newcomer exactly what this does and the one command that lights it up. For a reader whose
// access is limited to some applications it is empty when the engine has none of them, and the
// sample data would be the wrong advice.
export default function EmptyState({ apps }: { apps: string[] }) {
  if (apps.length > 0) {
    return (
      <div className="grid h-full place-items-center">
        <div className="max-w-xl rounded-2xl border border-edge bg-panel shadow-card p-8 text-center">
          <h2 className="text-lg font-semibold text-slate-900">Nothing here that you can see</h2>
          <p className="mx-auto mt-2 max-w-md break-words text-[13px] leading-relaxed text-slate-600">
            Nothing in the engine belongs to {named(apps, apps.length)}, the application{apps.length === 1 ? "" : "s"} your
            access is limited to. Either no scan of {apps.length === 1 ? "it" : "them"} has arrived yet, or the name in your
            access is not the one in the scans. Ask whoever gave you the access.
          </p>
        </div>
      </div>
    );
  }
  return (
    <div className="grid h-full place-items-center">
      <div className="max-w-xl rounded-2xl border border-edge bg-panel shadow-card p-8 text-center">
        <span className="mx-auto mb-4 grid h-12 w-12 place-items-center rounded-2xl bg-accent/12 text-accent">
          <ShieldIcon className="h-6 w-6" />
        </span>
        <h2 className="text-lg font-semibold text-slate-900">No data yet - let’s light it up</h2>
        <p className="mx-auto mt-2 max-w-md text-[13px] leading-relaxed text-slate-600">
          PerspectiveGraph correlates the output of the scanners you already run into{" "}
          <span className="font-medium text-slate-800">reachable attack paths</span> - from{" "}
          <GlobeIcon className="inline h-3.5 w-3.5 text-accent align-[-2px]" /> internet exposure to{" "}
          <GemIcon className="inline h-3.5 w-3.5 text-amber-700 align-[-2px]" /> your sensitive assets.
        </p>

        <div className="mt-5 rounded-xl bg-ink px-4 py-3 text-left">
          <div className="mb-1 text-[12px] font-medium text-muted">
            Feed the sample data
          </div>
          <code className="block font-mono text-[13px] text-slate-700">make seed</code>
          <code className="mt-1 block font-mono text-[12px] text-slate-500">
            make seed-discovery <span className="text-slate-500"># + Kubernetes, cloud network &amp; IAM privesc</span>
          </code>
        </div>

        <p className="mt-4 text-[12px] text-slate-500">
          Paths appear within one analysis cycle (~30s) - this page refreshes itself.
        </p>
      </div>
    </div>
  );
}

// What stands in the place of a route when there is none: the same answer as on Today.
export function NoRoute({ says }: { says: Headline }) {
  return (
    <>
      <p className="font-medium text-slate-900">{says.title.map((w) => (typeof w === "string" ? w : w.name))}</p>
      <p className="mt-1">
        <Because says={says} />
      </p>
    </>
  );
}

// The reason under a headline, and where the manual says what to do about it.
export function Because({ says }: { says: Headline }) {
  return (
    <>
      {says.text}
      {says.help && (
        <>
          {" "}
          <a
            href={says.help.href}
            target="_blank"
            rel="noopener noreferrer"
            className="font-medium text-accent underline-offset-4 hover:underline"
          >
            {says.help.label}
          </a>
        </>
      )}
    </>
  );
}

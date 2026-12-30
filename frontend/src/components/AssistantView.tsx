import { useState } from "react";
import { aiQuery, aiSummary, type AIAnswer } from "../api/client";
import { ModelAttribution } from "./ModelAttribution";

// AssistantView is the AI-native surface: a board-level executive summary and a
// natural-language Q&A over the current attack-path graph. Both are answered by the
// model set on the engine, grounded in the live data the backend already has.
export default function AssistantView({ model }: { model?: string | null }) {
  const [summary, setSummary] = useState<AIAnswer | null>(null);
  const [summaryBusy, setSummaryBusy] = useState(false);
  const [summaryErr, setSummaryErr] = useState<string | null>(null);

  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<AIAnswer | null>(null);
  const [answerBusy, setAnswerBusy] = useState(false);
  const [answerErr, setAnswerErr] = useState<string | null>(null);

  const runSummary = () => {
    setSummaryBusy(true);
    setSummaryErr(null);
    aiSummary()
      .then(setSummary)
      .catch((e) => setSummaryErr(String(e.message ?? e)))
      .finally(() => setSummaryBusy(false));
  };

  const ask = () => {
    const q = question.trim();
    if (!q) return;
    setAnswerBusy(true);
    setAnswerErr(null);
    setAnswer(null);
    aiQuery(q)
      .then(setAnswer)
      .catch((e) => setAnswerErr(String(e.message ?? e)))
      .finally(() => setAnswerBusy(false));
  };

  return (
    // No heading or side padding of its own: the page header above already names the view,
    // and the content column already has the page's gutter - both were doubled here.
    <div className="flex flex-col gap-4 pb-10">
      {/* Kept even though the header describes the view: it is the disclosure that attack-path
          data leaves the engine on every call, and to which model it goes. */}
      <p className="text-[13px] text-slate-500">
        Answers are written by{" "}
        {model ? <span className="font-medium text-slate-600">{model}</span> : "the model set on this engine"} and
        grounded in your current attack paths - the data leaves the engine on each call (audited).
      </p>

      {/* Executive summary */}
      <section className="rounded-xl border border-edge bg-panel p-5 shadow-card">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-[15px] font-semibold text-slate-800">Executive summary</h3>
          <button
            onClick={runSummary}
            disabled={summaryBusy}
            className="rounded-lg bg-accent px-3 py-1.5 text-[13px] font-medium text-panel transition hover:opacity-90 disabled:opacity-60"
          >
            {summaryBusy ? "Generating…" : summary ? "Regenerate" : "Generate"}
          </button>
        </div>
        <p className="mt-1 text-[12px] text-slate-500">A board-ready brief of the current posture.</p>
        {summaryErr && <p className="mt-3 text-[13px] text-flag">{summaryErr}</p>}
        {summary && (
          <>
            <p className="mt-3 whitespace-pre-wrap text-[14px] leading-relaxed text-slate-700">{summary.answer}</p>
            <ModelAttribution answer={summary} />
          </>
        )}
      </section>

      {/* Natural-language Q&A */}
      <section className="rounded-xl border border-edge bg-panel p-5 shadow-card">
        <h3 className="text-[15px] font-semibold text-slate-800">Ask about your attack surface</h3>
        <p className="mt-1 text-[12px] text-slate-500">
          e.g. <span className="text-slate-600">"which internet-exposed path reaches customer PII fastest?"</span>
        </p>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && ask()}
            placeholder="Ask a question about the graph…"
            className="min-w-[16rem] flex-1 rounded-lg border border-edge bg-ink px-3 py-2 text-sm text-slate-800 outline-hidden focus:border-accent"
          />
          <button
            onClick={ask}
            disabled={answerBusy || !question.trim()}
            className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-panel transition hover:opacity-90 disabled:opacity-60"
          >
            {answerBusy ? "Thinking…" : "Ask"}
          </button>
        </div>
        {answerErr && <p className="mt-3 text-[13px] text-flag">{answerErr}</p>}
        {answer && (
          <>
            <p className="mt-3 whitespace-pre-wrap text-[14px] leading-relaxed text-slate-700">{answer.answer}</p>
            <ModelAttribution answer={answer} />
          </>
        )}
      </section>
    </div>
  );
}

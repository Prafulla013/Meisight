import { ScoreScale } from "@/components/ScoreScale";
import { downloadAnalysis } from "@/lib/analysisReport";
import { downloadJson, downloadMarkdown } from "@/lib/report";
import { hardeningTone, verdictTone } from "@/lib/tone";
import type { AuditReport } from "@/lib/types";

export function VerdictSummary({ report, history }: { report: AuditReport; history: AuditReport[] }) {
  const { scam, hardening } = report;
  const button = "rounded-md border border-line bg-sheet px-4 py-2 text-sm hover:border-clay";

  return (
    <section aria-labelledby="verdict">
      <h2 id="verdict" className={`font-display text-4xl ${verdictTone[scam.verdict]}`}>
        {scam.verdict}
      </h2>
      <p className="mt-2 break-all font-code text-sm text-muted">{report.final_url}</p>
      <p className="mt-5 max-w-2xl text-lg leading-relaxed">{report.summary}</p>
      <ul className="mt-5 list-disc space-y-1.5 pl-5 marker:text-clay">
        {report.reasons.map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>

      {report.prevention && (
        <div className="mt-8 border-l-4 border-moss bg-sheet px-6 py-5">
          <h3 className="font-display text-xl">How to protect yourself</h3>
          <ul className="mt-3 list-disc space-y-1.5 pl-5 marker:text-moss">
            {report.prevention.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="mt-9 grid gap-10 border-y border-line py-8 sm:grid-cols-2">
        <ScoreScale
          label="Scam risk score"
          score={scam.score}
          reading={scam.verdict}
          tone={verdictTone[scam.verdict]}
          hint="Higher means more warning signs."
        />
        <ScoreScale
          label="App hardening score"
          score={hardening.score}
          reading={hardening.grade ? `Grade ${hardening.grade}` : "Not assessed"}
          tone={hardening.score === null ? "text-muted" : hardeningTone(hardening.score)}
          hint="Higher means better browser-facing defences."
        />
      </div>

      <div className="mt-6 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => downloadAnalysis(report, history)}
          className="rounded-md bg-clay px-4 py-2 text-sm font-semibold text-sheet"
        >
          Download analysis report
        </button>
        <button type="button" onClick={() => downloadMarkdown(report)} className={button}>
          Download Markdown
        </button>
        <button type="button" onClick={() => downloadJson(report)} className={button}>
          Download JSON
        </button>
        <p className="text-sm text-muted">
          Scanned {new Date(report.scanned_at).toLocaleString()} in {(report.duration_ms / 1000).toFixed(1)}s
        </p>
      </div>
    </section>
  );
}

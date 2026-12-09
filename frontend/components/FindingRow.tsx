import { CopyButton } from "@/components/CopyButton";
import { severityTone, titleCase } from "@/lib/tone";
import type { Finding } from "@/lib/types";

export function FindingRow({ finding }: { finding: Finding }) {
  return (
    <li className="border-b border-line">
      <details className="group">
        <summary className="flex cursor-pointer items-baseline gap-4 py-4">
          <span className={`w-20 shrink-0 text-sm font-semibold capitalize ${severityTone[finding.severity]}`}>
            {finding.severity}
          </span>
          <span className="min-w-0 flex-1">{finding.title}</span>
          <span className="hidden text-sm text-muted sm:inline">{titleCase(finding.category)}</span>
          <span aria-hidden="true" className="text-muted group-open:rotate-45">
            +
          </span>
        </summary>
        <div className="space-y-5 pb-6 sm:pl-24">
          <p className="max-w-2xl leading-relaxed">{finding.detail}</p>
          {finding.prevention && finding.prevention.length > 0 && (
            <div>
              <p className="text-sm font-semibold text-moss">Prevention</p>
              <ul className="mt-2 max-w-2xl list-disc space-y-1 pl-5 marker:text-moss">
                {finding.prevention.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>
          )}
          <div>
            <p className="text-sm text-muted">Evidence</p>
            <pre className="mt-2 rounded-md bg-sheet p-4 font-code text-xs break-all whitespace-pre-wrap">
              {finding.evidence}
            </pre>
          </div>
          <p className="text-sm text-muted">
            {finding.owasp} · {finding.cwe}
          </p>
          {finding.fixes.map((fix) => (
            <div key={fix.server}>
              <div className="flex items-center justify-between gap-3">
                <p className="text-sm text-muted">Fix for {fix.server}</p>
                <CopyButton text={fix.code} />
              </div>
              <pre className="mt-2 overflow-x-auto rounded-md border border-line bg-sheet p-4 font-code text-xs">
                {fix.code}
              </pre>
            </div>
          ))}
        </div>
      </details>
    </li>
  );
}

import { CopyButton } from "@/components/CopyButton";
import { blockSite, useBlockList } from "@/lib/blocklist";
import { blockableHost, blockRules, recoverySteps, reportChannels } from "@/lib/protection";
import type { AuditReport } from "@/lib/types";

export function ProtectionPanel({ report }: { report: AuditReport }) {
  const blocked = useBlockList();

  if (report.scam.verdict === "Low Risk") {
    return null;
  }

  const high = report.scam.verdict === "High Risk";
  const host = blockableHost(report);
  const listed = blocked.some((site) => site.host === host);

  return (
    <section
      aria-labelledby="protection"
      className={`rounded-lg border-2 bg-sheet p-6 sm:p-8 ${high ? "border-brick" : "border-ochre"}`}
    >
      <h2 id="protection" className={`font-display text-2xl ${high ? "text-brick" : "text-ochre"}`}>
        {high ? "Stop: do not open this link" : "Caution: verify before you continue"}
      </h2>

      {host && (
        <div className="mt-6">
          <h3 className="font-display text-lg">Block {host}</h3>
          <p className="mt-1 text-sm text-muted">
            A web page cannot block sites on its own. Add it to your list here, then apply one of these rules.
          </p>
          <button
            type="button"
            disabled={listed}
            onClick={() => blockSite(host)}
            className="mt-3 rounded-md bg-clay px-4 py-2 text-sm font-semibold text-sheet disabled:opacity-60"
          >
            {listed ? "On your block list" : "Add to block list"}
          </button>
          {blockRules(host).map((rule) => (
            <div key={rule.title} className="mt-4">
              <div className="flex items-center justify-between gap-3">
                <p className="text-sm text-muted">{rule.title}</p>
                <CopyButton text={rule.code} />
              </div>
              <pre className="mt-2 rounded-md border border-line bg-paper p-4 font-code text-xs break-all whitespace-pre-wrap">
                {rule.code}
              </pre>
            </div>
          ))}
        </div>
      )}

      <div className="mt-8">
        <h3 className="font-display text-lg">If you already clicked or typed something</h3>
        <ol className="mt-3 list-decimal space-y-1.5 pl-5">
          {recoverySteps(report).map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      </div>

      <div className="mt-8">
        <h3 className="font-display text-lg">Report it</h3>
        <ul className="mt-3 space-y-1.5">
          {reportChannels.map((channel) => (
            <li key={channel.url}>
              <a href={channel.url} target="_blank" rel="noopener noreferrer" className="text-clay underline">
                {channel.label}
              </a>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

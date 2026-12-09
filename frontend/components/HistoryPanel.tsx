import { verdictTone } from "@/lib/tone";
import type { AuditReport } from "@/lib/types";

interface HistoryPanelProps {
  entries: AuditReport[];
  disabled: boolean;
  onOpen: (entry: AuditReport) => void;
  onClear: () => void;
}

export function HistoryPanel({ entries, disabled, onOpen, onClear }: HistoryPanelProps) {
  return (
    <section>
      <h2 className="font-display text-xl">Recent scans</h2>
      <p className="mt-1 text-xs text-muted">Cleared when you reload the page.</p>
      {entries.length === 0 ? (
        <p className="mt-5 text-sm text-muted">Your scans will appear here.</p>
      ) : (
        <>
          <ul className="mt-5 space-y-4">
            {entries.map((entry) => (
              <li key={entry.requested_url}>
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => onOpen(entry)}
                  className="w-full text-left hover:text-clay disabled:opacity-50"
                >
                  <span className="block truncate text-sm">{entry.requested_url}</span>
                  <span className={`text-xs ${verdictTone[entry.scam.verdict]}`}>
                    {entry.scam.verdict}, {entry.scam.score}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <button type="button" disabled={disabled} onClick={onClear} className="mt-6 text-sm text-muted underline">
            Clear history
          </button>
        </>
      )}
    </section>
  );
}

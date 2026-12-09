import { useState } from "react";
import { FindingRow } from "@/components/FindingRow";
import { titleCase } from "@/lib/tone";
import type { Finding, Severity } from "@/lib/types";

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];

export function FindingList({ findings }: { findings: Finding[] }) {
  const [severity, setSeverity] = useState("all");
  const [category, setCategory] = useState("all");

  const categories = [...new Set(findings.map((finding) => finding.category))].sort();
  const visible = findings.filter((finding) => {
    const severityMatches = severity === "all" || finding.severity === severity;
    const categoryMatches = category === "all" || finding.category === category;
    return severityMatches && categoryMatches;
  });
  const filters = [
    {
      label: "Severity",
      value: severity,
      options: severities.filter((level) => findings.some((finding) => finding.severity === level)),
      onChange: setSeverity,
    },
    {
      label: "Category",
      value: category,
      options: categories,
      onChange: setCategory,
    },
  ];

  return (
    <section aria-labelledby="findings">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h2 id="findings" className="font-display text-2xl">
          Findings
          <span className="ml-3 text-base text-muted">
            {visible.length} of {findings.length}
          </span>
        </h2>
        <div className="flex gap-4">
          {filters.map((filter) => (
            <label key={filter.label} className="text-sm text-muted">
              {filter.label}
              <select
                value={filter.value}
                onChange={(event) => filter.onChange(event.target.value)}
                className="ml-2 rounded-md border border-line bg-sheet px-2 py-1 text-ink"
              >
                <option value="all">All</option>
                {filter.options.map((option) => (
                  <option key={option} value={option}>
                    {titleCase(option)}
                  </option>
                ))}
              </select>
            </label>
          ))}
        </div>
      </div>
      {visible.length > 0 ? (
        <ul className="mt-5 border-t border-line">
          {visible.map((finding) => (
            <FindingRow key={finding.id} finding={finding} />
          ))}
        </ul>
      ) : (
        <p className="mt-5 border-t border-line pt-5 text-muted">
          {findings.length > 0
            ? "Nothing matches these filters."
            : "The local rules reported nothing for this address."}
        </p>
      )}
    </section>
  );
}

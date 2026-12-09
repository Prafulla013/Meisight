import { titleCase } from "@/lib/tone";
import type { AuditReport, Finding, Severity } from "@/lib/types";

export interface Bar {
  label: string;
  value: number;
  tone: string;
}

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];

const severityColors: Record<Severity, string> = {
  critical: "#7c1d15",
  high: "#b0382b",
  medium: "#b07b16",
  low: "#83776a",
  info: "#a89d90",
};

const SCAM_COLOR = "#8f4529";
const HARDENING_COLOR = "#48663c";

function largest(bars: Bar[]): Bar[] {
  return bars.filter((bar) => bar.value > 0).sort((first, second) => second.value - first.value);
}

export function severityBars(report: AuditReport): Bar[] {
  return severities.map((severity) => ({
    label: titleCase(severity),
    value: report.findings.filter((finding) => finding.severity === severity).length,
    tone: severityColors[severity],
  }));
}

export function categoryBars(report: AuditReport): Bar[] {
  const categories = [...new Set(report.findings.map((finding) => finding.category))];
  return largest(
    categories.map((category) => ({
      label: titleCase(category),
      value: report.findings.filter((finding) => finding.category === category).length,
      tone: SCAM_COLOR,
    })),
  );
}

export function scamBars(report: AuditReport): Bar[] {
  return largest(
    report.findings.map((finding) => ({
      label: finding.title,
      value: finding.scam_weight,
      tone: SCAM_COLOR,
    })),
  );
}

export function hardeningBars(report: AuditReport): Bar[] {
  return largest(
    report.findings.map((finding) => ({
      label: finding.title,
      value: finding.hardening_penalty,
      tone: HARDENING_COLOR,
    })),
  );
}

export function timingBars(report: AuditReport): Bar[] {
  return report.hops
    .map((hop, index) => ({
      label: `Hop ${index + 1}: ${hop.url}`,
      value: hop.elapsed_ms ?? 0,
      tone: SCAM_COLOR,
    }))
    .filter((bar) => bar.value > 0);
}

export function historyBars(history: AuditReport[]): Bar[] {
  return history.map((entry) => ({
    label: entry.requested_url,
    value: entry.scam.score,
    tone: SCAM_COLOR,
  }));
}

function scoreAfterTopFixes(findings: Finding[], count: number): number {
  const costliest = [...findings].sort((first, second) => second.hardening_penalty - first.hardening_penalty);
  const remaining = costliest.slice(count);
  const penalties = (cookies: boolean) =>
    remaining
      .filter((finding) => (finding.category === "cookies") === cookies)
      .reduce((sum, finding) => sum + finding.hardening_penalty, 0);
  return Math.max(0, 100 - penalties(false) - Math.min(penalties(true), 15));
}

export function insights(report: AuditReport, history: AuditReport[]): string[] {
  const lines: string[] = [];
  const serious = report.findings.filter((finding) => finding.severity === "critical" || finding.severity === "high");
  lines.push(`${report.findings.length} findings in total, of which ${serious.length} are critical or high.`);

  const scam = scamBars(report);
  const points = scam.reduce((sum, bar) => sum + bar.value, 0);
  if (points > 0) {
    const share = Math.round((scam[0].value / points) * 100);
    lines.push(`The biggest scam signal is "${scam[0].label}", ${share}% of all risk points before capping.`);
  } else {
    lines.push("No rule added any scam risk points.");
  }

  if (hardeningBars(report).length > 0 && report.hardening.score !== null) {
    const improved = scoreAfterTopFixes(report.findings, 3);
    lines.push(
      `Fixing the three costliest gaps would raise the hardening score from ${report.hardening.score} to about ${improved}.`,
    );
  }

  if (report.hops.length > 1) {
    lines.push(`The link passed through ${report.hops.length - 1} redirect(s) before ending.`);
  }

  if (history.length > 1) {
    const total = history.reduce((sum, entry) => sum + entry.scam.score, 0);
    const average = Math.round(total / history.length);
    const risky = history.filter((entry) => entry.scam.verdict !== "Low Risk").length;
    lines.push(`Across ${history.length} recent scans the average scam score is ${average}, with ${risky} flagged.`);
  }
  return lines;
}

import { fileStem, saveFile } from "@/lib/download";
import type { AuditReport, Finding } from "@/lib/types";

function longestBackticks(text: string): number {
  const runs = text.match(/`+/g) ?? [];
  return runs.reduce((longest, run) => Math.max(longest, run.length), 0);
}

function inline(text: string): string {
  const flat = text.replace(/\s+/g, " ");
  const fence = "`".repeat(longestBackticks(flat) + 1);
  return `${fence} ${flat} ${fence}`;
}

function block(text: string): string {
  const fence = "`".repeat(Math.max(3, longestBackticks(text) + 1));
  return `${fence}\n${text}\n${fence}`;
}

function plain(text: string): string {
  return text.replace(/\s+/g, " ").replace(/[\\<>[\]*_`|]/g, "\\$&");
}

function preventionLines(steps: string[] = []): string[] {
  if (steps.length === 0) {
    return [];
  }
  return ["Prevention:", "", ...steps.map((step) => `- ${plain(step)}`), ""];
}

function describeFinding(finding: Finding): string {
  const lines = [
    `### ${finding.severity.toUpperCase()}: ${plain(finding.title)}`,
    "",
    plain(finding.detail),
    "",
    ...preventionLines(finding.prevention),
    `References: ${finding.owasp}, ${finding.cwe}`,
    "",
    block(finding.evidence),
  ];
  finding.fixes.forEach((fix) => {
    lines.push("", `Fix for ${fix.server}:`, "", block(fix.code));
  });
  return lines.join("\n");
}

export function toMarkdown(report: AuditReport): string {
  const hardening = report.hardening.grade
    ? `${report.hardening.score}/100 (grade ${report.hardening.grade})`
    : "not assessed";
  const hops = report.hops.map((hop, index) => {
    const status = hop.status ?? "no response";
    const note = hop.note ? ` (${plain(hop.note)})` : "";
    return `${index + 1}. ${inline(hop.url)} — ${status}${note}`;
  });
  return [
    "# Meisight diagnostic report",
    "",
    `- Requested: ${inline(report.requested_url)}`,
    `- Final address: ${inline(report.final_url)}`,
    `- Scanned: ${report.scanned_at}`,
    `- Scam risk: ${report.scam.score}/100, ${report.scam.verdict}`,
    `- App hardening: ${hardening}`,
    "",
    "## Summary",
    "",
    plain(report.summary),
    "",
    ...report.reasons.map((reason) => `- ${plain(reason)}`),
    "",
    "## How to protect yourself",
    "",
    ...(report.prevention ?? []).map((step) => `- ${plain(step)}`),
    "",
    "## Redirect chain",
    "",
    ...hops,
    "",
    "## Findings",
    "",
    report.findings.map(describeFinding).join("\n\n") || "No findings.",
    "",
  ].join("\n");
}

export function downloadMarkdown(report: AuditReport) {
  saveFile(`${fileStem(report)}.md`, toMarkdown(report), "text/markdown");
}

export function downloadJson(report: AuditReport) {
  saveFile(`${fileStem(report)}.json`, JSON.stringify(report, null, 2), "application/json");
}

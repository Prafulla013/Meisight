import {
  Bar,
  categoryBars,
  hardeningBars,
  historyBars,
  insights,
  scamBars,
  severityBars,
  timingBars,
} from "@/lib/analysis";
import { fileStem, saveFile } from "@/lib/download";
import { blockableHost, blockRules, recoverySteps, reportChannels } from "@/lib/protection";
import type { AuditReport, Finding } from "@/lib/types";

const verdictColors = {
  "Low Risk": "#48663c",
  "Medium Risk": "#b07b16",
  "High Risk": "#96291f",
};

const styles = `
body {
  max-width: 820px;
  margin: 0 auto;
  padding: 40px 24px;
  background: #fcf9f3;
  color: #2d261f;
  font: 15px/1.6 "Segoe UI", system-ui, sans-serif;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
h1,
h2,
h3 {
  font-family: Georgia, serif;
  font-weight: normal;
  line-height: 1.3;
}
h2 {
  margin-top: 40px;
  padding-top: 20px;
  border-top: 1px solid #dbcfbc;
}
.muted {
  color: #6b5f52;
}
.wrap {
  overflow-wrap: anywhere;
}
.scores {
  display: flex;
  flex-wrap: wrap;
  gap: 48px;
  margin: 24px 0;
}
.scores figure {
  margin: 0;
  text-align: center;
}
.row {
  display: grid;
  grid-template-columns: minmax(0, 5fr) minmax(0, 6fr) 56px;
  gap: 12px;
  align-items: center;
  margin: 8px 0;
  break-inside: avoid;
}
.track {
  height: 12px;
}
.fill {
  height: 12px;
  border-radius: 0 4px 4px 0;
}
.number {
  text-align: right;
}
.finding {
  margin: 20px 0;
  break-inside: avoid;
}
pre {
  padding: 12px;
  background: #f4eee3;
  font-size: 12px;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
`;

function escape(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function list(items: string[]): string {
  return `<ul>${items.map((item) => `<li>${escape(item)}</li>`).join("")}</ul>`;
}

function chart(title: string, note: string, bars: Bar[], ceiling?: number): string {
  const highest = ceiling ?? Math.max(1, ...bars.map((bar) => bar.value));
  const rows = bars.map(
    (bar) => `
      <div class="row" title="${escape(bar.label)}: ${bar.value}">
        <span class="wrap">${escape(bar.label)}</span>
        <span class="track"><div class="fill" style="width:${(bar.value / highest) * 100}%;background:${bar.tone}"></div></span>
        <span class="number">${bar.value}</span>
      </div>`,
  );
  const body = bars.length > 0 ? rows.join("") : '<p class="muted">Nothing to chart.</p>';
  return `<h3>${escape(title)}</h3><p class="muted">${escape(note)}</p>${body}`;
}

function gauge(label: string, score: number | null, reading: string, color: string): string {
  const radius = 52;
  const length = 2 * Math.PI * radius;
  const filled = ((score ?? 0) / 100) * length;
  return `
    <figure>
      <svg width="140" height="140" viewBox="0 0 140 140" role="img" aria-label="${escape(label)}: ${score ?? "not assessed"}">
        <circle cx="70" cy="70" r="${radius}" fill="none" stroke="#e7ddcc" stroke-width="12" />
        <circle cx="70" cy="70" r="${radius}" fill="none" stroke="${color}" stroke-width="12"
          stroke-dasharray="${filled} ${length}" transform="rotate(-90 70 70)" />
        <text x="70" y="81" text-anchor="middle" font-family="Georgia, serif" font-size="34" fill="#2d261f">${score ?? "–"}</text>
      </svg>
      <figcaption><strong>${escape(label)}</strong><br />${escape(reading)}</figcaption>
    </figure>`;
}

function findingSection(finding: Finding): string {
  const prevention = finding.prevention?.length ? `<strong>Prevention</strong>${list(finding.prevention)}` : "";
  return `
    <div class="finding">
      <h3>${escape(finding.severity.toUpperCase())}: ${escape(finding.title)}</h3>
      <p>${escape(finding.detail)}</p>
      ${prevention}
      <pre>${escape(finding.evidence)}</pre>
      <p class="muted">${escape(finding.owasp)} · ${escape(finding.cwe)}</p>
    </div>`;
}

function protectionSection(report: AuditReport): string {
  const advice = `<h2>How to protect yourself</h2>${list(report.prevention ?? [])}`;
  if (report.scam.verdict === "Low Risk") {
    return advice;
  }
  const host = blockableHost(report);
  const rules = host
    ? blockRules(host)
        .map((rule) => `<p><strong>${escape(rule.title)}</strong></p><pre>${escape(rule.code)}</pre>`)
        .join("")
    : "";
  const channels = reportChannels.map((channel) => `${channel.label}: ${channel.url}`);
  return `${advice}
    ${host ? `<h2>Block this site</h2>${rules}` : ""}
    <h2>If you already clicked or typed something</h2>${list(recoverySteps(report))}
    <h2>Report it</h2>${list(channels)}`;
}

export function buildAnalysisReport(report: AuditReport, history: AuditReport[]): string {
  const hardening = report.hardening;
  const hardeningColor =
    (hardening.score ?? 0) >= 80 ? "#48663c" : (hardening.score ?? 0) >= 50 ? "#b07b16" : "#96291f";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Meisight analysis: ${escape(report.domain.registrable)}</title>
<style>${styles}</style>
</head>
<body>
<p class="muted">Meisight analysis report · ${escape(report.scanned_at)}</p>
<h1 style="color:${verdictColors[report.scam.verdict]}">${escape(report.scam.verdict)}</h1>
<p class="wrap">${escape(report.final_url)}</p>
<p>${escape(report.summary)}</p>
<div class="scores">
${gauge("Scam risk", report.scam.score, report.scam.verdict, verdictColors[report.scam.verdict])}
${gauge("App hardening", hardening.score, hardening.grade ? `Grade ${hardening.grade}` : "Not assessed", hardeningColor)}
</div>
<h2>Data analysis</h2>
${list(insights(report, history))}
${chart("Findings by severity", "Number of findings at each level.", severityBars(report))}
${chart("Findings by category", "Where the problems are.", categoryBars(report))}
${chart("What drives the scam score", "Risk points per finding. The score caps at 100 and is halved for official domains.", scamBars(report))}
${chart("Where hardening points were lost", "Penalty per finding. Cookie penalties are capped at 15 together.", hardeningBars(report))}
${chart("Redirect timing", "Milliseconds per hop that answered.", timingBars(report))}
${chart("Recent scans compared", "Scam risk score out of 100, newest first.", historyBars(history), 100)}
${protectionSection(report)}
<h2>All findings</h2>
${report.findings.map(findingSection).join("") || "<p>No findings.</p>"}
</body>
</html>`;
}

export function downloadAnalysis(report: AuditReport, history: AuditReport[]) {
  saveFile(`${fileStem(report)}-analysis.html`, buildAnalysisReport(report, history), "text/html");
}

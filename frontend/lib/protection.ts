import type { AuditReport } from "@/lib/types";

export interface BlockRule {
  title: string;
  code: string;
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const HOSTNAME = /^(?=.*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const PRIVATE_IPV4 = /^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\./;

export const reportChannels = [
  {
    label: "Google Safe Browsing: report an unsafe page",
    url: "https://safebrowsing.google.com/safebrowsing/report-url",
  },
  {
    label: "Nepal Police Cyber Bureau: report cybercrime",
    url: "https://cyberbureau.nepalpolice.gov.np/report-cyber-crime/",
  },
];

export function blockableHost(report: AuditReport): string | null {
  if (report.scam.verdict === "Low Risk" || report.domain.official_brand) {
    return null;
  }
  let host: string;
  try {
    host = new URL(report.final_url).hostname.replace(/\.$/, "");
  } catch {
    return null;
  }
  if (IPV4.test(host)) {
    return PRIVATE_IPV4.test(host) ? null : host;
  }
  return HOSTNAME.test(host) ? host : null;
}

export function blockRules(host: string): BlockRule[] {
  if (IPV4.test(host)) {
    return [
      {
        title: "Block in Windows Firewall (PowerShell as Administrator)",
        code: `New-NetFirewallRule -DisplayName "Meisight ${host}" -Direction Outbound -RemoteAddress ${host} -Action Block`,
      },
      {
        title: "Undo the firewall block",
        code: `Remove-NetFirewallRule -DisplayName "Meisight ${host}"`,
      },
    ];
  }
  const hostsFile = '"$env:SystemRoot\\System32\\drivers\\etc\\hosts"';
  return [
    {
      title: "Block on this PC (PowerShell as Administrator)",
      code: `Add-Content -Path ${hostsFile} -Value "\`r\`n0.0.0.0 ${host}"\nipconfig /flushdns`,
    },
    {
      title: "Undo the PC block (PowerShell as Administrator)",
      code: `$hosts = ${hostsFile}\n$kept = Get-Content $hosts | Where-Object { $_ -ne "0.0.0.0 ${host}" }\nSet-Content -Path $hosts -Value $kept\nipconfig /flushdns`,
    },
    {
      title: "Block in the browser (uBlock Origin, My filters)",
      code: `||${host}^`,
    },
  ];
}

export function recoverySteps(report: AuditReport): string[] {
  const ids = new Set(report.findings.map((finding) => finding.id));
  const downloads = report.findings.some((finding) => finding.category === "download") || ids.has("external-download");
  const steps = [
    "Close the page and do not reply to the message that sent you the link.",
    "If you typed a password, change it on the real website now, and anywhere else you reused it.",
    "Turn on two-factor sign-in for the affected account and sign out of other sessions.",
    "If you shared card, bank or wallet details, call your bank or wallet provider to block them.",
  ];
  if (downloads) {
    steps.push("If you opened a downloaded file, disconnect from the internet and run a full antivirus scan.");
  }
  steps.push("Keep screenshots, the link and any payment records as evidence for a report.");
  return steps;
}

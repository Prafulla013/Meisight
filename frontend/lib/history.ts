import { sessionList } from "@/lib/sessionList";
import type { AuditReport } from "@/lib/types";

const LIMIT = 12;

const scans = sessionList<AuditReport>();

export const useScanHistory = scans.useEntries;

export function rememberScan(report: AuditReport) {
  const others = scans.read().filter((entry) => entry.requested_url !== report.requested_url);
  scans.write([report, ...others].slice(0, LIMIT));
}

export function forgetScans() {
  scans.write([]);
}

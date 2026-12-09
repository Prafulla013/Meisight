import type { AuditReport } from "@/lib/types";

export function saveFile(filename: string, content: string, type: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([content], { type }));
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

export function fileStem(report: AuditReport): string {
  const domain = report.domain.registrable.replace(/[^a-z0-9.-]/gi, "-") || "scan";
  return `meisight-${domain}-${report.scanned_at.slice(0, 10)}`;
}

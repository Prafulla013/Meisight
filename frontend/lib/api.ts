import type { AuditReport } from "@/lib/types";

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

function readError(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") {
    return detail;
  }
  if (Array.isArray(detail)) {
    return detail.map((item) => String(item.msg).replace("Value error, ", "")).join(". ");
  }
  return `The scan failed with status ${status}.`;
}

export async function requestAudit(url: string, allowLocal: boolean): Promise<AuditReport> {
  let response: Response;
  try {
    response = await fetch(`${API_URL}/api/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        url,
        allow_local: allowLocal,
      }),
      signal: AbortSignal.timeout(45000),
    });
  } catch {
    throw new Error(
      `No answer from the Meisight API at ${API_URL}. Check that the backend is running, then scan again.`,
    );
  }
  const body = await response.json().catch(() => null);
  if (!response.ok || !body) {
    throw new Error(readError(body, response.status));
  }
  return body as AuditReport;
}

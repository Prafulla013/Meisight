"use client";

import { FormEvent, useEffect, useRef, useState } from "react";
import { BlockList } from "@/components/BlockList";
import { ConnectionFacts } from "@/components/ConnectionFacts";
import { FindingList } from "@/components/FindingList";
import { HistoryPanel } from "@/components/HistoryPanel";
import { ProtectionPanel } from "@/components/ProtectionPanel";
import { RedirectTrail } from "@/components/RedirectTrail";
import { ScanForm } from "@/components/ScanForm";
import { ScanProgress } from "@/components/ScanProgress";
import { VerdictSummary } from "@/components/VerdictSummary";
import { requestAudit } from "@/lib/api";
import { forgetScans, rememberScan, useScanHistory } from "@/lib/history";
import type { AuditReport } from "@/lib/types";

export default function Workspace() {
  const [url, setUrl] = useState("");
  const [allowLocal, setAllowLocal] = useState(false);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState<string | null>(null);
  const history = useScanHistory();
  const latestScan = useRef(0);

  useEffect(() => {
    try {
      window.localStorage.removeItem("trustguard.history");
      window.localStorage.removeItem("trustguard.blocklist");
    } catch {
      return;
    }
  }, []);

  function goHome() {
    latestScan.current += 1;
    setUrl("");
    setAllowLocal(false);
    setReport(null);
    setError(null);
    setScanning(null);
    window.scrollTo({ top: 0 });
  }

  async function scan(target: string) {
    latestScan.current += 1;
    const ticket = latestScan.current;
    setUrl(target);
    setError(null);
    setReport(null);
    setScanning(target);
    try {
      const result = await requestAudit(target, allowLocal);
      if (ticket === latestScan.current) {
        setReport(result);
        rememberScan(result);
      }
    } catch (failure) {
      if (ticket === latestScan.current) {
        setError(failure instanceof Error ? failure.message : "The scan failed.");
      }
    } finally {
      if (ticket === latestScan.current) {
        setScanning(null);
      }
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (url.trim()) {
      void scan(url.trim());
    }
  }

  function reopen(entry: AuditReport) {
    setError(null);
    setReport(entry);
    setUrl(entry.requested_url);
  }

  return (
    <div className="mx-auto max-w-6xl px-5 py-10 sm:px-8 sm:py-16">
      <header className="mb-12 max-w-2xl">
        <button type="button" onClick={goHome} aria-label="Meisight home" className="flex items-center gap-4">
          <img src="/logo.png" alt="" width={72} height={83} />
          <span className="font-display text-3xl text-clay">Meisight</span>
        </button>
        <h1 className="mt-8 font-display text-4xl leading-tight sm:text-5xl">Look before you trust a link.</h1>
        <p className="mt-4 text-lg leading-relaxed text-muted">
          Checks an address for scam signals and the site behind it for security gaps. Page scripts are never run and
          downloads are never saved.
        </p>
      </header>

      <div className="grid gap-14 lg:grid-cols-[minmax(0,1fr)_15rem]">
        <main className="min-w-0 space-y-14">
          <ScanForm
            url={url}
            allowLocal={allowLocal}
            busy={scanning !== null}
            onUrlChange={setUrl}
            onAllowLocalChange={setAllowLocal}
            onSubmit={submit}
            onPreset={(target) => void scan(target)}
          />

          {scanning && <ScanProgress url={scanning} />}

          {error && (
            <p role="alert" className="border-l-4 border-brick bg-sheet px-5 py-4 leading-relaxed">
              {error}
            </p>
          )}

          {report && (
            <>
              <VerdictSummary report={report} history={history} />
              <ProtectionPanel report={report} />
              <RedirectTrail hops={report.hops} />
              <ConnectionFacts certificate={report.certificate} domain={report.domain} />
              <FindingList key={`${report.requested_url}-${report.scanned_at}`} findings={report.findings} />
            </>
          )}
        </main>

        <aside className="space-y-10 border-t border-line pt-6 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8">
          <HistoryPanel entries={history} disabled={scanning !== null} onOpen={reopen} onClear={forgetScans} />
          <BlockList />
        </aside>
      </div>
    </div>
  );
}

import { useEffect, useState } from "react";

const stages = [
  "Resolving the address and following redirects",
  "Reading headers, cookies and the certificate",
  "Checking the domain, the link and the page text",
];

export function ScanProgress({ url }: { url: string }) {
  const [seconds, setSeconds] = useState(0);

  useEffect(() => {
    const timer = window.setInterval(() => setSeconds((value) => value + 1), 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <section role="status" className="rounded-lg border border-line bg-sheet p-6 sm:p-8">
      <p className="font-display text-2xl">Scanning</p>
      <p className="mt-2 break-all font-code text-sm text-muted">{url}</p>
      <div className="mt-5 h-1 overflow-hidden rounded bg-line">
        <div className="h-full w-1/3 animate-pulse bg-clay motion-reduce:animate-none" />
      </div>
      <ul className="mt-5 space-y-1 text-sm text-muted">
        {stages.map((stage) => (
          <li key={stage}>{stage}</li>
        ))}
      </ul>
      <p aria-hidden="true" className="mt-4 text-sm text-muted">
        {seconds}s elapsed. Slow sites are cut off after about half a minute.
      </p>
    </section>
  );
}

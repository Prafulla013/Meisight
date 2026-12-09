import type { Hop } from "@/lib/types";

export function RedirectTrail({ hops }: { hops: Hop[] }) {
  return (
    <section aria-labelledby="trail">
      <h2 id="trail" className="font-display text-2xl">
        Redirect chain
      </h2>
      <ol className="mt-6">
        {hops.map((hop, index) => (
          <li key={`${index}-${hop.url}`} className="relative flex gap-4 pb-6 last:pb-0">
            {index < hops.length - 1 && <span className="absolute top-8 bottom-0 left-4 w-px bg-line" />}
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-line bg-sheet text-sm">
              {index + 1}
            </span>
            <div className="min-w-0 pt-1">
              <p className="break-all font-code text-sm">{hop.url}</p>
              <p className="mt-1 text-sm text-muted">
                {[
                  hop.status ? `Status ${hop.status}` : "No response",
                  hop.address,
                  hop.elapsed_ms !== null ? `${hop.elapsed_ms} ms` : null,
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </p>
              {hop.note && <p className="mt-1 text-sm text-brick">{hop.note}</p>}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

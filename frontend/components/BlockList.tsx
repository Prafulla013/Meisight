import { unblockSite, useBlockList } from "@/lib/blocklist";
import { saveFile } from "@/lib/download";

export function BlockList() {
  const sites = useBlockList();

  function exportFilters() {
    const filters = sites.map((site) => `||${site.host}^`).join("\n");
    saveFile("meisight-blocklist.txt", `${filters}\n`, "text/plain");
  }

  if (sites.length === 0) {
    return null;
  }

  return (
    <section>
      <h2 className="font-display text-xl">Block list</h2>
      <p className="mt-1 text-xs text-muted">Export it before you reload, or it is lost.</p>
      <ul className="mt-4 space-y-2">
        {sites.map((site) => (
          <li key={site.host} className="flex items-baseline justify-between gap-3 text-sm">
            <span className="min-w-0 break-all">{site.host}</span>
            <button type="button" onClick={() => unblockSite(site.host)} className="text-muted underline">
              Remove
            </button>
          </li>
        ))}
      </ul>
      <button type="button" onClick={exportFilters} className="mt-4 text-sm text-clay underline">
        Export for uBlock Origin
      </button>
    </section>
  );
}

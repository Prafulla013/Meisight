import { sessionList } from "@/lib/sessionList";

export interface BlockedSite {
  host: string;
  added: string;
}

const sites = sessionList<BlockedSite>();

export const useBlockList = sites.useEntries;

export function blockSite(host: string) {
  const others = sites.read().filter((entry) => entry.host !== host);
  sites.write([{ host, added: new Date().toISOString() }, ...others]);
}

export function unblockSite(host: string) {
  sites.write(sites.read().filter((entry) => entry.host !== host));
}

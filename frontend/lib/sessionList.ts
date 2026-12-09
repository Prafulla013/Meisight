import { useSyncExternalStore } from "react";

export function sessionList<T>() {
  const empty: T[] = [];
  const listeners = new Set<() => void>();
  let entries = empty;

  function read(): T[] {
    return entries;
  }

  function write(next: T[]) {
    entries = next;
    listeners.forEach((listener) => listener());
  }

  function subscribe(listener: () => void) {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  function useEntries(): T[] {
    return useSyncExternalStore(subscribe, read, () => empty);
  }

  return {
    read,
    write,
    useEntries,
  };
}

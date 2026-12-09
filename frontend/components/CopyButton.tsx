import { useState } from "react";

export function CopyButton({ text }: { text: string }) {
  const [label, setLabel] = useState("Copy");

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setLabel("Copied");
    } catch {
      setLabel("Copy failed");
    }
    window.setTimeout(() => setLabel("Copy"), 1800);
  }

  return (
    <button
      type="button"
      onClick={copy}
      className="rounded border border-line bg-sheet px-3 py-1 text-xs hover:border-clay"
    >
      {label}
    </button>
  );
}

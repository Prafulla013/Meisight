import type { FormEvent } from "react";
import { Preset, safePresets, suspiciousPresets } from "@/lib/presets";

interface ScanFormProps {
  url: string;
  allowLocal: boolean;
  busy: boolean;
  onUrlChange: (url: string) => void;
  onAllowLocalChange: (allowed: boolean) => void;
  onSubmit: (event: FormEvent) => void;
  onPreset: (url: string) => void;
}

export function ScanForm(props: ScanFormProps) {
  const groups: { title: string; presets: Preset[] }[] = [
    {
      title: "Well-known sites",
      presets: safePresets,
    },
    {
      title: "Simulated traps",
      presets: suspiciousPresets,
    },
  ];

  return (
    <section className="rounded-lg border border-line bg-sheet p-6 sm:p-8">
      <form onSubmit={props.onSubmit}>
        <label htmlFor="url" className="font-display text-lg">
          Address to check
        </label>
        <div className="mt-3 flex flex-col gap-3 sm:flex-row">
          <input
            id="url"
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            maxLength={2048}
            placeholder="https://example.com"
            value={props.url}
            onChange={(event) => props.onUrlChange(event.target.value)}
            className="min-w-0 flex-1 rounded-md border border-line bg-paper px-4 py-3 font-code text-sm"
          />
          <button
            type="submit"
            disabled={props.busy || !props.url.trim()}
            className="rounded-md bg-clay px-7 py-3 font-semibold text-sheet disabled:opacity-50"
          >
            {props.busy ? "Scanning…" : "Scan"}
          </button>
        </div>
        <label className="mt-4 flex items-start gap-3 text-sm text-muted">
          <input
            type="checkbox"
            checked={props.allowLocal}
            onChange={(event) => props.onAllowLocalChange(event.target.checked)}
            className="mt-1 accent-clay"
          />
          <span>Allow local and private network targets. Use this only for systems you own.</span>
        </label>
      </form>

      <div className="mt-7 space-y-4 border-t border-line pt-6">
        {groups.map((group) => (
          <div key={group.title} className="flex flex-col gap-2 sm:flex-row sm:items-baseline">
            <p className="w-36 shrink-0 text-sm text-muted">{group.title}</p>
            <div className="flex flex-wrap gap-2">
              {group.presets.map((preset) => (
                <button
                  key={preset.url}
                  type="button"
                  title={preset.url}
                  disabled={props.busy}
                  onClick={() => props.onPreset(preset.url)}
                  className="rounded-full border border-line px-4 py-1.5 text-sm hover:border-clay disabled:opacity-50"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>
        ))}
        <p className="text-xs leading-relaxed text-muted">
          Trap presets use the reserved .example domain, so no real malicious site is contacted.
        </p>
      </div>
    </section>
  );
}

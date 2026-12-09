interface ScoreScaleProps {
  label: string;
  score: number | null;
  reading: string;
  tone: string;
  hint: string;
}

export function ScoreScale({ label, score, reading, tone, hint }: ScoreScaleProps) {
  return (
    <div>
      <p className="text-sm text-muted">{label}</p>
      <p className="mt-1 flex items-baseline gap-3">
        <span className="font-display text-5xl">{score ?? "–"}</span>
        <span className={`font-semibold ${tone}`}>{reading}</span>
      </p>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={score ?? 0}
        aria-valuetext={score === null ? reading : `${score} of 100, ${reading}`}
        className={`mt-3 h-2 rounded-full bg-line ${tone}`}
      >
        <div className="h-full rounded-full bg-current" style={{ width: `${score ?? 0}%` }} />
      </div>
      <p className="mt-2 text-xs text-muted">{hint}</p>
    </div>
  );
}

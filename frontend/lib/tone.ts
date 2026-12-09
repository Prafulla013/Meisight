import type { Severity, Verdict } from "@/lib/types";

export const verdictTone: Record<Verdict, string> = {
  "Low Risk": "text-moss",
  "Medium Risk": "text-ochre",
  "High Risk": "text-brick",
};

export const severityTone: Record<Severity, string> = {
  critical: "text-brick",
  high: "text-brick",
  medium: "text-ochre",
  low: "text-muted",
  info: "text-muted",
};

export function hardeningTone(score: number): string {
  if (score >= 80) {
    return "text-moss";
  }
  if (score >= 50) {
    return "text-ochre";
  }
  return "text-brick";
}

export function titleCase(word: string): string {
  if (word === "cors") {
    return "CORS";
  }
  return word.charAt(0).toUpperCase() + word.slice(1);
}

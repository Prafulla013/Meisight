export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Verdict = "Low Risk" | "Medium Risk" | "High Risk";

export interface Snippet {
  server: string;
  code: string;
}

export interface Finding {
  id: string;
  category: string;
  severity: Severity;
  title: string;
  detail: string;
  evidence: string;
  owasp: string;
  cwe: string;
  scam_weight: number;
  hardening_penalty: number;
  fixes: Snippet[];
  prevention?: string[];
}

export interface Hop {
  url: string;
  status: number | null;
  location: string | null;
  address: string | null;
  elapsed_ms: number | null;
  note: string | null;
}

export interface Certificate {
  protocol: string | null;
  cipher: string | null;
  subject: string | null;
  issuer: string | null;
  san: string[];
  expires_on: string | null;
  days_remaining: number | null;
  trusted: boolean;
  error: string | null;
}

export interface DomainProfile {
  registrable: string;
  official_brand: string | null;
  registered_on: string | null;
  age_days: number | null;
  registrar: string | null;
  registry_status: string;
  dns_status: string;
  name_servers: string[];
  mail_servers: string[];
  has_spf: boolean | null;
  has_caa: boolean | null;
}

export interface AuditReport {
  requested_url: string;
  final_url: string;
  scanned_at: string;
  duration_ms: number;
  reachable: boolean;
  status_code: number | null;
  scam: {
    score: number;
    verdict: Verdict;
  };
  hardening: {
    score: number | null;
    grade: string | null;
  };
  summary: string;
  reasons: string[];
  prevention?: string[];
  hops: Hop[];
  certificate: Certificate | null;
  domain: DomainProfile;
  findings: Finding[];
}

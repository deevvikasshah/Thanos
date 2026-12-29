export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  severity: Severity;
  title: string;
  where: string;
  impact: string;
  fix: string;
  cvss?: number; // CVSS 3.1 base score (indicative)
  vector?: string; // CVSS 3.1 vector string
  cwe?: string; // mapped CWE id, e.g. "CWE-693"
}

export interface Report {
  target?: string;
  counts: Record<Severity, number>;
  sorted: Finding[];
  verdict: string;
}

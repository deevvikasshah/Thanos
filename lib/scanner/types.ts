export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  severity: Severity;
  title: string;
  where: string;
  impact: string;
  fix: string;
}

export interface Report {
  target?: string;
  counts: Record<Severity, number>;
  sorted: Finding[];
  verdict: string;
}

import type { Finding, Report, Severity } from "./types";
import { enrich } from "./cvss";

const WEIGHT: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function summarize(findings: Finding[]): Report {
  const scored = findings.map(enrich);
  const sorted = scored.sort((a, b) => WEIGHT[b.severity] - WEIGHT[a.severity] || (b.cvss ?? 0) - (a.cvss ?? 0));
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of sorted) counts[f.severity]++;

  let verdict: string;
  if (counts.critical) verdict = "Critical issues found — do not ship until fixed.";
  else if (counts.high) verdict = "High-risk gaps found — fix before going live.";
  else if (counts.medium || counts.low) verdict = "Minor hardening gaps — worth tidying up.";
  else verdict = "Clean. The snap found nothing to fix.";

  return { counts, sorted, verdict };
}

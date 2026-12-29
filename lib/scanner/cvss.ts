import type { Finding, Severity } from "./types";

// Indicative CVSS 3.1 base scores + CWE mapping per check category.
// These are representative scores for triage/reporting, not a per-instance
// re-computation — a human should confirm before acting on them.
interface CvssInfo {
  cvss: number;
  vector: string;
  cwe: string;
}

const RULES: { test: RegExp; info: CvssInfo }[] = [
  { test: /content-security-policy/i, info: { cvss: 6.1, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cwe: "CWE-693" } },
  { test: /hsts|strict-transport/i, info: { cvss: 5.9, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-319" } },
  { test: /x-frame|clickjack/i, info: { cvss: 4.3, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", cwe: "CWE-1021" } },
  { test: /x-content-type|nosniff/i, info: { cvss: 3.1, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", cwe: "CWE-116" } },
  { test: /referrer-policy/i, info: { cvss: 3.1, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", cwe: "CWE-200" } },
  { test: /server (version|banner)/i, info: { cvss: 3.1, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", cwe: "CWE-200" } },
  { test: /\.env/i, info: { cvss: 9.1, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe: "CWE-526" } },
  { test: /\.git/i, info: { cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-527" } },
  { test: /backup\.zip|backup archive/i, info: { cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-530" } },
  { test: /config\.json/i, info: { cvss: 5.3, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", cwe: "CWE-200" } },
  { test: /\.ds_store/i, info: { cvss: 3.7, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", cwe: "CWE-200" } },
  { test: /cors/i, info: { cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-942" } },
  { test: /cookie/i, info: { cvss: 4.3, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", cwe: "CWE-614" } },
  { test: /not served over https|certificate expired/i, info: { cvss: 7.4, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", cwe: "CWE-319" } },
  { test: /certificate expires/i, info: { cvss: 5.3, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", cwe: "CWE-298" } },
  { test: /weak tls/i, info: { cvss: 5.9, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-326" } },
  { test: /open redirect/i, info: { cvss: 6.1, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cwe: "CWE-601" } },
  { test: /without auth|reachable without/i, info: { cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe: "CWE-306" } },
  { test: /secret|api key|private key/i, info: { cvss: 8.6, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", cwe: "CWE-798" } },
  { test: /vulnerable dependency/i, info: { cvss: 0, vector: "", cwe: "CWE-1035" } }, // score from severity
];

const SEV_SCORE: Record<Severity, number> = { critical: 9.1, high: 7.5, medium: 5.3, low: 3.1, info: 0 };

export function enrich(f: Finding): Finding {
  for (const r of RULES) {
    if (r.test.test(f.title)) {
      return { ...f, cvss: r.info.cvss || SEV_SCORE[f.severity], vector: r.info.vector || undefined, cwe: r.info.cwe };
    }
  }
  // e.g. quotation / business-logic findings: score from severity, no CWE/vector
  return { ...f, cvss: SEV_SCORE[f.severity] };
}

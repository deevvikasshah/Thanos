// Local CLI: scan targets you own, straight from your terminal.
// Usage: npm run scan scripts/thanos.config.json
import { readFileSync, writeFileSync } from "node:fs";
import { scanHeaders } from "../lib/scanner/headers";
import { scanExposure } from "../lib/scanner/exposure";
import { scanCors } from "../lib/scanner/cors";
import { scanCookies } from "../lib/scanner/cookies";
import { scanTls } from "../lib/scanner/tls";
import { scanOpenRedirect } from "../lib/scanner/redirect";
import { scanAuth } from "../lib/scanner/auth";
import { scanDeps } from "../lib/scanner/deps";
import { scanSecrets } from "../lib/scanner/secrets";
import { summarize } from "../lib/scanner/report";
import { writePdf } from "../lib/report/pdf";
import type { Finding } from "../lib/scanner/types";

interface Config {
  authorized: boolean;
  owner: string;
  targets: string[];
  routes?: string[];
  codeDir?: string; // optional: local project dir for dependency + secret scan
}

async function main() {
  const path = process.argv[2];
  if (!path) {
    console.log("Usage: npm run scan scripts/thanos.config.json");
    process.exit(1);
  }
  const cfg = JSON.parse(readFileSync(path, "utf8")) as Config;
  if (!cfg.authorized) {
    throw new Error('Set "authorized": true only for targets you own or are authorized to test.');
  }
  const findings: Finding[] = [];
  for (const t of cfg.targets) {
    const url = new URL(t);
    console.log(`🫰 Snapping ${url.origin} ...`);
    findings.push(
      ...(await scanHeaders(url)),
      ...(await scanExposure(url)),
      ...(await scanCors(url)),
      ...(await scanCookies(url)),
      ...(await scanTls(url)),
      ...(await scanOpenRedirect(url)),
      ...(await scanAuth(url, cfg.routes ?? []))
    );
  }
  if (cfg.codeDir) {
    console.log(`🔍 Auditing code in ${cfg.codeDir} ...`);
    findings.push(...scanDeps(cfg.codeDir), ...scanSecrets(cfg.codeDir));
  }
  const report = summarize(findings);
  writeFileSync("report.json", JSON.stringify(report, null, 2));
  await writePdf(report, "report.pdf");
  console.log(`\n${report.verdict}`);
  for (const f of report.sorted) {
    const score = typeof f.cvss === "number" ? ` (CVSS ${f.cvss.toFixed(1)}${f.cwe ? `, ${f.cwe}` : ""})` : "";
    console.log(`  [${f.severity.toUpperCase()}]${score} ${f.title} — ${f.fix}`);
  }
  console.log("\nWrote report.json and report.pdf");
}

main().catch((e) => {
  console.error("❌", e.message);
  process.exit(1);
});

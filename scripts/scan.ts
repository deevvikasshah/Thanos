// Local CLI: scan targets you own, straight from your terminal.
// Usage: npm run scan scripts/thanos.config.json
import { readFileSync, writeFileSync } from "node:fs";
import { scanHeaders } from "../lib/scanner/headers";
import { scanExposure } from "../lib/scanner/exposure";
import { summarize } from "../lib/scanner/report";
import type { Finding } from "../lib/scanner/types";

interface Config {
  authorized: boolean;
  owner: string;
  targets: string[];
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
    findings.push(...(await scanHeaders(url)));
    findings.push(...(await scanExposure(url)));
  }
  const report = summarize(findings);
  writeFileSync("report.json", JSON.stringify(report, null, 2));
  console.log(`\n${report.verdict}`);
  for (const f of report.sorted) console.log(`  [${f.severity.toUpperCase()}] ${f.title} — ${f.fix}`);
  console.log("\nWrote report.json");
}

main().catch((e) => {
  console.error("❌", e.message);
  process.exit(1);
});

// Local CLI: turn a scan report into a prioritized remediation plan.
// Usage: npm run triage [report.json]   (defaults to ./report.json)
import { readFileSync, writeFileSync } from "node:fs";
import { triage } from "../lib/triage/llm";
import type { Report } from "../lib/scanner/types";

async function main() {
  const path = process.argv[2] || "report.json";
  const report = JSON.parse(readFileSync(path, "utf8")) as Report;
  const md = await triage(report);
  writeFileSync("remediation.md", md);
  console.log("Wrote remediation.md");
}

main().catch((e) => {
  console.error("❌", e.message);
  process.exit(1);
});

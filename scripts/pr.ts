// Local CLI: open a DRAFT remediation PR on the CURRENT repo (your own).
// Writes remediation.md, applies only provably-safe mechanical hardening,
// and opens a draft PR for human review. Requires git + gh (authenticated).
// Usage: npm run pr [report.json]
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { triage } from "../lib/triage/llm";
import type { Report } from "../lib/scanner/types";

function sh(cmd: string, args: string[]): string {
  return execFileSync(cmd, args, { encoding: "utf8" }).trim();
}

async function main() {
  const path = process.argv[2] || "report.json";
  if (!existsSync(path)) throw new Error("No report.json — run `npm run scan` first.");
  const report = JSON.parse(readFileSync(path, "utf8")) as Report;

  const applied: string[] = [];
  // Only safe, universal auto-fix: make sure env files can't be committed.
  if (existsSync(".gitignore")) {
    const gi = readFileSync(".gitignore", "utf8");
    const lines = gi.split(/\r?\n/);
    const need = [".env", ".env*.local"].filter((x) => !lines.includes(x));
    if (need.length) {
      appendFileSync(".gitignore", "\n" + need.join("\n") + "\n");
      applied.push("Added " + need.join(", ") + " to .gitignore");
    }
  }

  let md = await triage(report);
  if (applied.length) md += "\n\n## Auto-applied (safe)\n" + applied.map((a) => `- ${a}`).join("\n") + "\n";
  md += "\n> Remaining items are proposed for review — Thanos does not auto-rewrite your code.\n";
  writeFileSync("remediation.md", md);

  const branch = `thanos/remediation-${new Date().toISOString().slice(0, 10)}`;
  sh("git", ["checkout", "-b", branch]);
  sh("git", ["add", "remediation.md", ".gitignore"]);
  sh("git", ["commit", "-m", "Thanos: security remediation plan"]);
  sh("git", ["push", "-u", "origin", branch]);
  const url = sh("gh", ["pr", "create", "--draft", "--title", "Thanos: security remediation", "--body-file", "remediation.md"]);
  console.log("Draft PR opened: " + url);
}

main().catch((e) => {
  console.error("❌", e.message);
  process.exit(1);
});

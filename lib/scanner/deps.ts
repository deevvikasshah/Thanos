import { execFileSync } from "node:child_process";
import type { Finding, Severity } from "./types";

// Local only (CLI): runs `npm audit` in a project directory you own.
export function scanDeps(codeDir: string): Finding[] {
  let json: any;
  try {
    json = JSON.parse(execFileSync("npm", ["audit", "--json"], { cwd: codeDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));
  } catch (e: any) {
    try {
      json = JSON.parse(e.stdout || "{}");
    } catch {
      return [{ severity: "info", title: "npm audit could not run", where: codeDir, impact: "No lockfile, or dependencies not installed.", fix: "Run `npm install` in the project, then re-scan." }];
    }
  }
  const vulns = json.vulnerabilities || {};
  const out: Finding[] = [];
  for (const name of Object.keys(vulns)) {
    const raw = vulns[name].severity as string;
    const sev: Severity = raw === "moderate" ? "medium" : (["critical", "high", "low"].includes(raw) ? (raw as Severity) : "low");
    out.push({ severity: sev, title: `Vulnerable dependency: ${name}`, where: name, impact: `${raw} severity reported by npm audit.`, fix: `Run \`npm audit fix\` or bump ${name}; review breaking changes.` });
  }
  return out;
}

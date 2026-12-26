import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "./types";

// Local only (CLI): walks a project directory you own looking for committed secrets.
const SKIP = new Set(["node_modules", ".git", "dist", "build", ".next"]);

const PATTERNS: { name: string; re: RegExp; severity: Severity }[] = [
  { name: "AWS access key", re: /AKIA[0-9A-Z]{16}/, severity: "critical" },
  { name: "Private key block", re: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/, severity: "critical" },
  { name: "Supabase service_role key", re: /service_role[\s\S]{0,40}eyJ[A-Za-z0-9_-]{20,}/, severity: "critical" },
  { name: "Hardcoded API key/secret", re: /(api[_-]?key|secret|token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/i, severity: "high" },
];

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const full = join(dir, name);
    const s = statSync(full);
    if (s.isDirectory()) yield* walk(full);
    else if (s.size < 1_000_000) yield full;
  }
}

export function scanSecrets(codeDir: string): Finding[] {
  const out: Finding[] = [];
  for (const file of walk(codeDir)) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const p of PATTERNS) {
      if (p.re.test(text)) out.push({ severity: p.severity, title: `Possible ${p.name} committed`, where: file, impact: "A secret is present in source code.", fix: "Move it to an env var, ROTATE the key, and add the file to .gitignore." });
    }
  }
  return out;
}

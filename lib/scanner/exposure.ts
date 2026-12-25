import type { Finding, Severity } from "./types";

// Non-destructive: does a sensitive file answer publicly on the target origin?
const PATHS: { path: string; sig: RegExp; severity: Severity; impact: string }[] = [
  { path: "/.env", sig: /[A-Z0-9_]+=/, severity: "critical", impact: "Environment secrets (keys, DB URLs) served to the public." },
  { path: "/.git/config", sig: /\[core\]/, severity: "high", impact: "Source history may be downloadable, leaking code and secrets." },
  { path: "/config.json", sig: /[:{]/, severity: "medium", impact: "App config may expose internal settings or keys." },
  { path: "/backup.zip", sig: /./, severity: "high", impact: "A public backup archive can expose the whole app." },
  { path: "/.DS_Store", sig: /./, severity: "low", impact: "Reveals directory structure and filenames." },
];

export async function scanExposure(target: URL): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const p of PATHS) {
    try {
      const res = await fetch(new URL(p.path, target.origin).toString(), { redirect: "manual", signal: AbortSignal.timeout(8000) });
      if (res.status === 200) {
        const body = (await res.text()).slice(0, 2000);
        if (p.sig.test(body)) {
          out.push({ severity: p.severity, title: `Sensitive file exposed: ${p.path}`, where: new URL(p.path, target.origin).toString(), impact: p.impact, fix: `Block ${p.path} at the server/CDN and keep it out of the deploy output.` });
        }
      }
    } catch {
      /* unreachable path = good */
    }
  }
  return out;
}

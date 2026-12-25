import type { Finding, Severity } from "./types";

const REQUIRED: { name: string; header: string; severity: Severity; impact: string; fix: string }[] = [
  { name: "Content-Security-Policy", header: "content-security-policy", severity: "high", impact: "No CSP — a single injected script can run freely (XSS).", fix: "Add a Content-Security-Policy restricting script/style/connect sources." },
  { name: "HSTS", header: "strict-transport-security", severity: "medium", impact: "Browsers may fall back to HTTP, enabling downgrade/MITM.", fix: "Set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload" },
  { name: "X-Frame-Options", header: "x-frame-options", severity: "medium", impact: "Page can be framed — clickjacking.", fix: "Set X-Frame-Options: DENY (or frame-ancestors 'none' in CSP)." },
  { name: "X-Content-Type-Options", header: "x-content-type-options", severity: "low", impact: "MIME sniffing can turn uploads into executable types.", fix: "Set X-Content-Type-Options: nosniff" },
  { name: "Referrer-Policy", header: "referrer-policy", severity: "low", impact: "Full URLs may leak to third parties via Referer.", fix: "Set Referrer-Policy: strict-origin-when-cross-origin" },
];

export async function scanHeaders(target: URL): Promise<Finding[]> {
  const out: Finding[] = [];
  let res: Response;
  try {
    res = await fetch(target.origin, { redirect: "follow", signal: AbortSignal.timeout(10000) });
  } catch (e) {
    return [{ severity: "info", title: "Could not reach target", where: target.origin, impact: String(e), fix: "Confirm the site is live and reachable over HTTPS." }];
  }
  for (const r of REQUIRED) {
    if (!res.headers.get(r.header)) {
      out.push({ severity: r.severity, title: `Missing ${r.name} header`, where: target.origin, impact: r.impact, fix: r.fix });
    }
  }
  const server = res.headers.get("server");
  if (server && /\d/.test(server)) {
    out.push({ severity: "low", title: "Server version exposed", where: `Server: ${server}`, impact: "Version fingerprinting helps attackers pick known exploits.", fix: "Trim or hide the Server header at the CDN/server." });
  }
  return out;
}

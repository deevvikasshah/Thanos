import type { Finding } from "./types";

// Non-destructive: append a benign redirect param pointing at example.com and
// see whether the server will bounce to it. No payloads, no exploitation.
const PARAMS = ["next", "redirect", "url", "return", "returnTo", "dest"];

export async function scanOpenRedirect(target: URL): Promise<Finding[]> {
  const canary = "https://example.com/";
  for (const p of PARAMS) {
    try {
      const u = new URL(target.origin);
      u.searchParams.set(p, canary);
      const res = await fetch(u.toString(), { redirect: "manual", signal: AbortSignal.timeout(8000) });
      const loc = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && loc) {
        try {
          if (new URL(loc, target.origin).hostname === "example.com") {
            return [{ severity: "medium", title: `Possible open redirect via ?${p}=`, where: u.toString(), impact: "Attackers can craft links on your domain that bounce users to phishing sites.", fix: `Validate the ${p} parameter against internal paths; never redirect to an arbitrary absolute URL.` }];
          }
        } catch {
          /* bad Location, ignore */
        }
      }
    } catch {
      /* param not handled, good */
    }
  }
  return [];
}

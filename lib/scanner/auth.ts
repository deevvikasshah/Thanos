import type { Finding } from "./types";

// Given routes the owner lists, GET each without credentials and flag any
// sensitive-looking path that answers 200. A plain GET — nothing destructive.
const SENSITIVE = /\/(admin|dashboard|internal|config|settings|users?|accounts?)(\/|$)/i;

export async function scanAuth(target: URL, routes: string[] = []): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const route of routes.slice(0, 20)) {
    try {
      const u = new URL(route, target.origin);
      const res = await fetch(u.toString(), { redirect: "manual", signal: AbortSignal.timeout(8000) });
      if (res.status === 200 && SENSITIVE.test(u.pathname)) {
        out.push({ severity: "high", title: `Sensitive route reachable without auth: ${u.pathname}`, where: u.toString(), impact: "A route that looks protected returns 200 to an unauthenticated request.", fix: "Require auth/authorization on this route and return 401/403 when it's absent." });
      }
    } catch {
      /* unreachable route, skip */
    }
  }
  return out;
}

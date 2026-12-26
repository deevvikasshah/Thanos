import type { Finding } from "./types";

export async function scanCookies(target: URL): Promise<Finding[]> {
  let res: Response;
  try {
    res = await fetch(target.origin, { redirect: "follow", signal: AbortSignal.timeout(10000) });
  } catch {
    return [];
  }
  const h = res.headers as Headers & { getSetCookie?: () => string[] };
  const cookies = typeof h.getSetCookie === "function" ? h.getSetCookie() : (res.headers.get("set-cookie") ? [res.headers.get("set-cookie") as string] : []);
  const out: Finding[] = [];
  for (const c of cookies) {
    const name = c.split("=")[0].trim();
    const low = c.toLowerCase();
    const missing: string[] = [];
    if (!low.includes("secure")) missing.push("Secure");
    if (!low.includes("httponly")) missing.push("HttpOnly");
    if (!low.includes("samesite")) missing.push("SameSite");
    if (missing.length) {
      out.push({ severity: missing.includes("HttpOnly") ? "medium" : "low", title: `Cookie "${name}" missing ${missing.join(", ")}`, where: target.origin, impact: "Cookies without these flags can be stolen via XSS or sent cross-site (CSRF).", fix: `Set ${missing.join(", ")} on the ${name} cookie.` });
    }
  }
  return out;
}

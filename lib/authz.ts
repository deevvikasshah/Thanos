import { createHmac } from "crypto";

const SECRET = process.env.THANOS_SECRET || "change-me-in-env";

/**
 * Per-domain ownership token. Only someone who controls the domain can serve
 * a file containing this token at the domain root, so serving it = proof of
 * ownership. HMAC keyed by THANOS_SECRET so tokens can't be forged.
 */
export function expectedToken(domain: string): string {
  return "thanos-" + createHmac("sha256", SECRET).update(domain.toLowerCase()).digest("hex").slice(0, 40);
}

/** Parse input to a URL and block internal / SSRF targets on a public deploy. */
export function normalizeTarget(input: string): URL | null {
  try {
    const u = new URL(input.includes("://") ? input : "https://" + input);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const host = u.hostname.toLowerCase();
    const internal =
      host === "localhost" ||
      host === "0.0.0.0" ||
      host === "[::1]" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host);
    if (internal && process.env.NODE_ENV === "production") return null;
    return u;
  } catch {
    return null;
  }
}

/** RULE 0: a live target is scannable only if it serves its own valid token. */
export async function isVerified(target: URL): Promise<boolean> {
  const tokenUrl = new URL("/thanos-verify.txt", target.origin).toString();
  try {
    const res = await fetch(tokenUrl, { cache: "no-store", signal: AbortSignal.timeout(8000) });
    if (!res.ok) return false;
    const body = (await res.text()).trim();
    return body === expectedToken(target.hostname);
  } catch {
    return false;
  }
}

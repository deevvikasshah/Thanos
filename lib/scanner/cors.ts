import type { Finding } from "./types";

// Non-destructive: send one benign Origin header and read the CORS response.
export async function scanCors(target: URL): Promise<Finding[]> {
  const evil = "https://evil.example.com";
  try {
    const res = await fetch(target.origin, { headers: { Origin: evil }, redirect: "follow", signal: AbortSignal.timeout(10000) });
    const acao = res.headers.get("access-control-allow-origin");
    const acac = res.headers.get("access-control-allow-credentials");
    if (!acao) return [];
    if (acao === "*" && acac === "true") {
      return [{ severity: "high", title: "Insecure CORS: wildcard with credentials", where: target.origin, impact: "Any website can read authenticated responses from this origin.", fix: "Never pair Access-Control-Allow-Origin: * with Allow-Credentials: true. Echo only allowlisted origins." }];
    }
    if (acao === evil) {
      return [{ severity: acac === "true" ? "high" : "medium", title: "Insecure CORS: reflects arbitrary Origin", where: target.origin, impact: `The server echoes any Origin, so attacker sites may read responses${acac === "true" ? " with credentials." : "."}`, fix: "Validate Origin against an allowlist instead of reflecting it." }];
    }
    return [];
  } catch {
    return [];
  }
}

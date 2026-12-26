import { connect } from "node:tls";
import type { Finding } from "./types";

// Reads the certificate and negotiated protocol. No data is sent beyond the handshake.
export function scanTls(target: URL): Promise<Finding[]> {
  return new Promise((resolve) => {
    if (target.protocol !== "https:") {
      resolve([{ severity: "high", title: "Site not served over HTTPS", where: target.origin, impact: "Traffic can be read or modified in transit.", fix: "Serve over HTTPS and redirect HTTP to HTTPS." }]);
      return;
    }
    const host = target.hostname;
    const port = target.port ? Number(target.port) : 443;
    const socket = connect({ host, port, servername: host, timeout: 8000 }, () => {
      const out: Finding[] = [];
      const cert = socket.getPeerCertificate();
      if (cert && cert.valid_to) {
        const daysLeft = Math.round((new Date(cert.valid_to).getTime() - Date.now()) / 86_400_000);
        if (daysLeft < 0) out.push({ severity: "critical", title: "TLS certificate expired", where: host, impact: "Browsers block the site and all traffic is untrusted.", fix: "Renew the certificate now." });
        else if (daysLeft < 15) out.push({ severity: "medium", title: `TLS certificate expires in ${daysLeft} days`, where: host, impact: "Imminent expiry will break the site for every visitor.", fix: "Renew or enable auto-renewal." });
      }
      const proto = socket.getProtocol();
      if (proto && /TLSv1(\.0|\.1)?$/.test(proto)) out.push({ severity: "medium", title: `Weak TLS protocol negotiated: ${proto}`, where: host, impact: "Legacy TLS versions have known weaknesses.", fix: "Require TLS 1.2 or higher." });
      socket.end();
      resolve(out);
    });
    socket.on("timeout", () => { socket.destroy(); resolve([]); });
    socket.on("error", () => resolve([]));
  });
}

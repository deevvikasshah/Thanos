"use client";
import { useState } from "react";
import type { CSSProperties } from "react";

const COLOR: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#9ca3af",
};

interface Finding {
  severity: string;
  title: string;
  where: string;
  impact: string;
  fix: string;
  cvss?: number;
  cwe?: string;
  vector?: string;
}
interface Report {
  target?: string;
  counts: Record<string, number>;
  sorted: Finding[];
  verdict: string;
}

export default function Home() {
  const [target, setTarget] = useState("");
  const [verify, setVerify] = useState<{ token: string; instructions: string; verified: boolean } | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState<"" | "verify" | "scan">("");
  const [err, setErr] = useState("");

  async function getToken() {
    setLoading("verify");
    setReport(null);
    setErr("");
    try {
      const r = await fetch(`/api/verify?target=${encodeURIComponent(target)}`);
      const j = await r.json();
      if (j.error) setErr(j.error);
      else setVerify(j);
    } catch {
      setErr("Request failed.");
    } finally {
      setLoading("");
    }
  }

  async function scan() {
    setLoading("scan");
    setErr("");
    try {
      const r = await fetch("/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target }),
      });
      const j = await r.json();
      if (j.error) setErr(j.error);
      else setReport(j);
    } catch {
      setErr("Request failed.");
    } finally {
      setLoading("");
    }
  }

  return (
    <main style={{ maxWidth: 760, margin: "0 auto", padding: "48px 20px" }}>
      <h1 style={{ fontSize: 44, margin: 0 }}>🫰 Thanos</h1>
      <p style={{ color: "#a78bfa", marginTop: 4 }}>
        Authorized security scanner. Scans a target only when it serves a valid ownership token.
      </p>

      <div style={{ display: "flex", gap: 8, marginTop: 24 }}>
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://your-app.vercel.app"
          style={inputStyle}
        />
        <button onClick={getToken} disabled={!target || !!loading} style={btn("#7c3aed")}>
          {loading === "verify" ? "…" : "Get token"}
        </button>
      </div>

      {err && <p style={{ color: "#f87171", marginTop: 12 }}>⚠️ {err}</p>}

      {verify && (
        <div style={card}>
          <b>Step 1 — prove you own it</b>
          <p style={{ fontSize: 14, color: "#c4b5fd" }}>{verify.instructions}</p>
          <code style={tokenBox}>{verify.token}</code>
          <p style={{ fontSize: 13, color: verify.verified ? "#22c55e" : "#f97316" }}>
            {verify.verified ? "✅ Verified — you can scan." : "⏳ Token not found yet. Place the file, then snap."}
          </p>
          <button onClick={scan} disabled={!!loading} style={{ ...btn("#dc2626"), marginTop: 10 }}>
            {loading === "scan" ? "Snapping…" : "🫰 Snap (scan)"}
          </button>
        </div>
      )}

      {report && (
        <div style={{ marginTop: 24 }} id="report">
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            {Object.entries(report.counts).map(([s, n]) => (
              <span key={s} style={pill(COLOR[s])}>
                {s}: {n}
              </span>
            ))}
            <button onClick={() => window.print()} style={{ ...btn("#7c3aed"), padding: "6px 12px", fontSize: 13 }} className="no-print">
              ⬇ Save as PDF
            </button>
          </div>
          <p style={{ marginTop: 14, fontStyle: "italic", color: "#c4b5fd" }}>{report.verdict}</p>
          {report.sorted.map((f, i) => (
            <div key={i} style={{ ...findingCard, borderLeft: `4px solid ${COLOR[f.severity]}` }}>
              <div style={{ display: "flex", gap: 8, alignItems: "baseline", flexWrap: "wrap" }}>
                <span style={{ color: COLOR[f.severity], fontWeight: 700, fontSize: 12, textTransform: "uppercase", letterSpacing: 1 }}>
                  {f.severity}
                </span>
                {typeof f.cvss === "number" && f.cvss > 0 && (
                  <span style={{ fontSize: 12, color: "#c4b5fd" }}>CVSS {f.cvss.toFixed(1)}</span>
                )}
                {f.cwe && <span style={{ fontSize: 12, color: "#9ca3af" }}>{f.cwe}</span>}
              </div>
              <div style={{ fontWeight: 600, margin: "2px 0" }}>{f.title}</div>
              <div style={{ fontSize: 13, color: "#a78bfa", wordBreak: "break-all" }}>{f.where}</div>
              <div style={{ fontSize: 13, marginTop: 6 }}><b>Impact:</b> {f.impact}</div>
              <div style={{ fontSize: 13, marginTop: 2 }}><b>Fix:</b> {f.fix}</div>
              {f.vector && <div style={{ fontSize: 11, color: "#6b7280", marginTop: 4 }}>{f.vector}</div>}
            </div>
          ))}
          <style>{`@media print {
            body { background: #fff !important; color: #000 !important; }
            .no-print { display: none !important; }
            main > *:not(#report), footer { display: none; }
            #report * { color: #000 !important; }
          }`}</style>
        </div>
      )}

      <footer style={{ marginTop: 48, fontSize: 12, color: "#6b7280", lineHeight: 1.6 }}>
        Thanos scans a target only when it serves a valid thanos-verify.txt token — i.e. a target you
        control. Don&apos;t point it at anything you don&apos;t own or have written permission to test.
      </footer>
    </main>
  );
}

const inputStyle: CSSProperties = {
  flex: 1,
  padding: "12px 14px",
  borderRadius: 10,
  border: "1px solid #4c1d95",
  background: "#160f24",
  color: "#ede9fe",
  fontSize: 15,
};
const card: CSSProperties = { marginTop: 20, padding: 16, borderRadius: 12, background: "#160f24", border: "1px solid #4c1d95" };
const tokenBox: CSSProperties = { display: "block", padding: 10, background: "#0b0712", borderRadius: 8, wordBreak: "break-all", fontSize: 13, margin: "8px 0" };
const findingCard: CSSProperties = { marginTop: 12, padding: 14, borderRadius: 10, background: "#160f24" };

function btn(bg: string): CSSProperties {
  return { padding: "12px 16px", borderRadius: 10, border: 0, background: bg, color: "#fff", fontWeight: 700, cursor: "pointer", fontSize: 15 };
}
function pill(c: string): CSSProperties {
  return { padding: "6px 12px", borderRadius: 20, background: c + "22", color: c, fontWeight: 600, fontSize: 13 };
}

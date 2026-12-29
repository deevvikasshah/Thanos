import PDFDocument from "pdfkit";
import { createWriteStream } from "node:fs";
import type { Report, Severity } from "../scanner/types";

const COLOR: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#9ca3af",
};

// Branded PDF report. Pure JS (pdfkit) — no headless browser needed.
export function writePdf(report: Report, outPath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 50, size: "A4" });
    const stream = createWriteStream(outPath);
    doc.pipe(stream);

    doc.fontSize(26).fillColor("#7c3aed").text("🫰 Thanos — Security Audit");
    doc.moveDown(0.2).fontSize(10).fillColor("#666666").text(`${report.target ?? "target"}   ·   ${new Date().toLocaleString()}`);
    doc.moveDown(0.6).fontSize(12).fillColor("#111111").text(report.verdict);

    const c = report.counts;
    doc.moveDown(0.4).fontSize(11).fillColor("#333333")
      .text(`Critical ${c.critical}   ·   High ${c.high}   ·   Medium ${c.medium}   ·   Low ${c.low}   ·   Info ${c.info}`);
    doc.moveDown(0.2).fontSize(9).fillColor("#999999").text("CVSS scores are indicative base scores for triage; confirm before acting.");
    doc.moveDown(1);

    for (const f of report.sorted) {
      if (doc.y > 740) doc.addPage();
      doc.fontSize(13).fillColor(COLOR[f.severity]).text(`[${f.severity.toUpperCase()}] ${f.title}`);
      const meta = [
        typeof f.cvss === "number" ? `CVSS ${f.cvss.toFixed(1)}` : null,
        f.cwe ?? null,
        f.vector ?? null,
      ].filter(Boolean).join("   ·   ");
      if (meta) doc.fontSize(8).fillColor("#666666").text(meta);
      doc.fontSize(9.5).fillColor("#222222");
      doc.text(`Where:  ${f.where}`);
      doc.text(`Impact: ${f.impact}`);
      doc.text(`Fix:    ${f.fix}`);
      doc.moveDown(0.8);
    }

    doc.end();
    stream.on("finish", () => resolve());
    stream.on("error", reject);
  });
}

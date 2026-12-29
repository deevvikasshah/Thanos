#!/usr/bin/env node
// Thanos MCP server — lets Claude Code (or any MCP client) drive Thanos:
//   verify ownership, run the audit, check a quotation. Stdio transport.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { normalizeTarget, isVerified, expectedToken } from "../lib/authz";
import { scanHeaders } from "../lib/scanner/headers";
import { scanExposure } from "../lib/scanner/exposure";
import { scanCors } from "../lib/scanner/cors";
import { scanCookies } from "../lib/scanner/cookies";
import { scanTls } from "../lib/scanner/tls";
import { scanOpenRedirect } from "../lib/scanner/redirect";
import { scanAuth } from "../lib/scanner/auth";
import { summarize } from "../lib/scanner/report";
import { checkQuote, type Quote } from "../lib/scanner/quotation";
import type { Finding } from "../lib/scanner/types";

async function runScan(targetStr: string, routes: string[]) {
  const target = normalizeTarget(targetStr);
  if (!target) return { error: "Invalid or disallowed target." };
  // RULE 0 — ownership must be proven before any scan.
  if (!(await isVerified(target))) {
    return { error: `Ownership not verified. Serve "${expectedToken(target.hostname)}" at ${target.origin}/thanos-verify.txt first (use thanos_verify for details).` };
  }
  const findings: Finding[] = (
    await Promise.all([
      scanHeaders(target),
      scanExposure(target),
      scanCors(target),
      scanCookies(target),
      scanTls(target),
      scanOpenRedirect(target),
      scanAuth(target, routes),
    ])
  ).flat();
  return { target: target.origin, ...summarize(findings) };
}

const TOOLS = [
  {
    name: "thanos_verify",
    description: "Get the ownership-verification token for a target you own. Serve it at /thanos-verify.txt, then scan.",
    inputSchema: { type: "object", properties: { target: { type: "string", description: "A URL or host you own." } }, required: ["target"] },
  },
  {
    name: "thanos_scan",
    description: "Run Thanos's non-destructive security audit on a target you've verified you own. Returns CVSS/CWE-scored findings.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "A URL or host you own and have verified." },
        routes: { type: "array", items: { type: "string" }, description: "Optional sensitive routes to check for missing auth, e.g. ['/admin']." },
      },
      required: ["target"],
    },
  },
  {
    name: "thanos_quote",
    description: "Check a quotation / EPT: recompute totals from line items and flag mismatches.",
    inputSchema: {
      type: "object",
      properties: {
        items: {
          type: "array",
          items: { type: "object", properties: { name: { type: "string" }, qty: { type: "number" }, unitPrice: { type: "number" } }, required: ["name", "qty", "unitPrice"] },
        },
        taxRate: { type: "number" },
        discount: { type: "number" },
        statedTotal: { type: "number" },
      },
      required: ["items", "statedTotal"],
    },
  },
];

async function main() {
  const server = new Server({ name: "thanos", version: "1.1.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const { name } = req.params;
    const a = (req.params.arguments ?? {}) as Record<string, unknown>;
    let result: unknown;
    if (name === "thanos_verify") {
      const target = normalizeTarget(String(a.target ?? ""));
      result = target
        ? {
            target: target.origin,
            token: expectedToken(target.hostname),
            file: "thanos-verify.txt",
            instructions: `Serve this token at ${target.origin}/thanos-verify.txt, then run thanos_scan.`,
            verified: await isVerified(target),
          }
        : { error: "Invalid or disallowed target." };
    } else if (name === "thanos_scan") {
      result = await runScan(String(a.target ?? ""), Array.isArray(a.routes) ? (a.routes as string[]) : []);
    } else if (name === "thanos_quote") {
      result = summarize(checkQuote(a as unknown as Quote));
    } else {
      result = { error: `Unknown tool: ${name}` };
    }
    return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
  });
  await server.connect(new StdioServerTransport());
  console.error("Thanos MCP server running on stdio");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

import { NextRequest, NextResponse } from "next/server";
import { normalizeTarget, isVerified } from "@/lib/authz";
import { scanHeaders } from "@/lib/scanner/headers";
import { scanExposure } from "@/lib/scanner/exposure";
import { scanCors } from "@/lib/scanner/cors";
import { scanCookies } from "@/lib/scanner/cookies";
import { scanTls } from "@/lib/scanner/tls";
import { scanOpenRedirect } from "@/lib/scanner/redirect";
import { scanAuth } from "@/lib/scanner/auth";
import { summarize } from "@/lib/scanner/report";

export const runtime = "nodejs";
export const maxDuration = 30;

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => ({ target: "" }));
  const target = normalizeTarget(body.target || "");
  if (!target) {
    return NextResponse.json({ error: "Invalid or disallowed target." }, { status: 400 });
  }

  // RULE 0 — never scan a target that hasn't proven ownership.
  if (!(await isVerified(target))) {
    return NextResponse.json(
      { error: "Ownership not verified. Get your token from /api/verify and serve it at /thanos-verify.txt first." },
      { status: 403 }
    );
  }

  const routes = Array.isArray(body.routes) ? (body.routes as string[]) : [];
  const findings = (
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

  return NextResponse.json({ target: target.origin, ...summarize(findings) });
}

import { NextRequest, NextResponse } from "next/server";
import { expectedToken, normalizeTarget, isVerified } from "@/lib/authz";

export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const input = req.nextUrl.searchParams.get("target") || "";
  const target = normalizeTarget(input);
  if (!target) {
    return NextResponse.json({ error: "Invalid or disallowed target." }, { status: 400 });
  }

  const token = expectedToken(target.hostname);
  const verified = await isVerified(target);

  return NextResponse.json({
    target: target.origin,
    token,
    file: "thanos-verify.txt",
    instructions: `Create a file named thanos-verify.txt containing exactly this token, served at ${target.origin}/thanos-verify.txt, then run the scan.`,
    verified,
  });
}

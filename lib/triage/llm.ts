import type { Report, Finding } from "../scanner/types";

// Provider-agnostic triage. BYO key or a local model; falls back to a
// deterministic plan if no provider is configured or the call fails.
// Providers: anthropic | openai | ollama. It only ever asks for a
// remediation plan — never exploit code.

type Provider = "anthropic" | "openai" | "ollama" | "none";

function detectProvider(): Provider {
  const p = (process.env.THANOS_LLM_PROVIDER || "").toLowerCase();
  if (p === "anthropic" || p === "openai" || p === "ollama") return p;
  if (process.env.ANTHROPIC_API_KEY) return "anthropic";
  if (process.env.OPENAI_API_KEY) return "openai";
  if (process.env.OLLAMA_HOST) return "ollama";
  return "none";
}

function buildPrompt(report: Report): string {
  const findings = report.sorted.map((f: Finding) => ({
    severity: f.severity,
    title: f.title,
    cvss: f.cvss,
    cwe: f.cwe,
    where: f.where,
    fix: f.fix,
  }));
  return [
    "You are a defensive security remediation assistant.",
    "Given these scanner findings for an app the user owns, write a concise, prioritized remediation plan in Markdown.",
    "For each finding give a one-line, concrete fix a developer can apply. Group by severity, worst first.",
    "Do NOT write exploits, payloads, or attack code — remediation only.",
    "",
    `Verdict: ${report.verdict}`,
    `Findings JSON:\n${JSON.stringify(findings, null, 2)}`,
  ].join("\n");
}

function fallbackPlan(report: Report): string {
  const order: Finding["severity"][] = ["critical", "high", "medium", "low", "info"];
  let md = `# Thanos remediation plan\n\n_${report.verdict}_\n\n`;
  for (const sev of order) {
    const items = report.sorted.filter((f) => f.severity === sev);
    if (!items.length) continue;
    md += `## ${sev[0].toUpperCase()}${sev.slice(1)}\n`;
    for (const f of items) {
      const tag = [typeof f.cvss === "number" && f.cvss > 0 ? `CVSS ${f.cvss.toFixed(1)}` : null, f.cwe].filter(Boolean).join(", ");
      md += `- [ ] **${f.title}**${tag ? ` (${tag})` : ""} — ${f.fix}\n`;
    }
    md += "\n";
  }
  md += "_Generated without an LLM (no provider configured). Set THANOS_LLM_PROVIDER + an API key, or OLLAMA_HOST, for an AI-written plan._\n";
  return md;
}

async function callAnthropic(prompt: string): Promise<string> {
  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": process.env.ANTHROPIC_API_KEY ?? "", "anthropic-version": "2023-06-01" },
    body: JSON.stringify({ model: process.env.THANOS_LLM_MODEL || "claude-3-5-haiku-latest", max_tokens: 2000, messages: [{ role: "user", content: prompt }] }),
  });
  const j = await res.json();
  return j?.content?.[0]?.text ?? "";
}

async function callOpenAI(prompt: string): Promise<string> {
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${process.env.OPENAI_API_KEY ?? ""}` },
    body: JSON.stringify({ model: process.env.THANOS_LLM_MODEL || "gpt-4o-mini", messages: [{ role: "user", content: prompt }] }),
  });
  const j = await res.json();
  return j?.choices?.[0]?.message?.content ?? "";
}

async function callOllama(prompt: string): Promise<string> {
  const host = process.env.OLLAMA_HOST || "http://localhost:11434";
  const res = await fetch(`${host}/api/chat`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: process.env.THANOS_LLM_MODEL || "llama3.1", stream: false, messages: [{ role: "user", content: prompt }] }),
  });
  const j = await res.json();
  return j?.message?.content ?? "";
}

export async function triage(report: Report): Promise<string> {
  const provider = detectProvider();
  if (provider === "none") return fallbackPlan(report);
  try {
    const prompt = buildPrompt(report);
    const text =
      provider === "anthropic" ? await callAnthropic(prompt) : provider === "openai" ? await callOpenAI(prompt) : await callOllama(prompt);
    return text.trim() ? `${text.trim()}\n\n---\n_Triaged by Thanos via ${provider}._\n` : fallbackPlan(report);
  } catch {
    return fallbackPlan(report);
  }
}

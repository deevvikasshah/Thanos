# 🫰 Thanos

**An authorized security + QA scanner.** Thanos attacks the things *you* build — finds the flaws, ranks them, and tells you exactly how to fix them. It scans a live target **only when that target proves you own it**, so it can be exposed publicly without becoming an open weapon.

Built with Next.js (App Router) + TypeScript. Deployable on Vercel in one click.

---

## The ownership gate (why this is safe to host)

A public scanner that scans anything is a weapon. Thanos won't:

1. Enter your URL → `GET /api/verify` returns a **token** unique to that domain (HMAC of the domain + a server secret).
2. You serve that token at `https://your-site/thanos-verify.txt`. Only someone who controls the domain can do that.
3. `POST /api/scan` re-checks the token before scanning. No token → `403`. Internal/SSRF hosts are blocked in production.

So Thanos can only ever scan sites **you control**. Pointed there, it runs the same checks a real attacker would.

## What it checks

All checks are **non-destructive** — Thanos observes and reports, it never exploits. Every finding is scored with an indicative **CVSS 3.1** base score + **CWE** mapping, and the CLI exports a branded **PDF report** (`report.pdf`); the web UI has a one-click **Save as PDF**.

| Pass | Finds | Where |
|---|---|---|
| **headers** | Missing CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy; leaked Server version | web + CLI |
| **exposure** | Public `.env`, `.git/config`, `config.json`, `backup.zip`, `.DS_Store` | web + CLI |
| **cors** | Wildcard-with-credentials, Origin reflection | web + CLI |
| **cookies** | Missing `Secure` / `HttpOnly` / `SameSite` flags | web + CLI |
| **tls** | Expired / soon-to-expire certificate, weak TLS version, no HTTPS | web + CLI |
| **redirect** | Open redirect via common params (benign `example.com` canary) | web + CLI |
| **auth** | Sensitive routes you list that answer `200` without a session | web + CLI |
| **deps** | Vulnerable dependencies via `npm audit` | CLI (local) |
| **secrets** | AWS keys, private keys, Supabase `service_role`, hardcoded API keys in source | CLI (local) |
| **quotation** | Quotation / EPT totals that don't add up, zero-qty or negative-price items | CLI |

Roadmap: Supabase RLS audit, Lighthouse perf/SEO, axe accessibility.

## Run locally

```bash
npm install
cp .env.example .env.local        # set THANOS_SECRET
npm run dev                        # http://localhost:3000
```

Terminal-only (no ownership gate needed — you run it against your own listed targets):

```bash
cp scripts/thanos.config.example.json scripts/thanos.config.json   # add targets, set authorized:true
npm run scan scripts/thanos.config.json
npm run quote scripts/quote.example.json
```

## Deploy on Vercel

1. Import this repo in Vercel.
2. Add env var `THANOS_SECRET` = a long random string.
3. Deploy. That's it — the ownership gate keeps it safe to leave public.

## Project layout

```
app/            Next.js UI + /api/verify + /api/scan
lib/authz.ts    ownership token + SSRF guard  (RULE 0)
lib/scanner/    headers, exposure, cors, cookies, tls, redirect, auth, deps, secrets, quotation, cvss, report
lib/report/     branded PDF generator (pdfkit)
lib/triage/     LLM remediation (Anthropic / OpenAI / Ollama, graceful fallback)
mcp/            MCP server (drive Thanos from Claude Code)
scripts/        local CLI (scan, quote, triage, pr)
skill/          /thanos Claude skill
```

## Triage + fix PR

Turn a scan into a prioritized remediation plan, and optionally open a draft PR on your own repo:

```bash
npm run scan scripts/thanos.config.json
THANOS_LLM_PROVIDER=anthropic ANTHROPIC_API_KEY=sk-... npm run triage   # → remediation.md
npm run pr                                                               # draft PR (needs gh)
```

The triage layer is **bring-your-own-model** — Anthropic, OpenAI, or a local **Ollama** (`OLLAMA_HOST=...`). No provider set? It still writes a deterministic plan. `npm run pr` writes the plan, applies only provably-safe hardening (e.g. ensuring `.env` is git-ignored), and opens a **draft** PR for review — Thanos never auto-rewrites your code.

## Drive from Claude Code (MCP)

Thanos ships an MCP server exposing `thanos_verify`, `thanos_scan`, and `thanos_quote`, so Claude Code (or any MCP client) can run audits and stream findings.

```bash
npm install
claude mcp add thanos -e THANOS_SECRET=your-secret -- npm --prefix /ABS/PATH/TO/thanos run mcp
```

Then just ask Claude Code: *"thanos_scan my staging site."* It still enforces the ownership gate — `thanos_scan` refuses any target that hasn't served its `/thanos-verify.txt` token.

## As a Claude skill

`skill/SKILL.md` lets `/thanos` audit work built in a chat — code, an artifact, or a quotation — and auto-fix the worst findings.

---

MIT · built by Deev Shah

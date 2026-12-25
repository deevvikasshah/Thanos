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

| Pass | Finds |
|---|---|
| **headers** | Missing CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy; leaked Server version |
| **exposure** | Public `.env`, `.git/config`, `config.json`, `backup.zip`, `.DS_Store` |
| **quotation** | Quotation / EPT totals that don't add up, zero-qty or negative-price items (CLI) |

Roadmap (needs per-target auth + config): authenticated endpoint / IDOR checks, XSS/SQLi probes against your own test DB, Supabase RLS audit, Lighthouse perf/SEO, axe accessibility, `npm audit` + committed-secret scan.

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
lib/scanner/    header, exposure, quotation, report
scripts/        local CLI (scan, quote)
skill/          /thanos Claude skill
```

## As a Claude skill

`skill/SKILL.md` lets `/thanos` audit work built in a chat — code, an artifact, or a quotation — and auto-fix the worst findings.

---

MIT · built by Deev Shah

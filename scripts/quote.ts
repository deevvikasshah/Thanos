// Local CLI: check a quotation / EPT total adds up.
// Usage: npm run quote scripts/quote.example.json
import { readFileSync } from "node:fs";
import { checkQuote, type Quote } from "../lib/scanner/quotation";
import { summarize } from "../lib/scanner/report";

const path = process.argv[2];
if (!path) {
  console.log("Usage: npm run quote scripts/quote.example.json");
  process.exit(1);
}
const q = JSON.parse(readFileSync(path, "utf8")) as Quote;
const report = summarize(checkQuote(q));
console.log(report.verdict);
for (const f of report.sorted) console.log(`  [${f.severity.toUpperCase()}] ${f.title} — ${f.fix}`);

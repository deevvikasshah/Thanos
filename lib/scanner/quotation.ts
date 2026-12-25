import type { Finding } from "./types";

export interface LineItem {
  name: string;
  qty: number;
  unitPrice: number;
}
export interface Quote {
  items: LineItem[];
  taxRate?: number; // e.g. 0.18 for 18% GST
  discount?: number; // absolute amount
  statedTotal: number;
  currency?: string;
}

// For quotations / EPTs: recompute from line items and flag anything that does
// not add up before a client ever sees it.
export function checkQuote(q: Quote): Finding[] {
  const out: Finding[] = [];
  const sub = q.items.reduce((s, i) => s + i.qty * i.unitPrice, 0);
  const afterDisc = sub - (q.discount ?? 0);
  const tax = afterDisc * (q.taxRate ?? 0);
  const total = Math.round((afterDisc + tax) * 100) / 100;

  for (const i of q.items) {
    if (i.qty <= 0 || i.unitPrice < 0) {
      out.push({ severity: "medium", title: `Bad line item: ${i.name}`, where: i.name, impact: `qty=${i.qty}, unitPrice=${i.unitPrice}`, fix: "Fix quantity/price (no zero qty, no negative price)." });
    }
  }
  if (Math.abs(total - q.statedTotal) > 0.01) {
    out.push({ severity: "high", title: "Quotation total does not add up", where: `stated ${q.statedTotal}`, impact: `A client-facing total is wrong (computed ${total}).`, fix: `Set total to ${total} (subtotal ${sub}, discount ${q.discount ?? 0}, tax ${Math.round(tax * 100) / 100}).` });
  }
  return out;
}

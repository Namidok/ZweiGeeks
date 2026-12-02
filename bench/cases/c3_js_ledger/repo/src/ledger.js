"use strict";

/** Amounts are whole cents, so floating point never creeps into a total. */
function balanceCents(entries) {
  return entries.reduce((sum, entry) => sum + entry.amountCents, 0);
}

/** Totals per category, keys sorted, for a stable report. */
function byCategory(entries) {
  const totals = new Map();
  for (const entry of entries) {
    totals.set(entry.category, (totals.get(entry.category) || 0) + entry.amountCents);
  }
  return Object.fromEntries([...totals.entries()].sort(([a], [b]) => a.localeCompare(b)));
}

function formatCents(cents) {
  const sign = cents < 0 ? "-" : "";
  const abs = Math.abs(cents);
  return `${sign}${Math.floor(abs / 100)}.${String(abs % 100).padStart(2, "0")}`;
}

/** "12.5" -> 1250, "-3" -> -300; anything else is rejected, not guessed at. */
function parseAmount(text) {
  const match = /^(-)?(\d+)(?:\.(\d{1,2}))?$/.exec(String(text).trim());
  if (match === null) {
    throw new RangeError(`not an amount: ${text}`);
  }
  const cents = Number(match[2]) * 100 + Number((match[3] || "0").padEnd(2, "0"));
  return match[1] ? -cents : cents;
}

module.exports = { balanceCents, byCategory, formatCents, parseAmount };

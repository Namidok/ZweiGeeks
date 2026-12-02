"use strict";

const test = require("node:test");
const assert = require("node:assert");
const ledger = require("../src/ledger");

const ENTRIES = [
  { category: "food", amountCents: 1250 },
  { category: "rent", amountCents: 50000 },
  { category: "food", amountCents: -250 },
];

test("balance", () => {
  assert.strictEqual(ledger.balanceCents(ENTRIES), 51000);
});

test("by category", () => {
  assert.deepStrictEqual(ledger.byCategory(ENTRIES), { food: 1000, rent: 50000 });
});

test("format and parse round trip", () => {
  assert.strictEqual(ledger.formatCents(ledger.parseAmount("-3.05")), "-3.05");
  assert.throws(() => ledger.parseAmount("3.005"), RangeError);
});

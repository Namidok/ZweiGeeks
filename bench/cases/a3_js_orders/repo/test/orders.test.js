"use strict";

const test = require("node:test");
const assert = require("node:assert");
const orders = require("../src/orders");

test("tax is added", () => {
  assert.strictEqual(orders.withTax(100), 120);
});

test("a paid order is paid", () => {
  assert.strictEqual(orders.isPaid({ status: "paid" }), true);
});

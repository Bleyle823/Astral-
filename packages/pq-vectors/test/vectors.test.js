import test from "node:test";
import assert from "node:assert/strict";
import { generateVectors, compatibilityMatrix } from "../src/matrix.js";

test("every profile verifies under its own context and fails another", () => {
  const rows = generateVectors();
  assert.equal(rows.length, 15);
  for (const row of rows) {
    assert.equal(row.ok, true, `${row.level} ${row.profile}`);
    assert.equal(row.rejectsOtherContext, true, `${row.level} ${row.profile}`);
  }
});

test("matrix lists Perch, Manatee and Astral", () => {
  const m = compatibilityMatrix();
  assert.ok(m.wallets.perch);
  assert.ok(m.wallets.manatee);
  assert.ok(m.wallets.astral);
});

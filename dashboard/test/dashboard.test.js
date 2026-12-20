import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("dashboard labels replay and simulated evidence", () => {
  const src = readFileSync(new URL("../src/App.jsx", import.meta.url), "utf8");
  assert.match(src, /REPLAY/);
  assert.match(src, /SIMULATED/);
  assert.match(src, /getEvents/);
  assert.match(src, /queryContract/);
  assert.match(src, /Wallet/);
  assert.match(src, /Agent sessions/);
  assert.match(src, /Recovery/);
  assert.match(src, /LOCAL SEED/);
});

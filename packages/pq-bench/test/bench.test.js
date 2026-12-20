import test from "node:test";
import assert from "node:assert/strict";
import { snapshot } from "../src/bench.js";

test("bench snapshot talks to testnet RPC", async () => {
  const s = await snapshot();
  assert.equal(s.protocol, 30);
  assert.ok(s.ledger > 0);
});

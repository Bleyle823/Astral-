import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mldsa, xmss, LeafStore } from "../src/index.js";

test("ml-dsa-65 astral context round trip", () => {
  const keys = mldsa.keygen(65, new Uint8Array(32).fill(7));
  const msg = new Uint8Array(32).fill(9);
  const sig = mldsa.sign(keys, msg, 3);
  assert.equal(mldsa.verify(keys, msg, sig, 3), true);
  assert.equal(mldsa.verify(keys, msg, sig, 1), false);
});

test("xmss sign and verify", () => {
  const key = xmss.keygen(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), 3);
  const msg = new Uint8Array(32).fill(4);
  const sig = xmss.sign(key, 0, msg);
  assert.equal(xmss.verify(xmss.keyData(key), msg, sig), true);
  msg[0] ^= 1;
  assert.equal(xmss.verify(xmss.keyData(key), msg, sig), false);
});

test("keystore never reuses a leaf", () => {
  const dir = mkdtempSync(join(tmpdir(), "astral-ks-"));
  const store = LeafStore.open(dir, { keyId: "k", height: 3 });
  assert.equal(store.reserve(), 0);
  assert.equal(store.reserve(), 1);
  const again = LeafStore.open(dir);
  assert.equal(again.reserve(), 2);
});

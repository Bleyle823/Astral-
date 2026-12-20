import test from "node:test";
import assert from "node:assert/strict";
import * as passkey from "../src/passkey.js";
import * as mldsa from "../src/mldsa.js";
import { accountSignatureScVal, sessionSignatureScVal } from "../src/auth.js";
import { scValToNative } from "@stellar/stellar-sdk";

test("PRF derivation is deterministic and matches the chain commitments", () => {
  const prf = new Uint8Array(32).fill(5);
  const a = passkey.keysFromPrf(prf, 3);
  const b = passkey.keysFromPrf(prf, 3);
  assert.equal(passkey.hex(a.mldsaKeyData), passkey.hex(b.mldsaKeyData));
  assert.equal(passkey.hex(a.xmssKeyData), passkey.hex(b.xmssKeyData));
  assert.ok(passkey.matchesChain(b, a.mldsaKeyData, a.xmssKeyData));
  const other = passkey.keysFromPrf(new Uint8Array(32).fill(6), 3);
  assert.ok(!passkey.matchesChain(other, a.mldsaKeyData, a.xmssKeyData));
  // The two families come from different seeds.
  assert.notEqual(passkey.hex(passkey.deriveSeeds(prf).mldsaSeed), passkey.hex(passkey.deriveSeeds(prf).xmssSeed));
  const msg = new Uint8Array(32).fill(1);
  assert.ok(mldsa.verify(a.mldsaKeys, msg, mldsa.sign(a.mldsaKeys, msg, 3), 3));
});

test("pickFreeLeaf skips used leaves and fails when exhausted", () => {
  // height 2: 4 leaves, leaves 0 and 1 used.
  assert.equal(passkey.pickFreeLeaf([0b0011n], 2, () => 0), 2);
  assert.equal(passkey.pickFreeLeaf([0b0011n], 2, () => 1), 3);
  assert.throws(() => passkey.pickFreeLeaf([0b1111n], 2));
});

test("account signatures carry the session id", () => {
  const owner = scValToNative(accountSignatureScVal({ mldsaSig: new Uint8Array([1]), xmssSig: new Uint8Array() }));
  assert.equal(owner.session, 0);
  const agent = scValToNative(sessionSignatureScVal(new Uint8Array([2]), 7));
  assert.equal(agent.session, 7);
});

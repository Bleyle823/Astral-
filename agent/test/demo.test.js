import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("demo script labels simulated evidence", () => {
  const src = readFileSync(new URL("../src/demo.js", import.meta.url), "utf8");
  assert.match(src, /SIMULATED/);
});

test("session demo labels simulated evidence and covers freeze, cap, revoke, rotate", () => {
  const src = readFileSync(new URL("../src/session-demo.js", import.meta.url), "utf8");
  assert.match(src, /SIMULATED/);
  assert.match(src, /enforce|frozen|MIGRATING/);
  assert.match(src, /revoke_session/);
  assert.match(src, /rotate/);
  assert.match(src, /cap/);
});

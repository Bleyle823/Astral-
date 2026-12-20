import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("demo script labels simulated evidence", () => {
  const src = readFileSync(new URL("../src/demo.js", import.meta.url), "utf8");
  assert.match(src, /SIMULATED/);
});

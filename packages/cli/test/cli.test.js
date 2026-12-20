import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("cli prints usage", () => {
  const r = spawnSync(process.execPath, [new URL("../src/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")], {
    encoding: "utf8",
  });
  assert.match(r.stdout, /astral <command>/);
});

test("keygen writes keys", () => {
  const dir = mkdtempSync(join(tmpdir(), "astral-cli-"));
  const cli = new URL("../src/cli.js", import.meta.url);
  const r = spawnSync(process.execPath, [cli.pathname.replace(/^\/([A-Za-z]:)/, "$1"), "keygen", "--height", "3"], {
    encoding: "utf8",
    env: { ...process.env, ASTRAL_HOME: dir },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /mldsa key_data/);
});

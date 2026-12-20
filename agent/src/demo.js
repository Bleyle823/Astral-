#!/usr/bin/env node
/**
 * Agent demo. Reuses deployments/testnet.json. Prints explorer links.
 * Guardian evidence posted here is SIMULATED and labelled as such.
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
process.chdir(ROOT);

function run(cmd, args) {
  return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function invoke(id, source, args, extra = []) {
  return run("stellar", [
    "contract",
    "invoke",
    "--id",
    id,
    "--source-account",
    source,
    "--network",
    "testnet",
    ...extra,
    "--",
    ...args,
  ]);
}

async function main() {
  if (!existsSync("deployments/testnet.json")) {
    console.log("No deployments/testnet.json; deploying first.");
    execFileSync(process.execPath, ["scripts/deploy.mjs"], { stdio: "inherit" });
  }
  const d = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
  const c = d.contracts;
  const log = [];
  console.log("Astral demo on Stellar testnet");
  console.log("account", c.astralAccount, `https://stellar.expert/explorer/testnet/contract/${c.astralAccount}`);

  const startState = invoke(c.guardian, "astral-admin", ["state"], ["--send=no"]);
  if (startState.trim() !== "0") {
    console.log("Guardian is not NORMAL; council reset so the demo can run from the start.");
    invoke(c.guardian, "astral-admin", ["reset"]);
  }
  const scheme = invoke(c.guardian, "astral-admin", ["scheme"], ["--send=no"]).trim();

  console.log("\n1. Honest ML-DSA transfer (under threshold)");
  execFileSync(process.execPath, ["scripts/hybrid-tx.mjs", "--amount", "1000000"], { stdio: "inherit" });

  console.log("\n2. Large transfer: ML-DSA alone should fail; hybrid should pass");
  try {
    execFileSync(process.execPath, ["scripts/hybrid-tx.mjs", "--amount", "20000000"], { stdio: "inherit" });
    console.log("UNEXPECTED: ML-DSA-only large transfer succeeded");
    log.push({ step: "large-mldsa", ok: false });
  } catch {
    console.log("ML-DSA-only large transfer rejected, as required");
    log.push({ step: "large-mldsa", ok: true, rejected: true });
  }
  execFileSync(process.execPath, ["scripts/hybrid-tx.mjs", "--hybrid", "--amount", "20000000"], {
    stdio: "inherit",
  });

  console.log("\n3. Escrow bond, lock, release (ML-DSA, under threshold)");
  execFileSync(process.execPath, ["scripts/escrow-demo.mjs"], { stdio: "inherit" });

  console.log("\n4. x402 payment from the PQ account (ML-DSA; hybrid headers are too large)");
  try {
    execFileSync(process.execPath, ["scripts/x402-pay.mjs"], { stdio: "inherit" });
  } catch (err) {
    console.log("x402:", err.stderr || err.message);
  }

  console.log("\n5. Guardian state before migration");
  console.log("state", invoke(c.guardian, "astral-admin", ["state"]));

  console.log("\n6. Lattice downgrade with SIMULATED CIRG evidence from two attesters");
  try {
    invoke(c.guardian, "astral-admin", ["register_attester", "--attester", d.feePayer, "--tier", "4"]);
  } catch (err) {
    console.log("register attester:", err.stderr || err.message);
  }
  try {
    execFileSync("stellar", ["keys", "generate", "astral-attester-2", "--network", "testnet", "--fund"], {
      stdio: "inherit",
    });
  } catch {
    /* exists */
  }
  const a2 = run("stellar", ["keys", "address", "astral-attester-2"]);
  try {
    invoke(c.guardian, "astral-admin", ["register_attester", "--attester", a2, "--tier", "5"]);
  } catch (err) {
    console.log("register attester 2:", err.stderr || err.message);
  }
  invoke(c.guardian, "astral-admin", [
    "attest",
    "--attester",
    d.feePayer,
    "--family",
    scheme,
    "--direction",
    "0",
    "--practical",
    "true",
    "--simulated",
    "true",
  ]);
  invoke(c.guardian, "astral-attester-2", [
    "attest",
    "--attester",
    a2,
    "--family",
    scheme,
    "--direction",
    "0",
    "--practical",
    "true",
    "--simulated",
    "true",
  ]);
  const after = invoke(c.guardian, "astral-admin", ["state"]);
  console.log("state after SIMULATED evidence", after);
  log.push({ step: "migrate", state: after, evidence: "SIMULATED" });

  console.log("\n7. After MIGRATING, ML-DSA-only auth should fail; hybrid should pass");
  try {
    execFileSync(process.execPath, ["scripts/hybrid-tx.mjs", "--amount", "1000000"], { stdio: "inherit" });
    console.log("UNEXPECTED: ML-DSA-only succeeded after migration");
    log.push({ step: "post-migrate-mldsa", ok: false });
  } catch {
    console.log("ML-DSA-only rejected after migration, as required");
    log.push({ step: "post-migrate-mldsa", ok: true, rejected: true });
  }
  execFileSync(process.execPath, ["scripts/hybrid-tx.mjs", "--hybrid", "--amount", "1000000"], {
    stdio: "inherit",
  });

  writeFileSync("deployments/demo-run.json", JSON.stringify({ at: new Date().toISOString(), log }, null, 2));
  console.log("\nDemo complete. Evidence above is SIMULATED.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

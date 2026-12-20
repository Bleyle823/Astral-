#!/usr/bin/env node
/**
 * Deploy Astral contracts to Stellar testnet.
 * Fee payer keys live under D:\astral-build\keys and are not committed.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { Keypair, Networks, rpc } from "@stellar/stellar-sdk";
import { mldsa, xmss } from "../packages/pq-signer/src/index.js";

const WASM_DIR =
  process.env.ASTRAL_WASM_DIR || "D:\\astral-build\\cargo-target\\wasm32v1-none\\release";
const KEY_DIR = process.env.ASTRAL_KEY_DIR || "D:\\astral-build\\keys";
const NETWORK = "testnet";
const NATIVE_SAC = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

function stellar(args) {
  const out = execFileSync("stellar", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return out.trim();
}

function wasm(name) {
  return join(WASM_DIR, name);
}

async function fund(pub) {
  const res = await fetch(`https://friendbot.stellar.org?addr=${pub}`);
  if (!res.ok) {
    const body = await res.text();
    if (!body.includes("createAccountAlreadyExist") && !body.includes("already")) {
      throw new Error(`friendbot ${res.status}: ${body}`);
    }
  }
}

function ensureFeePayer() {
  mkdirSync(KEY_DIR, { recursive: true });
  const path = join(KEY_DIR, "fee-payer.json");
  if (existsSync(path)) return JSON.parse(readFileSync(path, "utf8"));
  const kp = Keypair.random();
  const rec = { publicKey: kp.publicKey(), secret: kp.secret() };
  writeFileSync(path, JSON.stringify(rec, null, 2));
  return rec;
}

function ensurePqKeys() {
  const path = join(KEY_DIR, "pq.json");
  if (existsSync(path)) return JSON.parse(readFileSync(path, "utf8"));
  const seed = randomBytes(32);
  const keys = mldsa.keygen(65, seed);
  const height = 8;
  const xk = xmss.keygen(randomBytes(32), randomBytes(32), height);
  const rec = {
    mldsaSeed: Buffer.from(seed).toString("hex"),
    mldsaPublic: Buffer.from(keys.publicKey).toString("hex"),
    mldsaSecret: Buffer.from(keys.secretKey).toString("hex"),
    mldsaKeyData: Buffer.from(mldsa.keyData(keys.publicKey, 3)).toString("hex"),
    xmssSeed: Buffer.from(xk.seed).toString("hex"),
    xmssMaster: Buffer.from(xk.master).toString("hex"),
    xmssHeight: height,
    xmssKeyData: Buffer.from(xmss.keyData(xk)).toString("hex"),
    nextLeaf: 0,
  };
  writeFileSync(path, JSON.stringify(rec, null, 2));
  return rec;
}

async function main() {
  const fee = ensureFeePayer();
  const pq = ensurePqKeys();
  await fund(fee.publicKey);
  try {
    execFileSync("stellar", ["keys", "add", "astral-admin", "--secret-key", "--overwrite"], {
      input: `${fee.secret}\n`,
      encoding: "utf8",
    });
  } catch {
    /* fall through: deploy can sign with the secret directly */
  }

  let sourceAccount = "astral-admin";
  try {
    execFileSync("stellar", ["keys", "address", "astral-admin"], { encoding: "utf8" });
  } catch {
    sourceAccount = fee.secret;
  }
  const source = ["--source-account", sourceAccount, "--network", NETWORK];

  const mldsaId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("mldsa_verifier.wasm"),
    ...source,
    "--alias",
    "astral-mldsa",
  ]);
  const xmssId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("xmss_verifier.wasm"),
    ...source,
    "--alias",
    "astral-xmss",
  ]);
  const guardianId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("guardian.wasm"),
    ...source,
    "--alias",
    "astral-guardian",
    "--",
    "--admin",
    fee.publicKey,
    "--council",
    fee.publicKey,
    "--cooldown_secs",
    "0",
  ]);
  const policyId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("agility_policy.wasm"),
    ...source,
    "--alias",
    "astral-policy",
    "--",
    "--guardian",
    guardianId,
    "--spend_threshold",
    "10000000",
  ]);
  const escrowId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("pq_escrow.wasm"),
    ...source,
    "--alias",
    "astral-escrow",
    "--",
    "--token",
    NATIVE_SAC,
    "--min_bond",
    "10000000",
  ]);
  const accountId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("astral_account.wasm"),
    ...source,
    "--alias",
    "astral-account",
    "--",
    "--mldsa_verifier",
    mldsaId,
    "--xmss_verifier",
    xmssId,
    "--policy",
    policyId,
    "--mldsa_key",
    pq.mldsaKeyData,
    "--xmss_key",
    pq.xmssKeyData,
  ]);

  const server = new rpc.Server("https://soroban-testnet.stellar.org");
  try {
    await server.fundAddress(accountId, "https://friendbot.stellar.org");
  } catch (err) {
    console.warn("friendbot C-account fund:", err.message || err);
  }

  const deployments = {
    network: "testnet",
    passphrase: Networks.TESTNET,
    rpc: "https://soroban-testnet.stellar.org",
    nativeSac: NATIVE_SAC,
    feePayer: fee.publicKey,
    contracts: {
      mldsaVerifier: mldsaId,
      xmssVerifier: xmssId,
      guardian: guardianId,
      agilityPolicy: policyId,
      pqEscrow: escrowId,
      astralAccount: accountId,
      slhDsaVerifier: stellar([
        "contract",
        "deploy",
        "--wasm",
        wasm("slh_dsa_verifier.wasm"),
        ...source,
        "--alias",
        "astral-slh",
      ]),
    },
    honesty: {
      unaudited: true,
      feePayerIsEd25519: true,
      demoEvidenceSimulated: true,
    },
  };
  mkdirSync(join(process.cwd(), "deployments"), { recursive: true });
  writeFileSync(
    join(process.cwd(), "deployments", "testnet.json"),
    JSON.stringify(deployments, null, 2),
  );
  console.log(JSON.stringify(deployments, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

#!/usr/bin/env node
/**
 * Deploy Astral v2 contracts to Stellar testnet.
 * Reuses the live ML-DSA verifier, guardian, escrow, and SLH-DSA verifier.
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
const USDC_SAC = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

const V1 = {
  mldsaVerifier: "CCV4AF2QQ2T3PB3EJVT7H3Z2GYZO3B3W5VRKRPMEWCT5PDCAVH4MOMKQ",
  xmssVerifier: "CDOHSNIWKWNYYUUVKJCYES5FZ4LN4Z7XTVP7UMGXT3O6X7TUOKCOM3CL",
  guardian: "CBNADQZB2OFVRGRZZMXMOG3X7NJDGYJAWNZCCPHBTBASZGITSXR5LVOV",
  agilityPolicy: "CA2RV4M533ZHV6ORCFNOWUQRBFPCSRHIZEV7T47344JXT77RC6WGAPRT",
  pqEscrow: "CCCO2W2RDVK77LCTGRVIIO3JRKMDVWMIHA647RV3DNE4U5USOLBDW5QA",
  astralAccount: "CBBY63MNAC4QYAEMFOKOAF5AHCLYRYGFNTXFT3F7W5FUM7U74DHLDEEL",
  slhDsaVerifier: "CAXVAL4BY6A6P3GQ75VDEP34XAY2G7ICABPVNFDXVDY7JVWA7Y33HCYU",
};

function stellar(args) {
  return execFileSync("stellar", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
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
  const existing = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : null;
  if (existing?.recoveryKeyData) return existing;
  const seed = existing?.mldsaSeed ? Buffer.from(existing.mldsaSeed, "hex") : randomBytes(32);
  const keys = mldsa.keygen(65, seed);
  const height = existing?.xmssHeight || 8;
  const xk = existing?.xmssSeed
    ? xmss.keygen(Buffer.from(existing.xmssSeed, "hex"), Buffer.from(existing.xmssMaster, "hex"), height)
    : xmss.keygen(randomBytes(32), randomBytes(32), height);
  const recovery = xmss.keygen(randomBytes(32), randomBytes(32), 4);
  const rec = {
    mldsaSeed: Buffer.from(seed).toString("hex"),
    mldsaPublic: Buffer.from(keys.publicKey).toString("hex"),
    mldsaSecret: Buffer.from(keys.secretKey).toString("hex"),
    mldsaKeyData: Buffer.from(mldsa.keyData(keys.publicKey, 3)).toString("hex"),
    xmssSeed: Buffer.from(xk.seed).toString("hex"),
    xmssMaster: Buffer.from(xk.master).toString("hex"),
    xmssHeight: height,
    xmssKeyData: Buffer.from(xmss.keyData(xk)).toString("hex"),
    recoverySeed: Buffer.from(recovery.seed).toString("hex"),
    recoveryMaster: Buffer.from(recovery.master).toString("hex"),
    recoveryHeight: 4,
    recoveryKeyData: Buffer.from(xmss.keyData(recovery)).toString("hex"),
    nextLeaf: existing?.nextLeaf ?? 0,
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
    /* deploy can sign with the secret directly */
  }

  let sourceAccount = "astral-admin";
  try {
    execFileSync("stellar", ["keys", "address", "astral-admin"], { encoding: "utf8" });
  } catch {
    sourceAccount = fee.secret;
  }
  const source = ["--source-account", sourceAccount, "--network", NETWORK];

  const mldsaId = V1.mldsaVerifier;
  const guardianId = V1.guardian;
  const escrowId = V1.pqEscrow;
  const slhId = V1.slhDsaVerifier;

  const xmssId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("xmss_verifier.wasm"),
    ...source,
    "--alias",
    "astral-xmss-v2",
  ]);
  const policyId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("agility_policy.wasm"),
    ...source,
    "--alias",
    "astral-policy-v2",
    "--",
    "--guardian",
    guardianId,
    "--spend_threshold",
    "10000000",
  ]);
  const accountWasmHash = stellar([
    "contract",
    "upload",
    "--wasm",
    wasm("astral_account.wasm"),
    ...source,
  ]);
  const factoryId = stellar([
    "contract",
    "deploy",
    "--wasm",
    wasm("astral_factory.wasm"),
    ...source,
    "--alias",
    "astral-factory",
    "--",
    "--wasm_hash",
    accountWasmHash,
    "--mldsa_verifier",
    mldsaId,
    "--xmss_verifier",
    xmssId,
    "--policy",
    policyId,
  ]);
  const accountId = stellar([
    "contract",
    "invoke",
    "--id",
    factoryId,
    ...source,
    "--",
    "create",
    "--mldsa_key",
    pq.mldsaKeyData,
    "--xmss_key",
    pq.xmssKeyData,
    "--recovery_key",
    pq.recoveryKeyData,
  ]).replaceAll('"', "");

  const server = new rpc.Server("https://soroban-testnet.stellar.org");
  try {
    await server.fundAddress(accountId, "https://friendbot.stellar.org");
  } catch (err) {
    console.warn("friendbot C-account fund:", err.message || err);
  }

  const deployments = {
    version: 2,
    network: "testnet",
    passphrase: Networks.TESTNET,
    rpc: "https://soroban-testnet.stellar.org",
    nativeSac: NATIVE_SAC,
    usdcSac: USDC_SAC,
    feePayer: fee.publicKey,
    accountWasmHash,
    contracts: {
      mldsaVerifier: mldsaId,
      xmssVerifier: xmssId,
      guardian: guardianId,
      agilityPolicy: policyId,
      pqEscrow: escrowId,
      factory: factoryId,
      astralAccount: accountId,
      slhDsaVerifier: slhId,
    },
    v1: V1,
    honesty: {
      unaudited: true,
      feePayerIsEd25519: true,
      relayerPaysFees: true,
      userHoldsNoEd25519: true,
      demoEvidenceSimulated: true,
      xmssIsStatefulNotRfc8391: true,
    },
  };
  mkdirSync(join(process.cwd(), "deployments"), { recursive: true });
  writeFileSync(join(process.cwd(), "deployments", "testnet.json"), JSON.stringify(deployments, null, 2));
  mkdirSync(join(process.cwd(), "dashboard", "public"), { recursive: true });
  writeFileSync(join(process.cwd(), "dashboard", "public", "testnet.json"), JSON.stringify(deployments, null, 2));
  console.log(JSON.stringify(deployments, null, 2));
}

main().catch((err) => {
  console.error(err.stderr || err);
  process.exit(1);
});

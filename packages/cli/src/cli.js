#!/usr/bin/env node
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { mldsa, xmss, LeafStore, signHybrid } from "@astral/pq-signer";
import { Keypair, Networks, rpc } from "@stellar/stellar-sdk";

const ROOT = process.env.ASTRAL_HOME || join(process.cwd(), ".astral-keys");
const RPC = process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org";

function usage() {
  console.log(`astral <command>

  keygen [--height 10]
  sign-auth --payload <hex> [--hybrid]
  verify --payload <hex> --sig <file>
  deploy
  bench
`);
}

function keysDir() {
  mkdirSync(ROOT, { recursive: true });
  return ROOT;
}

function loadKeys() {
  const dir = keysDir();
  const path = join(dir, "keys.json");
  if (!existsSync(path)) throw new Error("run astral keygen first");
  return JSON.parse(readFileSync(path, "utf8"));
}

function saveKeys(obj) {
  writeFileSync(join(keysDir(), "keys.json"), JSON.stringify(obj, null, 2));
}

function hex(u8) {
  return Buffer.from(u8).toString("hex");
}
function unhex(s) {
  return Uint8Array.from(Buffer.from(s, "hex"));
}

async function cmdKeygen(args) {
  const height = Number(args.includes("--height") ? args[args.indexOf("--height") + 1] : 10);
  const seed = randomBytes(32);
  const keys = mldsa.keygen(65, seed);
  const xmssKey = xmss.keygen(randomBytes(32), randomBytes(32), height);
  const fee = Keypair.random();
  const store = LeafStore.open(join(keysDir(), "leaves"), {
    keyId: hex(xmss.keyData(xmssKey)).slice(0, 16),
    height,
  });
  const out = {
    mldsa: {
      seed: hex(seed),
      publicKey: hex(keys.publicKey),
      secretKey: hex(keys.secretKey),
      keyData: hex(mldsa.keyData(keys.publicKey, 3)),
    },
    xmss: {
      seed: hex(xmssKey.seed),
      master: hex(xmssKey.master),
      height,
      keyData: hex(xmss.keyData(xmssKey)),
      nextLeaf: store.state.next,
    },
    feePayer: { publicKey: fee.publicKey(), secret: fee.secret() },
  };
  saveKeys(out);
  console.log("wrote", join(keysDir(), "keys.json"));
  console.log("mldsa key_data", out.mldsa.keyData);
  console.log("xmss key_data", out.xmss.keyData);
  console.log("fee payer", fee.publicKey());
}

async function cmdSignAuth(args) {
  const payloadHex = args[args.indexOf("--payload") + 1];
  if (!payloadHex) throw new Error("--payload required");
  const hybrid = args.includes("--hybrid");
  const stored = loadKeys();
  const mldsaKeys = {
    level: 65,
    publicKey: unhex(stored.mldsa.publicKey),
    secretKey: unhex(stored.mldsa.secretKey),
  };
  const xmssKey = xmss.keygen(unhex(stored.xmss.seed), unhex(stored.xmss.master), stored.xmss.height);
  let leaf;
  if (hybrid) {
    const store = LeafStore.open(join(keysDir(), "leaves"));
    leaf = store.reserve();
  }
  const signed = signHybrid(unhex(payloadHex), { mldsaKeys, xmssKey, leaf, hybrid });
  const out = {
    mldsaSig: hex(signed.mldsaSig),
    xmssSig: hex(signed.xmssSig),
    leaf: leaf ?? null,
  };
  writeFileSync(join(keysDir(), "last-sig.json"), JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2));
}

async function cmdVerify(args) {
  const payload = unhex(args[args.indexOf("--payload") + 1]);
  const sigPath = args[args.indexOf("--sig") + 1];
  const stored = loadKeys();
  const sig = JSON.parse(readFileSync(sigPath, "utf8"));
  const mldsaKeys = {
    level: 65,
    publicKey: unhex(stored.mldsa.publicKey),
    secretKey: unhex(stored.mldsa.secretKey),
  };
  const raw = unhex(sig.mldsaSig);
  const pk = raw.slice(0, 1952);
  const s = raw.slice(1952);
  const mldsaOk = mldsa.verify(mldsaKeys, payload, s, 3) && hex(pk) === stored.mldsa.publicKey;
  let xmssOk = true;
  if (sig.xmssSig) {
    xmssOk = xmss.verify(unhex(stored.xmss.keyData), payload, unhex(sig.xmssSig));
  }
  console.log(JSON.stringify({ mldsaOk, xmssOk }, null, 2));
}

async function cmdBench() {
  const server = new rpc.Server(RPC);
  const latest = await server.getLatestLedger();
  console.log(
    JSON.stringify(
      {
        network: Networks.TESTNET,
        protocol: latest.protocolVersion,
        ledger: latest.sequence,
        note: "Run packages/pq-bench after deploy for on-chain CPU numbers.",
      },
      null,
      2,
    ),
  );
}

const [cmd, ...args] = process.argv.slice(2);
try {
  if (cmd === "keygen") await cmdKeygen(args);
  else if (cmd === "sign-auth") await cmdSignAuth(args);
  else if (cmd === "verify") await cmdVerify(args);
  else if (cmd === "bench") await cmdBench();
  else if (cmd === "deploy") {
    console.log("Use: node scripts/deploy.mjs");
  } else usage();
} catch (err) {
  console.error(err.message || err);
  process.exit(1);
}

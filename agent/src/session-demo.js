#!/usr/bin/env node
/**
 * Agent session demo on the v2 account.
 * Guardian evidence posted here is SIMULATED and labelled as such.
 *
 * Sessions are scoped to one token. Escrow lock spends native XLM, so the
 * escrow session uses the native SAC. x402 pays USDC, so that session uses
 * the USDC SAC. A C-account cannot take a classic trustline; if the v2
 * account has no USDC, the x402 step is recorded as skipped.
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Address,
  BASE_FEE,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from "@x402/fetch";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { mldsa, xmss, accountSignatureScVal, sessionSignatureScVal } from "../../packages/pq-signer/src/index.js";
import { pickFreeLeaf } from "../../packages/pq-signer/src/passkey.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
process.chdir(ROOT);

const d = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const pq = JSON.parse(readFileSync("D:\\astral-build\\keys\\pq.json", "utf8"));
const feeRec = JSON.parse(readFileSync("D:\\astral-build\\keys\\fee-payer.json", "utf8"));
const fee = Keypair.fromSecret(feeRec.secret);
const server = new rpc.Server(d.rpc);
const accountId = d.contracts.astralAccount;

function ownerKeys() {
  return {
    level: 65,
    publicKey: Uint8Array.from(Buffer.from(pq.mldsaPublic, "hex")),
    secretKey: Uint8Array.from(Buffer.from(pq.mldsaSecret, "hex")),
  };
}

async function read(contract, method, args = []) {
  const source = await server.getAccount(fee.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.invokeContractFunction({ contract, function: method, args }))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(sim.error);
  return scValToNative(sim.result.retval);
}

async function usedWords() {
  return read(accountId, "xmss_used_words", [
    xdr.ScVal.scvU32(0),
    xdr.ScVal.scvU32(1 << (pq.xmssHeight - 7)),
  ]);
}

async function ownerSign(payload, hybrid) {
  const keys = ownerKeys();
  const mldsaSig = mldsa.rawSigData(keys.publicKey, mldsa.sign(keys, payload, 3));
  let xmssSig = new Uint8Array();
  if (hybrid) {
    const xk = xmss.keygen(
      Uint8Array.from(Buffer.from(pq.xmssSeed, "hex")),
      Uint8Array.from(Buffer.from(pq.xmssMaster, "hex")),
      pq.xmssHeight,
    );
    xmssSig = xmss.sign(xk, pickFreeLeaf(await usedWords(), pq.xmssHeight), payload);
  }
  return accountSignatureScVal({ mldsaSig, xmssSig });
}

function sessionSign(agent, sessionId) {
  return async (payload) =>
    sessionSignatureScVal(mldsa.rawSigData(agent.publicKey, mldsa.sign(agent, payload, 3)), sessionId);
}

async function invoke(contract, fn, args, sign) {
  const built = new TransactionBuilder(await server.getAccount(fee.publicKey()), {
    fee: "1000000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.invokeContractFunction({ contract, function: fn, args }))
    .setTimeout(180)
    .build();
  const recorded = await server.simulateTransaction(built);
  if (!rpc.Api.isSimulationSuccess(recorded) || !recorded.result) {
    throw new Error(`record ${fn} failed: ${recorded.error || JSON.stringify(recorded)}`);
  }
  const latest = await server.getLatestLedger();
  const auth = [];
  for (const entry of recorded.result.auth) {
    if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
      auth.push(entry);
      continue;
    }
    auth.push(
      await authorizeEntry(
        entry,
        async (_preimage, signaturePayload) => ({
          signatureScVal: await sign(new Uint8Array(signaturePayload)),
        }),
        latest.sequence + 100,
        Networks.TESTNET,
      ),
    );
  }
  const unsigned = new TransactionBuilder(await server.getAccount(fee.publicKey()), {
    fee: "1000000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.invokeContractFunction({ contract, function: fn, args, auth }))
    .setTimeout(180)
    .build();
  const enforced = await server.simulateTransaction(unsigned, undefined, "enforce");
  if (!rpc.Api.isSimulationSuccess(enforced)) {
    throw new Error(`enforce ${fn} failed: ${enforced.error}`);
  }
  const tx = rpc.assembleTransaction(unsigned, enforced).build();
  tx.sign(fee);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`send ${fn} ERROR ${JSON.stringify(sent)}`);
  const res = await server.pollTransaction(sent.hash, { attempts: 40 });
  return {
    fn,
    hash: sent.hash,
    status: res.status,
    cpu: enforced.transactionData.build().resources.instructions,
    explorer: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
    retval: enforced.result?.retval ? scValToNative(enforced.result.retval) : null,
  };
}

function stellar(args) {
  return execFileSync("stellar", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

async function grantSession(agent, token, cap) {
  const latest = await server.getLatestLedger();
  return invoke(
    accountId,
    "add_session",
    [
      xdr.ScVal.scvBytes(mldsa.keyData(agent.publicKey, 3)),
      new Address(token).toScVal(),
      new Address(d.contracts.pqEscrow).toScVal(),
      nativeToScVal(cap, { type: "i128" }),
      xdr.ScVal.scvU32(latest.sequence + 17280),
    ],
    (payload) => ownerSign(payload, true),
  );
}

async function x402WithSession(agent, sessionId) {
  const signer = {
    address: accountId,
    signAuthEntry: async () => {
      throw new Error("Astral C-account uses authorizeEntry, not Ed25519 signAuthEntry");
    },
    authorizeEntry: async (entry, _signer, validUntil, passphrase) =>
      authorizeEntry(
        entry,
        async (_preimage, signaturePayload) => ({
          signatureScVal: await sessionSign(agent, sessionId)(new Uint8Array(signaturePayload)),
        }),
        validUntil,
        passphrase,
      ),
  };
  const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
    schemes: [{ network: "stellar:testnet", client: new ExactStellarScheme(signer, { url: d.rpc }) }],
  });
  const res = await fetchWithPayment("https://stellar.org/x402-demo/api/protected/testnet");
  const header = res.headers.get("payment-response");
  const receipt = header ? decodePaymentResponseHeader(header) : null;
  return { status: res.status, receipt };
}

async function main() {
  const log = [];
  const state = stellar([
    "contract",
    "invoke",
    "--id",
    d.contracts.guardian,
    "--source-account",
    "astral-admin",
    "--network",
    "testnet",
    "--send=no",
    "--",
    "state",
  ]);
  if (state.trim() !== "0") {
    console.log("Resetting guardian to NORMAL so the session demo can start.");
    stellar([
      "contract",
      "invoke",
      "--id",
      d.contracts.guardian,
      "--source-account",
      "astral-admin",
      "--network",
      "testnet",
      "--",
      "reset",
    ]);
  }
  const scheme = stellar([
    "contract",
    "invoke",
    "--id",
    d.contracts.guardian,
    "--source-account",
    "astral-admin",
    "--network",
    "testnet",
    "--send=no",
    "--",
    "scheme",
  ]).trim();

  const usdcAgent = mldsa.keygen(65, crypto.getRandomValues(new Uint8Array(32)));
  const nativeAgent = mldsa.keygen(65, crypto.getRandomValues(new Uint8Array(32)));
  const usdcGrant = await grantSession(usdcAgent, d.usdcSac, 1_000_000n);
  const nativeGrant = await grantSession(nativeAgent, d.nativeSac, 20_000_000n);
  const usdcSession = Number(usdcGrant.retval);
  const nativeSession = Number(nativeGrant.retval);
  console.log("granted sessions", { usdcSession, nativeSession });
  log.push({ step: "grant", usdc: usdcGrant, native: nativeGrant });

  let usdcBal = 0n;
  try {
    usdcBal = BigInt(await read(d.usdcSac, "balance", [new Address(accountId).toScVal()]));
  } catch {
    usdcBal = 0n;
  }
  if (usdcBal > 0n) {
    try {
      const paid = await x402WithSession(usdcAgent, usdcSession);
      console.log("x402 session payment", paid);
      log.push({ step: "x402", ...paid });
    } catch (err) {
      console.log("x402 session payment failed:", err.message);
      log.push({ step: "x402", ok: false, error: String(err.message || err) });
    }
  } else {
    console.log("x402 skipped: v2 C-account has no USDC (Circle faucet is web-only).");
    log.push({ step: "x402", skipped: true, reason: "no USDC on the C-account" });
  }

  try {
    await invoke(
      d.contracts.pqEscrow,
      "bond",
      [new Address(accountId).toScVal(), nativeToScVal(10_000_000n, { type: "i128" })],
      (payload) => ownerSign(payload, false),
    );
  } catch (err) {
    console.log("bond:", err.message);
  }
  const digest = Buffer.alloc(32, 9);
  const lock = await invoke(
    d.contracts.pqEscrow,
    "lock",
    [
      new Address(accountId).toScVal(),
      new Address(accountId).toScVal(),
      nativeToScVal(1_000_000n, { type: "i128" }),
      nativeToScVal(digest, { type: "bytes" }),
      nativeToScVal(2_000_000n, { type: "i128" }),
      nativeToScVal(BigInt(Math.floor(Date.now() / 1000) + 3600), { type: "u64" }),
    ],
    sessionSign(nativeAgent, nativeSession),
  );
  const release = await invoke(
    d.contracts.pqEscrow,
    "release",
    [lock.retval instanceof Uint8Array ? nativeToScVal(lock.retval, { type: "bytes" }) : lock.retval],
    sessionSign(nativeAgent, nativeSession),
  );
  console.log("escrow lock/release", lock.explorer, release.explorer);
  log.push({ step: "escrow", lock, release });

  try {
    await invoke(
      d.nativeSac,
      "transfer",
      [
        new Address(accountId).toScVal(),
        new Address(d.feePayer).toScVal(),
        nativeToScVal(30_000_000n, { type: "i128" }),
      ],
      sessionSign(nativeAgent, nativeSession),
    );
    console.log("UNEXPECTED: over-cap session transfer succeeded");
    log.push({ step: "cap", ok: false });
  } catch (err) {
    console.log("over-cap session transfer rejected, as required");
    log.push({ step: "cap", ok: true, rejected: true, error: String(err.message || err) });
  }

  try {
    stellar([
      "contract",
      "invoke",
      "--id",
      d.contracts.guardian,
      "--source-account",
      "astral-admin",
      "--network",
      "testnet",
      "--",
      "register_attester",
      "--attester",
      d.feePayer,
      "--tier",
      "4",
    ]);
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
  const a2 = stellar(["keys", "address", "astral-attester-2"]);
  try {
    stellar([
      "contract",
      "invoke",
      "--id",
      d.contracts.guardian,
      "--source-account",
      "astral-admin",
      "--network",
      "testnet",
      "--",
      "register_attester",
      "--attester",
      a2,
      "--tier",
      "5",
    ]);
  } catch (err) {
    console.log("register attester 2:", err.stderr || err.message);
  }
  stellar([
    "contract",
    "invoke",
    "--id",
    d.contracts.guardian,
    "--source-account",
    "astral-admin",
    "--network",
    "testnet",
    "--",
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
  stellar([
    "contract",
    "invoke",
    "--id",
    d.contracts.guardian,
    "--source-account",
    "astral-attester-2",
    "--network",
    "testnet",
    "--",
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
  console.log("guardian after SIMULATED evidence", stellar([
    "contract",
    "invoke",
    "--id",
    d.contracts.guardian,
    "--source-account",
    "astral-admin",
    "--network",
    "testnet",
    "--send=no",
    "--",
    "state",
  ]));

  try {
    await invoke(
      d.nativeSac,
      "transfer",
      [
        new Address(accountId).toScVal(),
        new Address(d.feePayer).toScVal(),
        nativeToScVal(1_000_000n, { type: "i128" }),
      ],
      sessionSign(nativeAgent, nativeSession),
    );
    console.log("UNEXPECTED: session transfer succeeded under MIGRATING");
    log.push({ step: "freeze", ok: false });
  } catch {
    console.log("session frozen under MIGRATING, as required");
    log.push({ step: "freeze", ok: true, evidence: "SIMULATED" });
  }

  const revoke = await invoke(
    accountId,
    "revoke_session",
    [xdr.ScVal.scvU32(nativeSession)],
    (payload) => ownerSign(payload, false),
  );
  console.log("revoked", revoke.explorer);
  log.push({ step: "revoke", ...revoke });

  const freshMldsa = mldsa.keygen(65, crypto.getRandomValues(new Uint8Array(32)));
  const freshXmss = xmss.keygen(
    crypto.getRandomValues(new Uint8Array(32)),
    crypto.getRandomValues(new Uint8Array(32)),
    pq.xmssHeight,
  );
  // Under MIGRATING the policy wants a hash signature; hybrid still includes XMSS.
  const rotated = await invoke(
    accountId,
    "rotate",
    [
      xdr.ScVal.scvBytes(mldsa.keyData(freshMldsa.publicKey, 3)),
      xdr.ScVal.scvBytes(xmss.keyData(freshXmss)),
    ],
    (payload) => ownerSign(payload, true),
  );
  console.log("rotated", rotated.explorer);
  log.push({ step: "rotate", ...rotated });
  // Restore the demo keys so later scripts keep working.
  const restored = await invoke(
    accountId,
    "rotate",
    [
      xdr.ScVal.scvBytes(Buffer.from(pq.mldsaKeyData, "hex")),
      xdr.ScVal.scvBytes(Buffer.from(pq.xmssKeyData, "hex")),
    ],
    async (payload) => {
      const mldsaSig = mldsa.rawSigData(freshMldsa.publicKey, mldsa.sign(freshMldsa, payload, 3));
      // After rotate the owner XMSS key is freshXmss; hybrid needs that key, not pq.json.
      const words = await read(accountId, "xmss_used_words", [
        xdr.ScVal.scvU32(0),
        xdr.ScVal.scvU32(1 << (freshXmss.height - 7)),
      ]);
      const xmssSig = xmss.sign(freshXmss, pickFreeLeaf(words, freshXmss.height), payload);
      return accountSignatureScVal({ mldsaSig, xmssSig });
    },
  );
  console.log("restored demo keys", restored.explorer);
  log.push({ step: "restore", ...restored });

  writeFileSync(
    "deployments/session-demo.json",
    JSON.stringify({ at: new Date().toISOString(), log, evidence: "SIMULATED" }, null, 2),
  );
  console.log("Session demo complete. Guardian evidence is SIMULATED.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

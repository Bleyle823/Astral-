/**
 * Browser wallet logic. The user holds only post-quantum keys derived from a
 * passkey. Transactions are simulated here, signed here, and relayed through
 * /api/relay, which pays the fee. No Ed25519 key exists on the user's side.
 */
import {
  Address,
  BASE_FEE,
  Contract,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import * as mldsa from "@astral/pq-signer/src/mldsa.js";
import * as xmss from "@astral/pq-signer/src/xmss.js";
import * as passkey from "@astral/pq-signer/src/passkey.js";
import { accountSignatureScVal, sessionSignatureScVal } from "@astral/pq-signer/src/auth.js";

export function server(d) {
  return new rpc.Server(d.rpc);
}

async function read(d, contract, method, args = []) {
  const tx = await simTx(d, contract, method, args);
  const sim = await server(d).simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(sim.error);
  return scValToNative(sim.result.retval);
}

async function simTx(d, contract, method, args) {
  // Any funded account works as the simulation source; the relayer replaces it.
  const source = await server(d).getAccount(d.feePayer);
  return new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: d.passphrase || Networks.TESTNET })
    .addOperation(new Contract(contract).call(method, ...args))
    .setTimeout(180)
    .build();
}

export const account = {
  mldsaKey: (d, id) => read(d, id, "mldsa_key"),
  xmssKey: (d, id) => read(d, id, "xmss_key"),
  usedWords: (d, id, words) => read(d, id, "xmss_used_words", [xdr.ScVal.scvU32(0), xdr.ScVal.scvU32(words)]),
  session: (d, id, sid) => read(d, id, "session", [xdr.ScVal.scvU32(sid)]),
  nextSession: (d, id) => read(d, id, "next_session"),
  predict: (d, m, x, r) =>
    read(d, d.contracts.factory, "predict", [
      xdr.ScVal.scvBytes(m),
      xdr.ScVal.scvBytes(x),
      xdr.ScVal.scvBytes(r),
    ]),
};

export async function balance(d, id) {
  try {
    const v = await read(d, d.nativeSac, "balance", [new Address(id).toScVal()]);
    return Number(v) / 1e7;
  } catch {
    return null;
  }
}

export async function friendbot(id) {
  await fetch(`https://friendbot.stellar.org?addr=${id}`).catch(() => {});
}

/**
 * Record auth, sign each entry for this account, enforce-simulate, relay.
 * `sign(payload)` returns the account signature ScVal.
 */
export async function invoke(d, contract, method, args, sign, accountId) {
  const srv = server(d);
  const recorded = await srv.simulateTransaction(await simTx(d, contract, method, args));
  if (!rpc.Api.isSimulationSuccess(recorded)) throw new Error(`record: ${recorded.error}`);
  const latest = await srv.getLatestLedger();
  const auth = [];
  for (const entry of recorded.result?.auth ?? []) {
    if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
      auth.push(entry);
      continue;
    }
    auth.push(
      await authorizeEntry(
        entry,
        async (_preimage, payload) => ({ signatureScVal: sign(new Uint8Array(payload)) }),
        latest.sequence + 100,
        d.passphrase || Networks.TESTNET,
      ),
    );
  }
  const unsigned = new TransactionBuilder(await srv.getAccount(d.feePayer), {
    fee: BASE_FEE,
    networkPassphrase: d.passphrase || Networks.TESTNET,
  })
    .addOperation(Operation.invokeContractFunction({ contract, function: method, args, auth }))
    .setTimeout(180)
    .build();
  const enforced = await srv.simulateTransaction(unsigned, undefined, "enforce");
  if (!rpc.Api.isSimulationSuccess(enforced)) throw new Error(`enforce: ${enforced.error}`);
  const func = hostFunctionOf(unsigned);
  return relay(func.toXDR("base64"), auth.map((a) => a.toXDR("base64")));
}

/** Deploy calls carry no auth entries. */
export async function relayCreate(d, m, x, r) {
  const srv = server(d);
  const tx = await simTx(d, d.contracts.factory, "create", [
    xdr.ScVal.scvBytes(m),
    xdr.ScVal.scvBytes(x),
    xdr.ScVal.scvBytes(r),
  ]);
  const sim = await srv.simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(sim.error);
  const assembled = rpc.assembleTransaction(tx, sim).build();
  const func = hostFunctionOf(assembled);
  return relay(func.toXDR("base64"), []);
}

function hostFunctionOf(tx) {
  const envelope = tx.toEnvelope();
  if (envelope.type !== "envelopeTypeTx") throw new Error("expected a v1 envelope");
  const body = envelope.v1.tx.operations[0].body;
  if (body.type !== "invokeHostFunction") throw new Error("expected invokeHostFunction");
  return body.invokeHostFunctionOp.hostFunction;
}

async function relay(func, auth) {
  const res = await fetch("/api/relay", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ func, auth }),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok || json.success === false) {
    throw new Error(json.error?.message || json.error || `relay ${res.status}`);
  }
  const hash = json.hash;
  return {
    hash,
    fee: json.fee,
    explorer: hash ? `https://stellar.expert/explorer/testnet/tx/${hash}` : null,
    raw: json,
  };
}

/** Owner signer: ML-DSA, plus XMSS on a random free leaf when `hybrid`. */
export function ownerSigner(d, accountId, keys, hybrid) {
  return async (payload) => {
    const mldsaSig = mldsa.rawSigData(keys.mldsaKeys.publicKey, mldsa.sign(keys.mldsaKeys, payload, 3));
    let xmssSig = new Uint8Array();
    if (hybrid) {
      const words = await account.usedWords(d, accountId, 1 << (keys.xmssKey.height - 7));
      const leaf = passkey.pickFreeLeaf(words, keys.xmssKey.height);
      xmssSig = xmss.sign(keys.xmssKey, leaf, payload);
    }
    return accountSignatureScVal({ mldsaSig, xmssSig });
  };
}

export function sessionSigner(agentKeys, sessionId) {
  return async (payload) =>
    sessionSignatureScVal(mldsa.rawSigData(agentKeys.publicKey, mldsa.sign(agentKeys, payload, 3)), sessionId);
}

export const scv = {
  addr: (a) => new Address(a).toScVal(),
  i128: (v) => nativeToScVal(BigInt(v), { type: "i128" }),
  bytes: (b) => xdr.ScVal.scvBytes(b),
  u32: (v) => xdr.ScVal.scvU32(v),
  u64: (v) => nativeToScVal(BigInt(v), { type: "u64" }),
};

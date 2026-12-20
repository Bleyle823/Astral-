#!/usr/bin/env node
/**
 * Measure a hybrid C-account transfer submitted through OpenZeppelin Channels.
 * The Channels API key is read from dashboard/.env.local and is not printed.
 */
import { readFileSync, writeFileSync } from "node:fs";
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
import { mldsa, xmss, accountSignatureScVal } from "../packages/pq-signer/src/index.js";
import { pickFreeLeaf } from "../packages/pq-signer/src/passkey.js";
import { handleRelay } from "../dashboard/relay-handler.js";

for (const line of readFileSync("dashboard/.env.local", "utf8").split(/\r?\n/)) {
  const m = line.match(/^([^#=]+)=(.*)$/);
  if (m) process.env[m[1].trim()] = m[2].trim();
}

const d = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const pq = JSON.parse(readFileSync("D:\\astral-build\\keys\\pq.json", "utf8"));
const fee = Keypair.fromSecret(JSON.parse(readFileSync("D:\\astral-build\\keys\\fee-payer.json", "utf8")).secret);
const server = new rpc.Server(d.rpc);
const accountId = d.contracts.astralAccount;

async function usedWords() {
  const source = await server.getAccount(d.feePayer);
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: Networks.TESTNET })
    .addOperation(
      Operation.invokeContractFunction({
        contract: accountId,
        function: "xmss_used_words",
        args: [xdr.ScVal.scvU32(0), xdr.ScVal.scvU32(1 << (pq.xmssHeight - 7))],
      }),
    )
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  return scValToNative(sim.result.retval);
}

async function sign(payload) {
  const keys = {
    level: 65,
    publicKey: Uint8Array.from(Buffer.from(pq.mldsaPublic, "hex")),
    secretKey: Uint8Array.from(Buffer.from(pq.mldsaSecret, "hex")),
  };
  const mldsaSig = mldsa.rawSigData(keys.publicKey, mldsa.sign(keys, payload, 3));
  const xk = xmss.keygen(
    Uint8Array.from(Buffer.from(pq.xmssSeed, "hex")),
    Uint8Array.from(Buffer.from(pq.xmssMaster, "hex")),
    pq.xmssHeight,
  );
  const xmssSig = xmss.sign(xk, pickFreeLeaf(await usedWords(), pq.xmssHeight), payload);
  return accountSignatureScVal({ mldsaSig, xmssSig });
}

const args = [
  new Address(accountId).toScVal(),
  new Address(d.feePayer).toScVal(),
  nativeToScVal(20_000_000n, { type: "i128" }),
];
const recorded = await server.simulateTransaction(
  new TransactionBuilder(await server.getAccount(d.feePayer), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.invokeContractFunction({ contract: d.nativeSac, function: "transfer", args }))
    .setTimeout(30)
    .build(),
);
if (!rpc.Api.isSimulationSuccess(recorded)) throw new Error(recorded.error);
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
      async (_p, payload) => ({ signatureScVal: await sign(new Uint8Array(payload)) }),
      latest.sequence + 100,
      Networks.TESTNET,
    ),
  );
}
const unsigned = new TransactionBuilder(await server.getAccount(d.feePayer), {
  fee: BASE_FEE,
  networkPassphrase: Networks.TESTNET,
})
  .addOperation(
    Operation.invokeContractFunction({ contract: d.nativeSac, function: "transfer", args, auth }),
  )
  .setTimeout(30)
  .build();
const enforced = await server.simulateTransaction(unsigned, undefined, "enforce");
if (!rpc.Api.isSimulationSuccess(enforced)) throw new Error(enforced.error);
const envelope = unsigned.toEnvelope();
if (envelope.type !== "envelopeTypeTx") throw new Error("expected a v1 envelope");
const body = envelope.v1.tx.operations[0].body;
if (body.type !== "invokeHostFunction") throw new Error("expected invokeHostFunction");
const func = body.invokeHostFunctionOp.hostFunction;
const relayed = await handleRelay(
  { func: func.toXDR("base64"), auth: auth.map((a) => a.toXDR("base64")) },
  "http://localhost:5173",
  ["http://localhost:5173"],
);
let feeCharged = relayed.json.fee;
if (relayed.json.hash) {
  const tx = await server.getTransaction(relayed.json.hash).catch(() => null);
  feeCharged = feeCharged || tx?.feeCharged || null;
  if (!feeCharged) {
    const hz = await fetch(`https://horizon-testnet.stellar.org/transactions/${relayed.json.hash}`).then((r) => r.json());
    feeCharged = hz.fee_charged || null;
  }
}
const report = {
  hash: relayed.json.hash,
  status: relayed.json.status,
  relayStatus: relayed.status,
  cpu: enforced.transactionData.build().resources.instructions,
  feeCharged,
  channelsDefaultCapStroops: 1_000_000,
  underCap: feeCharged ? Number(feeCharged) <= 1_000_000 : null,
  explorer: relayed.json.hash ? `https://stellar.expert/explorer/testnet/tx/${relayed.json.hash}` : null,
  error: relayed.json.error,
};
writeFileSync("deployments/relay-fee.json", JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
if (!report.hash) process.exit(1);

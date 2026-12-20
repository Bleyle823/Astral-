#!/usr/bin/env node
/**
 * Land the first hybrid-capable PQ authorization: native SAC transfer from the
 * Astral C-account, signed with ML-DSA (and XMSS when --hybrid).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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

const deployments = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const pq = JSON.parse(readFileSync("D:\\astral-build\\keys\\pq.json", "utf8"));
const feeRec = JSON.parse(readFileSync("D:\\astral-build\\keys\\fee-payer.json", "utf8"));
const fee = Keypair.fromSecret(feeRec.secret);
const hybrid = process.argv.includes("--hybrid");
const dest = process.argv.includes("--to")
  ? process.argv[process.argv.indexOf("--to") + 1]
  : fee.publicKey();
const stroops = BigInt(process.argv.includes("--amount") ? process.argv[process.argv.indexOf("--amount") + 1] : "1000000");

const server = new rpc.Server(deployments.rpc);
const accountId = deployments.contracts.astralAccount;
const sac = deployments.nativeSac;

async function usedWords() {
  const source = await server.getAccount(fee.publicKey());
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
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(sim.error);
  return scValToNative(sim.result.retval);
}

async function signPayload(payload) {
  const keys = {
    level: 65,
    publicKey: Uint8Array.from(Buffer.from(pq.mldsaPublic, "hex")),
    secretKey: Uint8Array.from(Buffer.from(pq.mldsaSecret, "hex")),
  };
  const mldsaSig = mldsa.rawSigData(keys.publicKey, mldsa.sign(keys, payload, 3));
  let xmssSig = new Uint8Array();
  if (hybrid) {
    const xk = xmss.keygen(
      Uint8Array.from(Buffer.from(pq.xmssSeed, "hex")),
      Uint8Array.from(Buffer.from(pq.xmssMaster, "hex")),
      pq.xmssHeight,
    );
    const leaf = pickFreeLeaf(await usedWords(), pq.xmssHeight);
    xmssSig = xmss.sign(xk, leaf, payload);
  }
  return accountSignatureScVal({ mldsaSig, xmssSig });
}

async function build() {
  const source = await server.getAccount(fee.publicKey());
  return new TransactionBuilder(source, { fee: "1000000", networkPassphrase: Networks.TESTNET })
    .addOperation(
      Operation.invokeContractFunction({
        contract: sac,
        function: "transfer",
        args: [
          Address.fromString(accountId).toScVal(),
          Address.fromString(dest).toScVal(),
          nativeToScVal(stroops, { type: "i128" }),
        ],
      }),
    )
    .setTimeout(180)
    .build();
}

async function main() {
  const recorded = await server.simulateTransaction(await build());
  if (!rpc.Api.isSimulationSuccess(recorded) || !recorded.result) {
    throw new Error(`record sim failed: ${recorded.error || JSON.stringify(recorded)}`);
  }
  const latest = await server.getLatestLedger();
  const validUntil = latest.sequence + 100;
  const auth = [];
  for (const entry of recorded.result.auth) {
    if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
      auth.push(entry);
      continue;
    }
    const signed = await authorizeEntry(
      entry,
      async (_preimage, signaturePayload) => ({
        signatureScVal: await signPayload(new Uint8Array(signaturePayload)),
      }),
      validUntil,
      Networks.TESTNET,
    );
    auth.push(signed);
  }

  const source = await server.getAccount(fee.publicKey());
  const unsigned = new TransactionBuilder(source, { fee: "1000000", networkPassphrase: Networks.TESTNET })
    .addOperation(
      Operation.invokeContractFunction({
        contract: sac,
        function: "transfer",
        args: [
          Address.fromString(accountId).toScVal(),
          Address.fromString(dest).toScVal(),
          nativeToScVal(stroops, { type: "i128" }),
        ],
        auth,
      }),
    )
    .setTimeout(180)
    .build();

  const enforced = await server.simulateTransaction(unsigned, undefined, "enforce");
  if (!rpc.Api.isSimulationSuccess(enforced)) {
    throw new Error(`enforce sim failed: ${enforced.error}`);
  }
  const tx = rpc.assembleTransaction(unsigned, enforced).build();
  tx.sign(fee);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`send ERROR ${JSON.stringify(sent)}`);
  const res = await server.pollTransaction(sent.hash, { attempts: 40 });
  const report = {
    hash: sent.hash,
    status: res.status,
    hybrid,
    cpu: enforced.transactionData.build().resources.instructions,
    explorer: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
  };
  console.log(JSON.stringify(report, null, 2));
  writeFileSync(join("deployments", hybrid ? "hybrid-tx.json" : "mldsa-tx.json"), JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

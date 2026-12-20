#!/usr/bin/env node
/**
 * Escrow demo: merchant bonds, agent locks, agent releases.
 * Both parties are the Astral C-account unless --merchant is passed.
 * Auth is ML-DSA (add --hybrid for ML-DSA + XMSS).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  rpc,
} from "@stellar/stellar-sdk";
import { mldsa, xmss, accountSignatureScVal } from "../packages/pq-signer/src/index.js";

const deployments = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const pq = JSON.parse(readFileSync("D:\\astral-build\\keys\\pq.json", "utf8"));
const feeRec = JSON.parse(readFileSync("D:\\astral-build\\keys\\fee-payer.json", "utf8"));
const fee = Keypair.fromSecret(feeRec.secret);
const hybrid = process.argv.includes("--hybrid");
const server = new rpc.Server(deployments.rpc);
const accountId = deployments.contracts.astralAccount;
const escrowId = deployments.contracts.pqEscrow;
const merchantId = process.argv.includes("--merchant")
  ? process.argv[process.argv.indexOf("--merchant") + 1]
  : accountId;

function signPayload(payload) {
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
    xmssSig = xmss.sign(xk, pq.nextLeaf, payload);
    pq.nextLeaf += 1;
    writeFileSync("D:\\astral-build\\keys\\pq.json", JSON.stringify(pq, null, 2));
  }
  return accountSignatureScVal({ mldsaSig, xmssSig });
}

async function invoke(contract, fn, args) {
  const source = await server.getAccount(fee.publicKey());
  const built = new TransactionBuilder(source, { fee: "1000000", networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.invokeContractFunction({ contract, function: fn, args }))
    .setTimeout(180)
    .build();
  const recorded = await server.simulateTransaction(built);
  if (!rpc.Api.isSimulationSuccess(recorded) || !recorded.result) {
    throw new Error(`record ${fn} failed: ${recorded.error || JSON.stringify(recorded)}`);
  }
  const latest = await server.getLatestLedger();
  const validUntil = latest.sequence + 100;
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
          signatureScVal: signPayload(new Uint8Array(signaturePayload)),
        }),
        validUntil,
        Networks.TESTNET,
      ),
    );
  }
  const source2 = await server.getAccount(fee.publicKey());
  const unsigned = new TransactionBuilder(source2, { fee: "1000000", networkPassphrase: Networks.TESTNET })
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
    retval: enforced.result?.retval ?? null,
  };
}

async function main() {
  const reports = [];
  reports.push(
    await invoke(escrowId, "bond", [
      Address.fromString(merchantId).toScVal(),
      nativeToScVal(10000000n, { type: "i128" }),
    ]),
  );
  const digest = Buffer.alloc(32, 9);
  const lock = await invoke(escrowId, "lock", [
    Address.fromString(accountId).toScVal(),
    Address.fromString(merchantId).toScVal(),
    nativeToScVal(1000000n, { type: "i128" }),
    nativeToScVal(digest, { type: "bytes" }),
    nativeToScVal(2000000n, { type: "i128" }),
    nativeToScVal(BigInt(Math.floor(Date.now() / 1000) + 3600), { type: "u64" }),
  ]);
  reports.push(lock);
  const payId = lock.retval;
  reports.push(await invoke(escrowId, "release", [payId]));
  const out = { hybrid, merchant: merchantId, reports: reports.map(({ retval, ...r }) => r) };
  writeFileSync(join("deployments", "escrow-demo.json"), JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

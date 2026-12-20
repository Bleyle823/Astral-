#!/usr/bin/env node
/**
 * Measure SLH-DSA-SHA2-128s verify on the deployed testnet verifier.
 * Protocol 30 has no SLH-DSA host function; this is guest WASM.
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
} from "@stellar/stellar-sdk";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const deployments = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const feeRec = JSON.parse(readFileSync("D:\\astral-build\\keys\\fee-payer.json", "utf8"));
const fee = Keypair.fromSecret(feeRec.secret);
const server = new rpc.Server(deployments.rpc);
const verifier = deployments.contracts.slhDsaVerifier;

const keys = slh_dsa_sha2_128s.keygen();
const msg = new Uint8Array(32).fill(7);
const sig = slh_dsa_sha2_128s.sign(msg, keys.secretKey);
const raw = new Uint8Array(keys.publicKey.length + sig.length);
raw.set(keys.publicKey, 0);
raw.set(sig, keys.publicKey.length);

async function main() {
  const source = await server.getAccount(fee.publicKey());
  const built = new TransactionBuilder(source, { fee: "10000000", networkPassphrase: Networks.TESTNET })
    .addOperation(
      Operation.invokeContractFunction({
        contract: verifier,
        function: "verify",
        args: [
          nativeToScVal(msg, { type: "bytes" }),
          nativeToScVal(keys.publicKey, { type: "bytes" }),
          nativeToScVal(raw, { type: "bytes" }),
        ],
      }),
    )
    .setTimeout(180)
    .build();
  const sim = await server.simulateTransaction(built);
  if (!rpc.Api.isSimulationSuccess(sim) || !sim.result) {
    throw new Error(`slh sim failed: ${sim.error || JSON.stringify(sim)}`);
  }
  const ok = scValToNative(sim.result.retval);
  const tx = rpc.assembleTransaction(built, sim).build();
  tx.sign(fee);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") throw new Error(`send ERROR ${JSON.stringify(sent)}`);
  const res = await server.pollTransaction(sent.hash, { attempts: 40 });
  const report = {
    hash: sent.hash,
    status: res.status,
    verified: Boolean(ok),
    cpu: sim.transactionData.build().resources.instructions,
    pkLen: keys.publicKey.length,
    sigLen: sig.length,
    explorer: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
  };
  writeFileSync("deployments/slh-bench.json", JSON.stringify(report, null, 2));
  const bench = JSON.parse(readFileSync("deployments/bench.json", "utf8"));
  bench.testnet = { ...(bench.testnet || {}), slh: report };
  writeFileSync("deployments/bench.json", JSON.stringify(bench, null, 2));
  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

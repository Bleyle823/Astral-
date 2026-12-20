#!/usr/bin/env node
/** QPP readiness scanner: G addresses are classic Ed25519; C addresses are probed for Astral keys. */
import { rpc, Address, Contract, TransactionBuilder, Networks, Account, BASE_FEE, scValToNative } from "@stellar/stellar-sdk";

const addr = process.argv[2];
if (!addr) {
  console.error("usage: node scripts/qpp-scan.mjs <G or C address>");
  process.exit(1);
}

const server = new rpc.Server("https://soroban-testnet.stellar.org");

async function read(contractId, method) {
  const account = new Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: Networks.TESTNET })
    .addOperation(new Contract(contractId).call(method))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim) || !sim.result) return null;
  return scValToNative(sim.result.retval);
}

if (addr.startsWith("G")) {
  console.log(JSON.stringify({
    address: addr,
    kind: "classic",
    postQuantumSigner: false,
    note: "Classic accounts authorize with Ed25519. Stage 2 of the QPP is about these exposed keys.",
  }, null, 2));
} else if (addr.startsWith("C")) {
  const mldsa = await read(addr, "mldsa_key");
  const xmss = await read(addr, "xmss_key");
  console.log(JSON.stringify({
    address: addr,
    kind: "contract",
    postQuantumSigner: Boolean(mldsa || xmss),
    mldsaKey: mldsa ? Buffer.from(mldsa).toString("hex") : null,
    xmssKey: xmss ? Buffer.from(xmss).toString("hex") : null,
    format: mldsa ? "astral sha256(pk) commitment" : "unknown",
  }, null, 2));
} else {
  console.error("address must start with G or C");
  process.exit(1);
}

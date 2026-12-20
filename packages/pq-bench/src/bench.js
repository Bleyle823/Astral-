import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { rpc } from "@stellar/stellar-sdk";

const RPC = "https://soroban-testnet.stellar.org";

export async function snapshot() {
  const server = new rpc.Server(RPC);
  const latest = await server.getLatestLedger();
  const health = await server.getHealth();
  const local = existsSync("deployments/mldsa-tx.json")
    ? JSON.parse(readFileSync("deployments/mldsa-tx.json", "utf8"))
    : null;
  const hybrid = existsSync("deployments/hybrid-tx.json")
    ? JSON.parse(readFileSync("deployments/hybrid-tx.json", "utf8"))
    : null;
  const slh = existsSync("deployments/slh-bench.json")
    ? JSON.parse(readFileSync("deployments/slh-bench.json", "utf8"))
    : null;
  return {
    measuredAt: new Date().toISOString(),
    protocol: latest.protocolVersion,
    ledger: latest.sequence,
    health: health.status,
    spike: {
      sha256: 9452,
      mldsa65: 2549430,
      xmssWorst: 9600000,
      slhDsaEstimate: [37800000, 75600000],
      txCpuLimit: 400000000,
      testHostDefaultCpuLimit: 100000000,
    },
    testnet: { mldsa: local, hybrid, slh },
  };
}

if (process.argv[1]?.endsWith("bench.js")) {
  const out = await snapshot();
  mkdirSync("deployments", { recursive: true });
  writeFileSync("deployments/bench.json", JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2));
}

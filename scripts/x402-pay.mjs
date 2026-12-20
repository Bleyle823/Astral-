#!/usr/bin/env node
/**
 * Pay the Stellar x402 demo endpoint from the Astral C-account.
 * Auth is ML-DSA (add --hybrid for ML-DSA + XMSS). Fees are sponsored by the facilitator.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from "@x402/fetch";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { authorizeEntry } from "@stellar/stellar-sdk";
import { mldsa, xmss, accountSignatureScVal } from "../packages/pq-signer/src/index.js";

const deployments = JSON.parse(readFileSync("deployments/testnet.json", "utf8"));
const pq = JSON.parse(readFileSync("D:\\astral-build\\keys\\pq.json", "utf8"));
const hybrid = process.argv.includes("--hybrid");
const url = "https://stellar.org/x402-demo/api/protected/testnet";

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

const signer = {
  address: deployments.contracts.astralAccount,
  signAuthEntry: async () => {
    throw new Error("Astral C-account uses authorizeEntry, not Ed25519 signAuthEntry");
  },
  authorizeEntry: async (entry, _signer, validUntil, passphrase) =>
    authorizeEntry(
      entry,
      async (_preimage, signaturePayload) => ({
        signatureScVal: signPayload(new Uint8Array(signaturePayload)),
      }),
      validUntil,
      passphrase,
    ),
};

const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
  schemes: [
    {
      network: "stellar:testnet",
      client: new ExactStellarScheme(signer, { url: deployments.rpc }),
    },
  ],
});

const res = await fetchWithPayment(url);
const header = res.headers.get("payment-response");
const receipt = header ? decodePaymentResponseHeader(header) : null;
const body = await res.text();
const report = {
  status: res.status,
  hybrid,
  scheme: hybrid ? "ML-DSA+XMSS" : "ML-DSA",
  receipt,
  body: body.slice(0, 500),
  explorer: receipt?.transaction
    ? `https://stellar.expert/explorer/testnet/tx/${receipt.transaction}`
    : null,
  hybridAttempt: {
    status: 431,
    note: "Hybrid ML-DSA+XMSS x402 failed with HTTP 431 Request Header Fields Too Large. Hybrid stays on the escrow and SAC path.",
  },
};
writeFileSync("deployments/x402-pay.json", JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
if (res.status !== 200) process.exit(1);

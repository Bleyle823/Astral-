import { nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { sha256 } from "@noble/hashes/sha2";
import * as mldsa from "./mldsa.js";
import * as xmss from "./xmss.js";

/** SHA-256 of an authorization preimage, matching the host `signature_payload`. */
export function hostPayload(preimageXdr) {
  const bytes = preimageXdr instanceof Uint8Array ? preimageXdr : Buffer.from(preimageXdr);
  return sha256(bytes);
}

/**
 * OpenZeppelin accounts hash `AuthDigestPreimage` XDR. Astral's custom account
 * signs the host payload directly. This helper is the OZ digest for verifiers
 * that sit behind an OZ smart account.
 */
export function ozAuthDigest(preimageXdr) {
  return hostPayload(preimageXdr);
}

/** `session` 0 signs as the owner; any other value names an agent session. */
export function accountSignatureScVal({ mldsaSig, xmssSig, session = 0 }) {
  return nativeToScVal(
    {
      mldsa_sig: mldsaSig instanceof Uint8Array ? mldsaSig : Uint8Array.from(mldsaSig ?? []),
      session,
      xmss_sig: xmssSig instanceof Uint8Array ? xmssSig : Uint8Array.from(xmssSig ?? []),
    },
    {
      type: {
        mldsa_sig: ["symbol", "bytes"],
        session: ["symbol", "u32"],
        xmss_sig: ["symbol", "bytes"],
      },
    },
  );
}

/** Signature of an agent session: ML-DSA only, scoped and capped by the account. */
export function sessionSignatureScVal(mldsaSig, session) {
  if (!session) throw new Error("session id required");
  return accountSignatureScVal({ mldsaSig, xmssSig: new Uint8Array(), session });
}

export function signHybrid(payload, { mldsaKeys, xmssKey, leaf, hybrid }) {
  const mldsaSig = mldsa.rawSigData(
    mldsaKeys.publicKey,
    mldsa.sign(mldsaKeys, payload, 3),
  );
  let xmssSig = new Uint8Array();
  if (hybrid) {
    if (leaf === undefined) throw new Error("XMSS leaf required for hybrid signatures");
    xmssSig = xmss.sign(xmssKey, leaf, payload);
  }
  return { mldsaSig, xmssSig, scVal: accountSignatureScVal({ mldsaSig, xmssSig }) };
}

export function emptyScVal() {
  return xdr.ScVal.scvVoid();
}

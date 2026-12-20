import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2";

const SETS = {
  44: ml_dsa44,
  65: ml_dsa65,
  87: ml_dsa87,
};

export const CONTEXTS = {
  0: new Uint8Array(),
  1: new TextEncoder().encode("nido-mldsa-v1"),
  2: new TextEncoder().encode("manatee-wallet/v1"),
  3: new TextEncoder().encode("astral/v1"),
  4: new TextEncoder().encode("stellar-pq-account:v1"),
};

export function keygen(level = 65, seed) {
  const alg = SETS[level];
  const keys = seed ? alg.keygen(seed) : alg.keygen();
  return { level, ...keys };
}

export function sign(keys, msg, profile = 3) {
  const alg = SETS[keys.level];
  return alg.sign(msg, keys.secretKey, { context: CONTEXTS[profile] });
}

export function verify(keys, msg, sig, profile = 3) {
  const alg = SETS[keys.level];
  return alg.verify(sig, msg, keys.publicKey, { context: CONTEXTS[profile] });
}

export function commitment(publicKey) {
  return sha256(publicKey);
}

export function keyData(publicKey, profile = 3) {
  const c = commitment(publicKey);
  if (profile === 3) return c;
  const out = new Uint8Array(33);
  out.set(c, 0);
  out[32] = profile;
  return out;
}

export function rawSigData(publicKey, signature) {
  const out = new Uint8Array(publicKey.length + signature.length);
  out.set(publicKey, 0);
  out.set(signature, publicKey.length);
  return out;
}

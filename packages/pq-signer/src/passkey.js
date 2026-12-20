/**
 * Browser-safe key derivation for the Astral wallet. No node:fs, no Buffer.
 *
 * One passkey prompt returns a 32-byte WebAuthn PRF output. HKDF-SHA256 turns it
 * into two independent seeds, one per post-quantum family. The same approach as
 * Nido's ML-DSA derivation, extended to the XMSS fallback key.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import * as mldsa from "./mldsa.js";
import * as xmss from "./xmss.js";

export const PRF_SALT = "astral/prf/v1";
export const MLDSA_INFO = "astral/mldsa/v1";
export const XMSS_INFO = "astral/xmss/v1";
export const RECOVERY_INFO = "astral/recovery/v1";
export const WALLET_HEIGHT = 10;

const utf8 = (s) => new TextEncoder().encode(s);

export function hex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64url(buf) {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s) {
  const pad = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** Normalise a PRF result, which some password managers return as an array. */
export function prfBytes(first) {
  if (!first) return null;
  const u8 = first instanceof Uint8Array ? first : new Uint8Array(first);
  return u8.length === 32 ? u8 : null;
}

export function prfSupported() {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

/** Create a passkey that supports PRF. Returns the credential id (base64url). */
export async function createPasskey(userName = "astral-wallet") {
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "Astral", id: location.hostname },
      user: {
        id: crypto.getRandomValues(new Uint8Array(16)),
        name: userName,
        displayName: userName,
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: {} },
    },
  });
  const ext = cred.getClientExtensionResults();
  return { credentialId: b64url(cred.rawId), prfEnabled: !!ext?.prf?.enabled };
}

/** Ask the passkey for its PRF output. One user prompt. */
export async function prfOutput(credentialId) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: credentialId
        ? [{ type: "public-key", id: fromB64url(credentialId) }]
        : [],
      userVerification: "required",
      extensions: { prf: { eval: { first: utf8(PRF_SALT) } } },
    },
  });
  const out = prfBytes(assertion.getClientExtensionResults()?.prf?.results?.first);
  if (!out) throw new Error("This passkey did not return a PRF output");
  return out;
}

export function deriveSeeds(prf) {
  return {
    mldsaSeed: hkdf(sha256, prf, undefined, utf8(MLDSA_INFO), 32),
    xmssSeed: hkdf(sha256, prf, undefined, utf8(XMSS_INFO), 32),
    xmssMaster: hkdf(sha256, prf, undefined, utf8(`${XMSS_INFO}/master`), 32),
  };
}

/** Build the full key set from a PRF output. Deterministic on every device. */
export function keysFromPrf(prf, height = WALLET_HEIGHT) {
  const seeds = deriveSeeds(prf);
  const mldsaKeys = mldsa.keygen(65, seeds.mldsaSeed);
  const xmssKey = xmss.keygen(seeds.xmssSeed, seeds.xmssMaster, height);
  return {
    mldsaKeys,
    xmssKey,
    mldsaKeyData: mldsa.keyData(mldsaKeys.publicKey, 3),
    xmssKeyData: xmss.keyData(xmssKey),
  };
}

/** Refuse to sign if the re-derived keys do not match the on-chain commitments. */
export function matchesChain(keys, chainMldsaKeyData, chainXmssKeyData) {
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  return same(keys.mldsaKeyData, chainMldsaKeyData) && same(keys.xmssKeyData, chainXmssKeyData);
}

/**
 * Recovery key: a random XMSS key shown once. Only its public key_data goes
 * on-chain; the seeds stay with the owner, offline.
 */
export function newRecoveryKey(height = 4) {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const master = crypto.getRandomValues(new Uint8Array(32));
  const key = xmss.keygen(seed, master, height);
  return { seed, master, height, key, keyData: xmss.keyData(key) };
}

const LOCAL_SEED_KEY = "astral.local-seed.v1";

/**
 * Labelled fallback when the authenticator has no PRF. The seed lives in
 * localStorage, encrypted with a password the owner types. This is not a
 * passkey wallet.
 */
export async function saveLocalSeed(password, seed = crypto.getRandomValues(new Uint8Array(32))) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await localSeedKey(password, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, seed));
  const rec = { label: "LOCAL SEED", salt: hex(salt), iv: hex(iv), ct: hex(ct) };
  localStorage.setItem(LOCAL_SEED_KEY, JSON.stringify(rec));
  return seed;
}

export async function loadLocalSeed(password) {
  const rec = JSON.parse(localStorage.getItem(LOCAL_SEED_KEY) || "null");
  if (!rec) throw new Error("No labelled local seed on this device");
  const key = await localSeedKey(password, unhex(rec.salt));
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unhex(rec.iv) }, key, unhex(rec.ct));
  return new Uint8Array(pt);
}

export function hasLocalSeed() {
  return typeof localStorage !== "undefined" && !!localStorage.getItem(LOCAL_SEED_KEY);
}

async function localSeedKey(password, salt) {
  const base = await crypto.subtle.importKey("raw", utf8(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210_000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Pick a random free leaf from the account's used-leaf words. No local state. */
export function pickFreeLeaf(words, height, random = () => crypto.getRandomValues(new Uint32Array(1))[0]) {
  const total = 1 << height;
  const free = [];
  for (let leaf = 0; leaf < total; leaf++) {
    const w = words[leaf >> 7] ?? 0n;
    const word = typeof w === "bigint" ? w : BigInt(w);
    if ((word & (1n << BigInt(leaf & 127))) === 0n) free.push(leaf);
  }
  if (free.length === 0) throw new Error("XMSS key exhausted; rotate keys");
  return free[random() % free.length];
}

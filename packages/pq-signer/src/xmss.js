import { sha256 } from "@noble/hashes/sha2";

export const LEN = 67;
export const W = 16;

const u32 = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};
const u16 = (n) => {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n);
  return b;
};

function concat(parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function digits(msg) {
  const d = new Uint8Array(67);
  let csum = 0;
  for (let i = 0; i < 32; i++) {
    d[i * 2] = msg[i] >> 4;
    d[i * 2 + 1] = msg[i] & 15;
    csum += 15 - d[i * 2] + (15 - d[i * 2 + 1]);
  }
  d[64] = (csum >> 8) & 15;
  d[65] = (csum >> 4) & 15;
  d[66] = csum & 15;
  return d;
}

export function skChain(master, leaf, i) {
  return sha256(concat([new TextEncoder().encode("astral/sk"), master, u32(leaf), u16(i)]));
}

export function chain(seed, leaf, i, start, steps, x) {
  let cur = x;
  for (let j = start; j < start + steps; j++) {
    cur = sha256(concat([seed, u32(leaf), u16(i), Uint8Array.of(j), cur]));
  }
  return cur;
}

export function leafHash(seed, master, leaf) {
  const parts = [Uint8Array.of(0x00), seed, u32(leaf)];
  for (let i = 0; i < LEN; i++) {
    parts.push(chain(seed, leaf, i, 0, W - 1, skChain(master, leaf, i)));
  }
  return sha256(concat(parts));
}

export function node(l, r) {
  return sha256(concat([Uint8Array.of(0x01), l, r]));
}

export function keygen(seed, master, height) {
  let lvl = Array.from({ length: 1 << height }, (_, i) => leafHash(seed, master, i));
  const levels = [lvl];
  while (lvl.length > 1) {
    const nx = [];
    for (let i = 0; i < lvl.length; i += 2) nx.push(node(lvl[i], lvl[i + 1]));
    levels.push(nx);
    lvl = nx;
  }
  return { seed, master, height, levels, root: lvl[0] };
}

export function sign(key, leaf, msg) {
  const d = digits(msg);
  const sig = [];
  for (let i = 0; i < LEN; i++) {
    sig.push(chain(key.seed, leaf, i, 0, d[i], skChain(key.master, leaf, i)));
  }
  const path = Array.from({ length: key.height }, (_, h) => key.levels[h][(leaf >> h) ^ 1]);
  return packSig(leaf, sig, path);
}

export function packSig(leaf, sig, path) {
  const out = new Uint8Array(4 + LEN * 32 + path.length * 32);
  out.set(u32(leaf), 0);
  sig.forEach((c, i) => out.set(c, 4 + i * 32));
  path.forEach((p, i) => out.set(p, 4 + LEN * 32 + i * 32));
  return out;
}

export function keyData(key) {
  const out = new Uint8Array(65);
  out.set(key.root, 0);
  out.set(key.seed, 32);
  out[64] = key.height;
  return out;
}

export function verify(keyDataBytes, msg, sigData) {
  const root = keyDataBytes.slice(0, 32);
  const seed = keyDataBytes.slice(32, 64);
  const height = keyDataBytes[64];
  const leaf = new DataView(sigData.buffer, sigData.byteOffset, 4).getUint32(0);
  const d = digits(msg);
  const parts = [Uint8Array.of(0x00), seed, u32(leaf)];
  for (let i = 0; i < LEN; i++) {
    const x = sigData.slice(4 + i * 32, 4 + (i + 1) * 32);
    parts.push(chain(seed, leaf, i, d[i], W - 1 - d[i], x));
  }
  let n = sha256(concat(parts));
  let idx = leaf;
  for (let h = 0; h < height; h++) {
    const sib = sigData.slice(4 + LEN * 32 + h * 32, 4 + LEN * 32 + (h + 1) * 32);
    n = (idx & 1) === 0 ? node(n, sib) : node(sib, n);
    idx >>= 1;
  }
  return n.every((b, i) => b === root[i]);
}

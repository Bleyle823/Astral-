//! WOTS+ (n=32, w=16, len=67) under an XMSS tree, hashed with SHA-256.
//!
//! Chain step: `H(seed || leaf:u32 || chain:u16 || step:u8 || x)`
//! Leaf:       `H(0x00 || seed || leaf:u32 || pk[67])`
//! Node:       `H(0x01 || left || right)`
//!
//! `key_data` is `root || seed || height` (65 bytes). `sig_data` is
//! `leaf:u32 || sig[67] || path[height]`. A successful `verify` burns the leaf.
//! A reused leaf or a signature that does not reconstruct the root returns `false`.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, Bytes, BytesN, Env, Vec,
};

pub const LEN: u32 = 67;
pub const W: u8 = 16;
pub const KEY_LEN: u32 = 65;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Used(BytesN<32>, u32),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    KeyDataInvalid = 1,
    SigDataInvalid = 2,
}

#[contract]
pub struct XmssVerifier;

#[contractimpl]
impl XmssVerifier {
    pub fn verify(e: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        if key_data.len() != KEY_LEN {
            panic_with_error!(&e, Error::KeyDataInvalid);
        }
        if hash.len() != 32 {
            return false;
        }
        let root = key_data.slice(0..32);
        let seed = key_data.slice(32..64);
        let height = key_data.get(64).unwrap() as u32;
        if height == 0 || height > 16 {
            panic_with_error!(&e, Error::KeyDataInvalid);
        }
        let expected = 4 + LEN * 32 + height * 32;
        if sig_data.len() != expected {
            panic_with_error!(&e, Error::SigDataInvalid);
        }

        let leaf = u32::from_be_bytes([
            sig_data.get(0).unwrap(),
            sig_data.get(1).unwrap(),
            sig_data.get(2).unwrap(),
            sig_data.get(3).unwrap(),
        ]);
        if leaf >= (1u32 << height) {
            return false;
        }

        let key_id = e.crypto().sha256(&key_data).to_bytes();
        if is_used(&e, &key_id, leaf) {
            return false;
        }

        let mut msg = [0u8; 32];
        hash.copy_into_slice(&mut msg);
        let computed = compute_root(&e, &seed, leaf, &msg, &sig_data, height);
        let root_n: BytesN<32> = root.try_into().unwrap();
        if computed != root_n {
            return false;
        }

        mark_used(&e, &key_id, leaf);
        e.storage()
            .persistent()
            .extend_ttl(&DataKey::Used(key_id, leaf >> 7), 100_000, 500_000);
        true
    }

    /// View-only check that does not burn the leaf. Used by fraud challenges.
    pub fn verify_view(e: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        if key_data.len() != KEY_LEN || hash.len() != 32 {
            return false;
        }
        let root = key_data.slice(0..32);
        let seed = key_data.slice(32..64);
        let height = key_data.get(64).unwrap() as u32;
        let expected = 4 + LEN * 32 + height * 32;
        if sig_data.len() != expected {
            return false;
        }
        let leaf = u32::from_be_bytes([
            sig_data.get(0).unwrap(),
            sig_data.get(1).unwrap(),
            sig_data.get(2).unwrap(),
            sig_data.get(3).unwrap(),
        ]);
        if leaf >= (1u32 << height) {
            return false;
        }
        let mut msg = [0u8; 32];
        hash.copy_into_slice(&mut msg);
        let computed = compute_root(&e, &seed, leaf, &msg, &sig_data, height);
        let root_n: BytesN<32> = root.try_into().unwrap();
        computed == root_n
    }

    pub fn is_used(e: Env, key_data: Bytes, leaf: u32) -> bool {
        let key_id = e.crypto().sha256(&key_data).to_bytes();
        is_used(&e, &key_id, leaf)
    }

    pub fn canonicalize_key(e: Env, key_data: Bytes) -> Bytes {
        if key_data.len() != KEY_LEN {
            panic_with_error!(&e, Error::KeyDataInvalid);
        }
        e.crypto().sha256(&key_data).to_bytes().into()
    }

    pub fn batch_canonicalize_key(e: Env, key_data: Vec<Bytes>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for key in key_data.iter() {
            out.push_back(Self::canonicalize_key(e.clone(), key));
        }
        out
    }
}

fn is_used(e: &Env, key_id: &BytesN<32>, leaf: u32) -> bool {
    let word: u128 = e
        .storage()
        .persistent()
        .get(&DataKey::Used(key_id.clone(), leaf >> 7))
        .unwrap_or(0);
    word & (1u128 << (leaf & 127)) != 0
}

fn mark_used(e: &Env, key_id: &BytesN<32>, leaf: u32) {
    let slot = DataKey::Used(key_id.clone(), leaf >> 7);
    let word: u128 = e.storage().persistent().get(&slot).unwrap_or(0);
    e.storage()
        .persistent()
        .set(&slot, &(word | (1u128 << (leaf & 127))));
}

fn digits(msg: &[u8; 32]) -> [u8; 67] {
    let mut d = [0u8; 67];
    let mut csum: u32 = 0;
    for i in 0..32 {
        d[i * 2] = msg[i] >> 4;
        d[i * 2 + 1] = msg[i] & 15;
        csum += (15 - d[i * 2]) as u32 + (15 - d[i * 2 + 1]) as u32;
    }
    d[64] = ((csum >> 8) & 15) as u8;
    d[65] = ((csum >> 4) & 15) as u8;
    d[66] = (csum & 15) as u8;
    d
}

fn sha(e: &Env, parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Bytes::new(e);
    for p in parts {
        buf.extend_from_slice(p);
    }
    e.crypto().sha256(&buf).to_array()
}

fn chain(e: &Env, seed: &[u8], leaf: u32, i: u16, start: u8, steps: u8, x: &[u8; 32]) -> [u8; 32] {
    let mut cur = *x;
    let leaf_b = leaf.to_be_bytes();
    let chain_b = i.to_be_bytes();
    for j in start..start + steps {
        cur = sha(e, &[seed, &leaf_b, &chain_b, &[j], &cur]);
    }
    cur
}

fn compute_root(
    e: &Env,
    seed_b: &Bytes,
    leaf: u32,
    msg: &[u8; 32],
    sig_data: &Bytes,
    height: u32,
) -> BytesN<32> {
    let mut seed = [0u8; 32];
    seed_b.copy_into_slice(&mut seed);
    let d = digits(msg);
    let mut pk_concat = Bytes::new(e);
    pk_concat.push_back(0x00);
    pk_concat.extend_from_slice(&seed);
    pk_concat.extend_from_slice(&leaf.to_be_bytes());

    for i in 0..LEN {
        let mut x = [0u8; 32];
        let off = 4 + i * 32;
        sig_data.slice(off..off + 32).copy_into_slice(&mut x);
        let end = chain(e, &seed, leaf, i as u16, d[i as usize], W - 1 - d[i as usize], &x);
        pk_concat.extend_from_slice(&end);
    }
    let mut node = e.crypto().sha256(&pk_concat).to_array();
    let mut idx = leaf;
    for h in 0..height {
        let mut sib = [0u8; 32];
        let off = 4 + LEN * 32 + h * 32;
        sig_data.slice(off..off + 32).copy_into_slice(&mut sib);
        node = if idx & 1 == 0 {
            sha(e, &[&[0x01], &node, &sib])
        } else {
            sha(e, &[&[0x01], &sib, &node])
        };
        idx >>= 1;
    }
    BytesN::from_array(e, &node)
}

#[cfg(test)]
mod test;

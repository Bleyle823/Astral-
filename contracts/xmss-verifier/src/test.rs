#![cfg(test)]
extern crate std;

use super::*;
use sha2::{Digest, Sha256};
use soroban_sdk::{Bytes, Env};
use std::vec::Vec;

const H: u32 = 4; // 16 leaves: enough to test, cheap to keygen

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn sk_chain(master: &[u8; 32], leaf: u32, i: u16) -> [u8; 32] {
    sha(&[b"astral/sk", master, &leaf.to_be_bytes(), &i.to_be_bytes()])
}

fn chain_native(seed: &[u8; 32], leaf: u32, i: u16, start: u8, steps: u8, x: [u8; 32]) -> [u8; 32] {
    let mut cur = x;
    for j in start..start + steps {
        cur = sha(&[seed, &leaf.to_be_bytes(), &i.to_be_bytes(), &[j], &cur]);
    }
    cur
}

fn leaf_hash(seed: &[u8; 32], master: &[u8; 32], leaf: u32) -> [u8; 32] {
    let mut buf = Vec::from([0x00]);
    buf.extend_from_slice(seed);
    buf.extend_from_slice(&leaf.to_be_bytes());
    for i in 0..67u16 {
        let start = sk_chain(master, leaf, i);
        buf.extend_from_slice(&chain_native(seed, leaf, i, 0, 15, start));
    }
    sha(&[&buf])
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    sha(&[&[0x01], l, r])
}

struct Key {
    seed: [u8; 32],
    master: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

fn keygen(seed: [u8; 32], master: [u8; 32]) -> Key {
    let mut lvl: Vec<[u8; 32]> = (0..(1 << H)).map(|i| leaf_hash(&seed, &master, i)).collect();
    let mut levels = std::vec![lvl.clone()];
    while lvl.len() > 1 {
        let mut nx = Vec::new();
        for i in (0..lvl.len()).step_by(2) {
            nx.push(node(&lvl[i], &lvl[i + 1]));
        }
        levels.push(nx.clone());
        lvl = nx;
    }
    Key {
        seed,
        master,
        root: lvl[0],
        levels,
    }
}

fn digits(msg: &[u8; 32]) -> [u8; 67] {
    let mut d = [0u8; 67];
    let mut csum = 0u32;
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

fn sign(k: &Key, leaf: u32, msg: &[u8; 32]) -> Vec<u8> {
    let d = digits(msg);
    let mut out = Vec::new();
    out.extend_from_slice(&leaf.to_be_bytes());
    for i in 0..67u16 {
        let start = sk_chain(&k.master, leaf, i);
        out.extend_from_slice(&chain_native(&k.seed, leaf, i, 0, d[i as usize], start));
    }
    for h in 0..H {
        out.extend_from_slice(&k.levels[h as usize][((leaf >> h) ^ 1) as usize]);
    }
    out
}

fn key_data(env: &Env, k: &Key) -> Bytes {
    let mut b = Bytes::from_slice(env, &k.root);
    b.extend_from_slice(&k.seed);
    b.push_back(H as u8);
    b
}

#[test]
fn valid_sig_verifies_without_state() {
    let env = Env::default();
    let id = env.register(XmssVerifier, ());
    let client = XmssVerifierClient::new(&env, &id);
    let k = keygen([1u8; 32], [2u8; 32]);
    let msg = [7u8; 32];
    let sig = sign(&k, 0, &msg);
    let kd = key_data(&env, &k);
    let hash = Bytes::from_slice(&env, &msg);
    let sd = Bytes::from_slice(&env, &sig);
    assert!(client.verify_view(&hash, &kd, &sd));
    assert!(client.verify(&hash, &kd, &sd));
    // Stateless: a second call, as a front-runner would make, changes nothing.
    assert!(client.verify(&hash, &kd, &sd));
    assert_eq!(client.leaf_of(&sd), 0);
}

#[test]
fn forged_message_fails() {
    let env = Env::default();
    let id = env.register(XmssVerifier, ());
    let client = XmssVerifierClient::new(&env, &id);
    let k = keygen([3u8; 32], [4u8; 32]);
    let sig = sign(&k, 1, &[7u8; 32]);
    let kd = key_data(&env, &k);
    assert!(!client.verify_view(
        &Bytes::from_slice(&env, &[8u8; 32]),
        &kd,
        &Bytes::from_slice(&env, &sig)
    ));
}

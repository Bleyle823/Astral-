#![cfg(test)]
extern crate std;

use super::*;
use agility_policy::AgilityPolicy;
use guardian::Guardian;
use ml_dsa::{ExpandedSigningKey, MlDsa65, SignatureEncoding};
use mldsa_verifier::MlDsaVerifier;
use sha2::{Digest, Sha256};
use soroban_sdk::testutils::{Address as _, BytesN as _};
use soroban_sdk::{Address, Bytes, BytesN, Env, IntoVal, Vec};
use std::vec::Vec as StdVec;
use xmss_verifier::XmssVerifier;

const H: u32 = 4;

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
    let mut buf = StdVec::from([0x00]);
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

struct XmssKey {
    seed: [u8; 32],
    master: [u8; 32],
    levels: StdVec<StdVec<[u8; 32]>>,
    root: [u8; 32],
}

fn xmss_keygen(seed: [u8; 32], master: [u8; 32]) -> XmssKey {
    let mut lvl: StdVec<[u8; 32]> = (0..(1 << H)).map(|i| leaf_hash(&seed, &master, i)).collect();
    let mut levels = std::vec![lvl.clone()];
    while lvl.len() > 1 {
        let mut nx = StdVec::new();
        for i in (0..lvl.len()).step_by(2) {
            nx.push(node(&lvl[i], &lvl[i + 1]));
        }
        levels.push(nx.clone());
        lvl = nx;
    }
    XmssKey {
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

fn xmss_sign(k: &XmssKey, leaf: u32, msg: &[u8; 32]) -> StdVec<u8> {
    let d = digits(msg);
    let mut out = StdVec::new();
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

fn xmss_key_data(env: &Env, k: &XmssKey) -> Bytes {
    let mut b = Bytes::from_slice(env, &k.root);
    b.extend_from_slice(&k.seed);
    b.push_back(H as u8);
    b
}

fn mldsa_commit(env: &Env, pk: &[u8]) -> Bytes {
    env.crypto()
        .sha256(&Bytes::from_slice(env, pk))
        .to_bytes()
        .into()
}

fn raw_sig(env: &Env, pk: &[u8], sig: &[u8]) -> Bytes {
    let mut out = Bytes::from_slice(env, pk);
    out.extend_from_slice(sig);
    out
}

struct Setup {
    env: Env,
    account: Address,
    mldsa: ExpandedSigningKey<MlDsa65>,
    xmss: XmssKey,
}

fn setup() -> Setup {
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let admin = Address::generate(&env);
    let council = Address::generate(&env);
    let mldsa_v = env.register(MlDsaVerifier, ());
    let xmss_v = env.register(XmssVerifier, ());
    let gid = env.register(Guardian, (admin, council, 0u64));
    let policy = env.register(AgilityPolicy, (gid, 100i128));

    let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&[7; 32].into());
    let pk = mldsa.verifying_key().encode();
    let xmss = xmss_keygen([1u8; 32], [2u8; 32]);
    let account = env.register(
        AstralAccount,
        (
            mldsa_v,
            xmss_v,
            policy,
            mldsa_commit(&env, pk.as_slice()),
            xmss_key_data(&env, &xmss),
        ),
    );
    Setup {
        env,
        account,
        mldsa,
        xmss,
    }
}

fn sign_mldsa(env: &Env, sk: &ExpandedSigningKey<MlDsa65>, payload: &BytesN<32>) -> Bytes {
    let msg = payload.to_array();
    let sig = sk.sign_deterministic(&msg, b"astral/v1").unwrap();
    raw_sig(
        env,
        sk.verifying_key().encode().as_slice(),
        sig.to_bytes().as_slice(),
    )
}

#[test]
fn mldsa_auth_succeeds() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: Bytes::new(&s.env),
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
}

#[test]
fn hybrid_auth_succeeds() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&payload.to_array());
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: Bytes::from_slice(&s.env, &xmss_sign(&s.xmss, 0, &msg)),
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
}

#[test]
fn forged_mldsa_fails() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut raw = sign_mldsa(&s.env, &s.mldsa, &payload);
    let last = raw.len() - 1;
    let b = raw.get(last).unwrap() ^ 1;
    raw.set(last, b);
    let sig = AccountSig {
        mldsa_sig: raw,
        xmss_sig: Bytes::new(&s.env),
    };
    assert!(s
        .env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .is_err());
}

#[test]
fn reused_xmss_leaf_fails() {
    let s = setup();
    let payload = BytesN::<32>::random(&s.env);
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&payload.to_array());
    let xmss_sig = Bytes::from_slice(&s.env, &xmss_sign(&s.xmss, 0, &msg));
    let sig = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload),
        xmss_sig: xmss_sig.clone(),
    };
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload,
            sig.clone().into_val(&s.env),
            &Vec::new(&s.env),
        )
        .unwrap();
    let payload2 = BytesN::<32>::random(&s.env);
    let mut msg2 = [0u8; 32];
    msg2.copy_from_slice(&payload2.to_array());
    let reused = AccountSig {
        mldsa_sig: sign_mldsa(&s.env, &s.mldsa, &payload2),
        xmss_sig,
    };
    assert!(s
        .env
        .try_invoke_contract_check_auth::<Error>(
            &s.account,
            &payload2,
            reused.into_val(&s.env),
            &Vec::new(&s.env),
        )
        .is_err());
}

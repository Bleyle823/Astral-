#![cfg(test)]
extern crate std;

use super::*;
use ml_dsa::{ExpandedSigningKey, Keypair, MlDsa44, MlDsa65, MlDsa87, SignatureEncoding};
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{Bytes, Env};

fn commit(env: &Env, pk: &[u8], profile: Option<u8>) -> Bytes {
    let hash = env.crypto().sha256(&Bytes::from_slice(env, pk)).to_bytes();
    let mut arr = [0u8; 32];
    hash.copy_into_slice(&mut arr);
    let mut out = Bytes::from_slice(env, &arr);
    if let Some(p) = profile {
        out.push_back(p);
    }
    out
}

fn raw_sig(env: &Env, pk: &[u8], sig: &[u8]) -> Bytes {
    let mut out = Bytes::from_slice(env, pk);
    out.extend_from_slice(sig);
    out
}

fn xdr_sig(env: &Env, pk: &[u8], sig: &[u8]) -> Bytes {
    MlDsaSigData {
        public_key: Bytes::from_slice(env, pk),
        signature: Bytes::from_slice(env, sig),
    }
    .to_xdr(env)
}

fn sign65(seed: u8, msg: &[u8], ctx: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
    let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let sig = sk.sign_deterministic(msg, ctx).unwrap();
    let pk = sk.verifying_key().encode();
    (pk.as_slice().to_vec(), sig.to_bytes().as_slice().to_vec())
}

#[test]
fn mldsa65_raw_astral_context() {
    let env = Env::default();
    let id = env.register(MlDsaVerifier, ());
    let client = MlDsaVerifierClient::new(&env, &id);
    let msg = [9u8; 32];
    let (pk, sig) = sign65(1, &msg, b"astral/v1");
    let hash = Bytes::from_slice(&env, &msg);
    assert!(client.verify(&hash, &commit(&env, &pk, None), &raw_sig(&env, &pk, &sig)));
}

#[test]
fn mldsa65_xdr_nido_context() {
    let env = Env::default();
    let id = env.register(MlDsaVerifier, ());
    let client = MlDsaVerifierClient::new(&env, &id);
    let msg = [3u8; 32];
    let (pk, sig) = sign65(2, &msg, b"nido-mldsa-v1");
    let hash = Bytes::from_slice(&env, &msg);
    assert!(client.verify(
        &hash,
        &commit(&env, &pk, Some(PROFILE_NIDO)),
        &xdr_sig(&env, &pk, &sig)
    ));
}

#[test]
fn wrong_key_returns_false() {
    let env = Env::default();
    let id = env.register(MlDsaVerifier, ());
    let client = MlDsaVerifierClient::new(&env, &id);
    let msg = [1u8; 32];
    let (pk, sig) = sign65(3, &msg, b"astral/v1");
    let other = sign65(4, &msg, b"astral/v1").0;
    let hash = Bytes::from_slice(&env, &msg);
    assert!(!client.verify(&hash, &commit(&env, &other, None), &raw_sig(&env, &pk, &sig)));
}

#[test]
fn mldsa44_and_87_raw() {
    let env = Env::default();
    let id = env.register(MlDsaVerifier, ());
    let client = MlDsaVerifierClient::new(&env, &id);
    let msg = [5u8; 32];
    let hash = Bytes::from_slice(&env, &msg);

    let sk44 = ExpandedSigningKey::<MlDsa44>::from_seed(&[8; 32].into());
    let sig44 = sk44.sign_deterministic(&msg, b"manatee-wallet/v1").unwrap();
    let pk44 = sk44.verifying_key().encode();
    assert!(client.verify(
        &hash,
        &commit(&env, pk44.as_slice(), Some(PROFILE_MANATEE)),
        &raw_sig(&env, pk44.as_slice(), sig44.to_bytes().as_slice())
    ));

    let sk87 = ExpandedSigningKey::<MlDsa87>::from_seed(&[9; 32].into());
    let sig87 = sk87.sign_deterministic(&msg, b"").unwrap();
    let pk87 = sk87.verifying_key().encode();
    assert!(client.verify(
        &hash,
        &commit(&env, pk87.as_slice(), Some(PROFILE_EMPTY)),
        &raw_sig(&env, pk87.as_slice(), sig87.to_bytes().as_slice())
    ));
}

#[test]
fn canonicalize_strips_profile() {
    let env = Env::default();
    let id = env.register(MlDsaVerifier, ());
    let client = MlDsaVerifierClient::new(&env, &id);
    let (pk, _) = sign65(1, &[0u8; 32], b"astral/v1");
    let with = commit(&env, &pk, Some(PROFILE_NIDO));
    let without = commit(&env, &pk, None);
    assert_eq!(
        client.canonicalize_key(&with),
        client.canonicalize_key(&without)
    );
}

#![cfg(test)]
extern crate std;

use super::*;
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Signer};
use soroban_sdk::{Bytes, Env};

#[test]
fn valid_slh_signature() {
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let id = env.register(SlhDsaVerifier, ());
    let client = SlhDsaVerifierClient::new(&env, &id);
    let (pk, sk) = slh_dsa_sha2_128s::try_keygen().unwrap();
    let msg = [7u8; 32];
    let sig = sk.try_sign(&msg, &[], true).unwrap();
    let pk_bytes = pk.into_bytes();
    let mut raw = std::vec::Vec::from(pk_bytes);
    raw.extend_from_slice(&sig);
    assert!(client.verify(
        &Bytes::from_slice(&env, &msg),
        &Bytes::from_slice(&env, &pk_bytes),
        &Bytes::from_slice(&env, &raw)
    ));
}

#[test]
fn wrong_key_returns_false() {
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let id = env.register(SlhDsaVerifier, ());
    let client = SlhDsaVerifierClient::new(&env, &id);
    let (pk, sk) = slh_dsa_sha2_128s::try_keygen().unwrap();
    let (other, _) = slh_dsa_sha2_128s::try_keygen().unwrap();
    let msg = [1u8; 32];
    let sig = sk.try_sign(&msg, &[], true).unwrap();
    let pk_bytes = pk.into_bytes();
    let mut raw = std::vec::Vec::from(pk_bytes);
    raw.extend_from_slice(&sig);
    assert!(!client.verify(
        &Bytes::from_slice(&env, &msg),
        &Bytes::from_slice(&env, &other.into_bytes()),
        &Bytes::from_slice(&env, &raw)
    ));
}

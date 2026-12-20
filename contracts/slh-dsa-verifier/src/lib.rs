//! SLH-DSA-SHA2-128s verifier. Protocol 30 has no SLH-DSA host function, so
//! verification runs in guest WASM using SHA-256. `key_data` is the 32-byte
//! public key. `sig_data` is `pk || sig` (32 + 7856). Empty FIPS 205 context.
#![no_std]

use fips205::slh_dsa_sha2_128s::{PublicKey, PK_LEN, SIG_LEN};
use fips205::traits::{SerDes, Verifier};
use soroban_sdk::{contract, contracterror, contractimpl, panic_with_error, Bytes, Env, Vec};

const RAW_LEN: u32 = (PK_LEN + SIG_LEN) as u32;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    KeyDataInvalid = 1,
    SigDataInvalid = 2,
}

#[contract]
pub struct SlhDsaVerifier;

#[contractimpl]
impl SlhDsaVerifier {
    pub fn verify(e: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        if key_data.len() != PK_LEN as u32 {
            panic_with_error!(&e, Error::KeyDataInvalid);
        }
        if sig_data.len() != RAW_LEN {
            panic_with_error!(&e, Error::SigDataInvalid);
        }
        let pk_bytes = sig_data.slice(0..PK_LEN as u32);
        if pk_bytes != key_data {
            return false;
        }
        let mut pk_arr = [0u8; PK_LEN];
        let mut sig_arr = [0u8; SIG_LEN];
        let mut msg = [0u8; 32];
        pk_bytes.copy_into_slice(&mut pk_arr);
        sig_data.slice(PK_LEN as u32..RAW_LEN).copy_into_slice(&mut sig_arr);
        if hash.len() != 32 {
            return false;
        }
        hash.copy_into_slice(&mut msg);
        let pk = match PublicKey::try_from_bytes(pk_arr) {
            Ok(pk) => pk,
            Err(_) => return false,
        };
        pk.verify(&msg, &sig_arr, &[])
    }

    pub fn canonicalize_key(e: Env, key_data: Bytes) -> Bytes {
        if key_data.len() != PK_LEN as u32 {
            panic_with_error!(&e, Error::KeyDataInvalid);
        }
        key_data
    }

    pub fn batch_canonicalize_key(e: Env, key_data: Vec<Bytes>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for key in key_data.iter() {
            out.push_back(Self::canonicalize_key(e.clone(), key));
        }
        out
    }
}

#[cfg(test)]
mod test;

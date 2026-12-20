//! Stateless ML-DSA verifier for OpenZeppelin smart accounts.
//!
//! `key_data` is `sha256(public_key)` (32 bytes) or that hash plus one context-profile byte.
//! `sig_data` is either Manatee's raw `pk || sig` or the XDR of `{ public_key, signature }`.
//! A key that does not match the commitment returns `false`. A malformed encoding or a
//! signature the host rejects traps, matching the host's `ed25519_verify` behaviour.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, xdr::FromXdr, Bytes,
    BytesN, Env, Vec,
};

const PK_44: u32 = 1312;
const SIG_44: u32 = 2420;
const PK_65: u32 = 1952;
const SIG_65: u32 = 3309;
const PK_87: u32 = 2592;
const SIG_87: u32 = 4627;

/// Context profiles. Profile 0 is the empty FIPS 204 context.
pub const PROFILE_EMPTY: u8 = 0;
pub const PROFILE_NIDO: u8 = 1;
pub const PROFILE_MANATEE: u8 = 2;
pub const PROFILE_ASTRAL: u8 = 3;
pub const PROFILE_PQ_TOUR: u8 = 4;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaSigData {
    pub public_key: Bytes,
    pub signature: Bytes,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    KeyDataInvalid = 1,
    SigDataInvalid = 2,
    UnknownProfile = 3,
}

#[contract]
pub struct MlDsaVerifier;

#[contractimpl]
impl MlDsaVerifier {
    /// Returns `true` when `sig_data` is a valid ML-DSA signature of `hash` by the key
    /// committed in `key_data`. Returns `false` when the public key does not match.
    pub fn verify(e: Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        let (commitment, context) = parse_key(&e, &key_data);
        let (pk, sig) = parse_sig(&e, &sig_data);
        if e.crypto().sha256(&pk).to_bytes() != commitment {
            return false;
        }
        match (pk.len(), sig.len()) {
            (PK_44, SIG_44) => {
                let pk: BytesN<1312> = pk.try_into().unwrap();
                let sig: BytesN<2420> = sig.try_into().unwrap();
                e.crypto().ml_dsa_44_verify(&pk, &hash, &sig, &context);
            }
            (PK_65, SIG_65) => {
                let pk: BytesN<1952> = pk.try_into().unwrap();
                let sig: BytesN<3309> = sig.try_into().unwrap();
                e.crypto().ml_dsa_65_verify(&pk, &hash, &sig, &context);
            }
            (PK_87, SIG_87) => {
                let pk: BytesN<2592> = pk.try_into().unwrap();
                let sig: BytesN<4627> = sig.try_into().unwrap();
                e.crypto().ml_dsa_87_verify(&pk, &hash, &sig, &context);
            }
            _ => panic_with_error!(&e, Error::SigDataInvalid),
        }
        true
    }

    /// Canonical key identity: the 32-byte public-key commitment.
    pub fn canonicalize_key(e: Env, key_data: Bytes) -> Bytes {
        parse_key(&e, &key_data).0.into()
    }

    pub fn batch_canonicalize_key(e: Env, key_data: Vec<Bytes>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for key in key_data.iter() {
            out.push_back(Self::canonicalize_key(e.clone(), key));
        }
        out
    }
}

fn parse_key(e: &Env, key_data: &Bytes) -> (BytesN<32>, Bytes) {
    let len = key_data.len();
    if len != 32 && len != 33 {
        panic_with_error!(e, Error::KeyDataInvalid);
    }
    let commitment: BytesN<32> = key_data.slice(0..32).try_into().unwrap();
    let profile = if len == 33 {
        key_data.get(32).unwrap()
    } else {
        PROFILE_ASTRAL
    };
    (commitment, context_for(e, profile))
}

fn context_for(e: &Env, profile: u8) -> Bytes {
    let raw: &[u8] = match profile {
        PROFILE_EMPTY => b"",
        PROFILE_NIDO => b"nido-mldsa-v1",
        PROFILE_MANATEE => b"manatee-wallet/v1",
        PROFILE_ASTRAL => b"astral/v1",
        PROFILE_PQ_TOUR => b"stellar-pq-account:v1",
        _ => panic_with_error!(e, Error::UnknownProfile),
    };
    Bytes::from_slice(e, raw)
}

fn parse_sig(e: &Env, sig_data: &Bytes) -> (Bytes, Bytes) {
    let n = sig_data.len();
    if n == PK_44 + SIG_44 || n == PK_65 + SIG_65 || n == PK_87 + SIG_87 {
        let pk_len = if n == PK_44 + SIG_44 {
            PK_44
        } else if n == PK_65 + SIG_65 {
            PK_65
        } else {
            PK_87
        };
        return (sig_data.slice(0..pk_len), sig_data.slice(pk_len..n));
    }
    let decoded = MlDsaSigData::from_xdr(e, sig_data)
        .unwrap_or_else(|_| panic_with_error!(e, Error::SigDataInvalid));
    (decoded.public_key, decoded.signature)
}

#[cfg(test)]
mod test;

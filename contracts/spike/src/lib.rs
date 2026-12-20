//! Day-1 cost spike: SHA-256 host calls, XMSS verify, ML-DSA verify, SLH-DSA estimate.
#![no_std]

use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};

#[contract]
pub struct Spike;

#[contractimpl]
impl Spike {
    /// Hash `n` times so the test host can price a SHA-256 call.
    pub fn hash_n(env: Env, n: u32) -> BytesN<32> {
        let mut buf = Bytes::from_slice(&env, &[0u8; 64]);
        let mut out = env.crypto().sha256(&buf).to_bytes();
        for i in 1..n {
            buf.set(0, (i & 0xff) as u8);
            out = env.crypto().sha256(&buf).to_bytes();
        }
        out
    }

    pub fn mldsa65(
        env: Env,
        public_key: BytesN<1952>,
        message: Bytes,
        signature: BytesN<3309>,
        context: Bytes,
    ) {
        env.crypto()
            .ml_dsa_65_verify(&public_key, &message, &signature, &context);
    }
}

#[cfg(test)]
mod test;

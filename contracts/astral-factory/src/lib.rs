//! Deploys one `astral-account` per set of owner keys. The salt is derived from
//! the keys, so nobody can deploy different code or keys to a user's predicted
//! address. `create` needs no authorization, so a relayer can sponsor it.
#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, xdr::ToXdr, Address, Bytes, BytesN, Env,
    ContractExecutable,
};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    WasmHash,
    MldsaVerifier,
    XmssVerifier,
    Policy,
}

#[contract]
pub struct AstralFactory;

#[contractimpl]
impl AstralFactory {
    pub fn __constructor(
        e: Env,
        wasm_hash: BytesN<32>,
        mldsa_verifier: Address,
        xmss_verifier: Address,
        policy: Address,
    ) {
        let s = e.storage().instance();
        s.set(&DataKey::WasmHash, &wasm_hash);
        s.set(&DataKey::MldsaVerifier, &mldsa_verifier);
        s.set(&DataKey::XmssVerifier, &xmss_verifier);
        s.set(&DataKey::Policy, &policy);
    }

    pub fn salt(e: Env, mldsa_key: Bytes, xmss_key: Bytes, recovery_key: Bytes) -> BytesN<32> {
        let mut buf = Bytes::new(&e);
        buf.append(&mldsa_key.to_xdr(&e));
        buf.append(&xmss_key.to_xdr(&e));
        buf.append(&recovery_key.to_xdr(&e));
        e.crypto().sha256(&buf).to_bytes()
    }

    pub fn predict(e: Env, mldsa_key: Bytes, xmss_key: Bytes, recovery_key: Bytes) -> Address {
        let salt = Self::salt(e.clone(), mldsa_key, xmss_key, recovery_key);
        e.deployer().with_current_contract(salt).deployed_address()
    }

    /// Returns the existing account if these keys were deployed before.
    pub fn create(e: Env, mldsa_key: Bytes, xmss_key: Bytes, recovery_key: Bytes) -> Address {
        let predicted = Self::predict(
            e.clone(),
            mldsa_key.clone(),
            xmss_key.clone(),
            recovery_key.clone(),
        );
        if e.try_invoke_contract::<Bytes, soroban_sdk::Error>(
            &predicted,
            &soroban_sdk::Symbol::new(&e, "mldsa_key"),
            soroban_sdk::Vec::new(&e),
        )
        .is_ok()
        {
            return predicted;
        }
        let s = e.storage().instance();
        let wasm_hash: BytesN<32> = s.get(&DataKey::WasmHash).unwrap();
        let mldsa_verifier: Address = s.get(&DataKey::MldsaVerifier).unwrap();
        let xmss_verifier: Address = s.get(&DataKey::XmssVerifier).unwrap();
        let policy: Address = s.get(&DataKey::Policy).unwrap();
        let salt = Self::salt(e.clone(), mldsa_key.clone(), xmss_key.clone(), recovery_key.clone());
        e.deployer().with_current_contract(salt).deploy_contract(
            ContractExecutable::Wasm(wasm_hash),
            (
                mldsa_verifier,
                xmss_verifier,
                policy,
                mldsa_key,
                xmss_key,
                recovery_key,
            ),
        )
    }
}

#[cfg(test)]
mod test;

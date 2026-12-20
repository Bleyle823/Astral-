//! Hybrid smart account. `__check_auth` verifies ML-DSA and/or XMSS signatures
//! through the deployed verifier contracts, then asks the agility policy.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, Env, IntoVal, Symbol, Vec,
};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    MldsaVerifier,
    XmssVerifier,
    Policy,
    MldsaKey,
    XmssKey,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSig {
    pub mldsa_sig: Bytes,
    pub xmss_sig: Bytes,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    BadSig = 1,
}

#[contract]
pub struct AstralAccount;

#[contractimpl]
impl AstralAccount {
    pub fn __constructor(
        e: Env,
        mldsa_verifier: Address,
        xmss_verifier: Address,
        policy: Address,
        mldsa_key: Bytes,
        xmss_key: Bytes,
    ) {
        e.storage()
            .instance()
            .set(&DataKey::MldsaVerifier, &mldsa_verifier);
        e.storage()
            .instance()
            .set(&DataKey::XmssVerifier, &xmss_verifier);
        e.storage().instance().set(&DataKey::Policy, &policy);
        e.storage().instance().set(&DataKey::MldsaKey, &mldsa_key);
        e.storage().instance().set(&DataKey::XmssKey, &xmss_key);
    }

    pub fn mldsa_key(e: Env) -> Bytes {
        e.storage().instance().get(&DataKey::MldsaKey).unwrap()
    }

    pub fn xmss_key(e: Env) -> Bytes {
        e.storage().instance().get(&DataKey::XmssKey).unwrap()
    }
}

#[contractimpl]
impl CustomAccountInterface for AstralAccount {
    type Signature = AccountSig;
    type Error = Error;

    #[allow(non_snake_case)]
    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signature: AccountSig,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let hash: Bytes = signature_payload.to_bytes().into();
        let mut has_mldsa = false;
        let mut has_hash = false;

        if signature.mldsa_sig.len() > 0 {
            let verifier: Address = e.storage().instance().get(&DataKey::MldsaVerifier).unwrap();
            let key: Bytes = e.storage().instance().get(&DataKey::MldsaKey).unwrap();
            let ok: bool = e.invoke_contract(
                &verifier,
                &Symbol::new(&e, "verify"),
                soroban_sdk::vec![
                    &e,
                    hash.clone().into_val(&e),
                    key.into_val(&e),
                    signature.mldsa_sig.into_val(&e)
                ],
            );
            if !ok {
                return Err(Error::BadSig);
            }
            has_mldsa = true;
        }
        if signature.xmss_sig.len() > 0 {
            let verifier: Address = e.storage().instance().get(&DataKey::XmssVerifier).unwrap();
            let key: Bytes = e.storage().instance().get(&DataKey::XmssKey).unwrap();
            let ok: bool = e.invoke_contract(
                &verifier,
                &Symbol::new(&e, "verify"),
                soroban_sdk::vec![
                    &e,
                    hash.clone().into_val(&e),
                    key.into_val(&e),
                    signature.xmss_sig.into_val(&e)
                ],
            );
            if !ok {
                return Err(Error::BadSig);
            }
            has_hash = true;
        }

        let (amount, admin_change, fn_name) = inspect(&e, &auth_contexts);
        let policy: Address = e.storage().instance().get(&DataKey::Policy).unwrap();
        let _: () = e.invoke_contract(
            &policy,
            &Symbol::new(&e, "enforce"),
            soroban_sdk::vec![
                &e,
                e.current_contract_address().into_val(&e),
                has_mldsa.into_val(&e),
                has_hash.into_val(&e),
                amount.into_val(&e),
                admin_change.into_val(&e),
                fn_name.into_val(&e)
            ],
        );
        Ok(())
    }
}

fn inspect(e: &Env, contexts: &Vec<Context>) -> (i128, bool, Symbol) {
    let mut amount: i128 = 0;
    let mut admin = false;
    let mut name = Symbol::new(e, "call");
    for ctx in contexts.iter() {
        if let Context::Contract(c) = ctx {
            name = c.fn_name.clone();
            let fname = c.fn_name.clone();
            if fname == Symbol::new(e, "transfer") || fname == Symbol::new(e, "lock") {
                if let Some(arg) = c.args.get(2) {
                    if let Ok(v) = i128::try_from_val(e, &arg) {
                        amount = v;
                    }
                }
            }
            if fname == Symbol::new(e, "add_signer") || fname == Symbol::new(e, "upgrade") {
                admin = true;
            }
        }
    }
    (amount, admin, name)
}

use soroban_sdk::TryFromVal;

#[cfg(test)]
mod test;

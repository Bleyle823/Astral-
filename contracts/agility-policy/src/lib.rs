//! Scheme-aware policy. Reads the guardian and decides which authenticated
//! signers are enough for this call.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, Address, Env, Symbol,
};

const NORMAL: u32 = 0;
const MIGRATING: u32 = 2;
const ALERT: u32 = 3;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Guardian,
    Threshold,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NeedPq = 1,
    NeedHybrid = 2,
    NeedHash = 3,
    Alert = 4,
}

#[contract]
pub struct AgilityPolicy;

#[contractimpl]
impl AgilityPolicy {
    pub fn __constructor(e: Env, guardian: Address, spend_threshold: i128) {
        e.storage().instance().set(&DataKey::Guardian, &guardian);
        e.storage()
            .instance()
            .set(&DataKey::Threshold, &spend_threshold);
    }

    /// `has_mldsa` / `has_hash` report which families authenticated this call.
    /// `amount` is the token amount when the call is a transfer or escrow lock;
    /// pass 0 for non-spend calls. `admin_change` is true for signer/rule edits.
    pub fn enforce(
        e: Env,
        _account: Address,
        has_mldsa: bool,
        has_hash: bool,
        amount: i128,
        admin_change: bool,
        fn_name: Symbol,
    ) {
        if !has_mldsa && !has_hash {
            panic_with_error!(&e, Error::NeedPq);
        }
        let guardian: Address = e.storage().instance().get(&DataKey::Guardian).unwrap();
        let state: u32 = e.invoke_contract(
            &guardian,
            &Symbol::new(&e, "state"),
            soroban_sdk::vec![&e],
        );
        if state == ALERT {
            panic_with_error!(&e, Error::Alert);
        }
        if state == MIGRATING {
            if !has_hash {
                panic_with_error!(&e, Error::NeedHash);
            }
            return;
        }
        let _ = fn_name;
        let threshold: i128 = e.storage().instance().get(&DataKey::Threshold).unwrap();
        let needs_hybrid = admin_change || amount > threshold;
        if needs_hybrid && !(has_mldsa && has_hash) {
            panic_with_error!(&e, Error::NeedHybrid);
        }
        if !needs_hybrid && !has_mldsa && !has_hash {
            panic_with_error!(&e, Error::NeedPq);
        }
        let _ = NORMAL;
    }

    pub fn threshold(e: Env) -> i128 {
        e.storage().instance().get(&DataKey::Threshold).unwrap()
    }
}

#[cfg(test)]
mod test;

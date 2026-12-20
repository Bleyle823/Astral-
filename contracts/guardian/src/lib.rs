//! On-chain crypto-agility guardian. Four states, attested evidence, cooldown.
//! Migration requires a tier-4+ practical downgrade of the current scheme family
//! and at least two distinct attester addresses.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    Env, Symbol, Vec,
};

pub const NORMAL: u32 = 0;
pub const AGGREGATING: u32 = 1;
pub const MIGRATING: u32 = 2;
pub const ALERT: u32 = 3;

pub const FAMILY_LATTICE: u32 = 0;
pub const FAMILY_HASH: u32 = 1;

pub const DIR_LOWERS: u32 = 0;
pub const TIER_CIRG: u32 = 4;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Council,
    Cooldown,
    State,
    LastMig,
    Scheme,
    Attester(Address),
    Evidence,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub attester: Address,
    pub tier: u32,
    pub family: u32,
    pub direction: u32,
    pub practical: bool,
    pub simulated: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotAttester = 1,
    AlertHold = 2,
}

#[contract]
pub struct Guardian;

#[contractimpl]
impl Guardian {
    pub fn __constructor(e: Env, admin: Address, council: Address, cooldown_secs: u64) {
        e.storage().instance().set(&DataKey::Admin, &admin);
        e.storage().instance().set(&DataKey::Council, &council);
        e.storage().instance().set(&DataKey::Cooldown, &cooldown_secs);
        e.storage().instance().set(&DataKey::State, &NORMAL);
        e.storage().instance().set(&DataKey::LastMig, &0u64);
        e.storage().instance().set(&DataKey::Scheme, &FAMILY_LATTICE);
        e.storage()
            .instance()
            .set(&DataKey::Evidence, &Vec::<Evidence>::new(&e));
    }

    pub fn register_attester(e: Env, attester: Address, tier: u32) {
        let admin: Address = e.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        e.storage()
            .persistent()
            .set(&DataKey::Attester(attester), &tier);
    }

    pub fn attest(
        e: Env,
        attester: Address,
        family: u32,
        direction: u32,
        practical: bool,
        simulated: bool,
    ) {
        attester.require_auth();
        let tier: u32 = e
            .storage()
            .persistent()
            .get(&DataKey::Attester(attester.clone()))
            .unwrap_or_else(|| panic_with_error!(&e, Error::NotAttester));
        let mut ev: Vec<Evidence> = e.storage().instance().get(&DataKey::Evidence).unwrap();
        ev.push_back(Evidence {
            attester,
            tier,
            family,
            direction,
            practical,
            simulated,
        });
        e.storage().instance().set(&DataKey::Evidence, &ev);
        Self::evaluate(e);
    }

    pub fn evaluate(e: Env) -> u32 {
        let state: u32 = e.storage().instance().get(&DataKey::State).unwrap();
        if state == ALERT {
            return ALERT;
        }
        if migration_warranted(&e) {
            let now = e.ledger().timestamp();
            let last: u64 = e.storage().instance().get(&DataKey::LastMig).unwrap();
            let cd: u64 = e.storage().instance().get(&DataKey::Cooldown).unwrap();
            if now.saturating_sub(last) >= cd {
                e.storage().instance().set(&DataKey::State, &MIGRATING);
                e.storage().instance().set(&DataKey::LastMig, &now);
                e.storage().instance().set(&DataKey::Scheme, &FAMILY_HASH);
                e.events()
                    .publish((symbol_short!("migrate"),), (state, MIGRATING));
                return MIGRATING;
            }
        }
        state
    }

    pub fn alert(e: Env) {
        let admin: Address = e.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        e.storage().instance().set(&DataKey::State, &ALERT);
    }

    pub fn reset(e: Env) {
        let council: Address = e.storage().instance().get(&DataKey::Council).unwrap();
        council.require_auth();
        e.storage().instance().set(&DataKey::State, &NORMAL);
    }

    pub fn state(e: Env) -> u32 {
        e.storage().instance().get(&DataKey::State).unwrap_or(NORMAL)
    }

    pub fn scheme(e: Env) -> u32 {
        e.storage()
            .instance()
            .get(&DataKey::Scheme)
            .unwrap_or(FAMILY_LATTICE)
    }

    pub fn evidence(e: Env) -> Vec<Evidence> {
        e.storage()
            .instance()
            .get(&DataKey::Evidence)
            .unwrap_or(Vec::new(&e))
    }
}

fn migration_warranted(e: &Env) -> bool {
    let scheme: u32 = e
        .storage()
        .instance()
        .get(&DataKey::Scheme)
        .unwrap_or(FAMILY_LATTICE);
    let ev: Vec<Evidence> = e
        .storage()
        .instance()
        .get(&DataKey::Evidence)
        .unwrap_or(Vec::new(e));
    let mut top = false;
    let mut a: Option<Address> = None;
    let mut b: Option<Address> = None;
    for item in ev.iter() {
        if item.family != scheme || item.direction != DIR_LOWERS || !item.practical {
            continue;
        }
        if item.tier >= TIER_CIRG {
            top = true;
        }
        match &a {
            None => a = Some(item.attester.clone()),
            Some(first) if first != &item.attester && b.is_none() => {
                b = Some(item.attester.clone())
            }
            _ => {}
        }
    }
    top && a.is_some() && b.is_some()
}

#[allow(dead_code)]
fn _sym() -> Symbol {
    symbol_short!("g")
}

#[cfg(test)]
mod test;

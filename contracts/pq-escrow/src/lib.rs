//! Request-bound escrow. Parties are addresses that authorize with `require_auth`,
//! so a post-quantum smart account makes lock, release and refund post-quantum.
#![no_std]

use soroban_sdk::{
    contract, contracterror,     contractimpl, contracttype, panic_with_error, token, Address, BytesN, Env,
};

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayState {
    None = 0,
    Locked = 1,
    Released = 2,
    Refunded = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payment {
    pub agent: Address,
    pub merchant: Address,
    pub amount: i128,
    pub request_digest: BytesN<32>,
    pub max_price: i128,
    pub deadline: u64,
    pub state: PayState,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Token,
    MinBond,
    Nonce,
    Bond(Address),
    Pay(BytesN<32>),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    BadState = 1,
    InsufficientBond = 2,
    NotExpired = 3,
    NoFraud = 4,
    BadAmount = 5,
}

#[contract]
pub struct PqEscrow;

#[contractimpl]
impl PqEscrow {
    pub fn __constructor(e: Env, token: Address, min_bond: i128) {
        e.storage().instance().set(&DataKey::Token, &token);
        e.storage().instance().set(&DataKey::MinBond, &min_bond);
        e.storage().instance().set(&DataKey::Nonce, &0u64);
    }

    pub fn bond(e: Env, merchant: Address, amount: i128) {
        merchant.require_auth();
        if amount <= 0 {
            panic_with_error!(&e, Error::BadAmount);
        }
        let token = token_client(&e);
        token.transfer(&merchant, &e.current_contract_address(), &amount);
        let prev: i128 = e
            .storage()
            .persistent()
            .get(&DataKey::Bond(merchant.clone()))
            .unwrap_or(0);
        e.storage()
            .persistent()
            .set(&DataKey::Bond(merchant), &(prev + amount));
    }

    pub fn withdraw_bond(e: Env, merchant: Address, amount: i128) {
        merchant.require_auth();
        let prev: i128 = e
            .storage()
            .persistent()
            .get(&DataKey::Bond(merchant.clone()))
            .unwrap_or(0);
        if amount <= 0 || amount > prev {
            panic_with_error!(&e, Error::BadAmount);
        }
        e.storage()
            .persistent()
            .set(&DataKey::Bond(merchant.clone()), &(prev - amount));
        token_client(&e).transfer(&e.current_contract_address(), &merchant, &amount);
    }

    pub fn lock(
        e: Env,
        agent: Address,
        merchant: Address,
        amount: i128,
        request_digest: BytesN<32>,
        max_price: i128,
        deadline: u64,
    ) -> BytesN<32> {
        agent.require_auth();
        if amount <= 0 || amount > max_price {
            panic_with_error!(&e, Error::BadAmount);
        }
        let min_bond: i128 = e.storage().instance().get(&DataKey::MinBond).unwrap();
        let bond: i128 = e
            .storage()
            .persistent()
            .get(&DataKey::Bond(merchant.clone()))
            .unwrap_or(0);
        if bond < min_bond {
            panic_with_error!(&e, Error::InsufficientBond);
        }
        let nonce: u64 = e.storage().instance().get(&DataKey::Nonce).unwrap();
        e.storage().instance().set(&DataKey::Nonce, &(nonce + 1));
        let id = payment_id(&e, &agent, &merchant, &request_digest, nonce);
        token_client(&e).transfer(&agent, &e.current_contract_address(), &amount);
        e.storage().persistent().set(
            &DataKey::Pay(id.clone()),
            &Payment {
                agent,
                merchant,
                amount,
                request_digest,
                max_price,
                deadline,
                state: PayState::Locked,
            },
        );
        id
    }

    pub fn release(e: Env, id: BytesN<32>) {
        let mut p = load(&e, &id);
        if p.state != PayState::Locked {
            panic_with_error!(&e, Error::BadState);
        }
        p.agent.require_auth();
        p.state = PayState::Released;
        e.storage().persistent().set(&DataKey::Pay(id), &p);
        token_client(&e).transfer(&e.current_contract_address(), &p.merchant, &p.amount);
    }

    pub fn refund_expired(e: Env, id: BytesN<32>) {
        let mut p = load(&e, &id);
        if p.state != PayState::Locked {
            panic_with_error!(&e, Error::BadState);
        }
        if e.ledger().timestamp() <= p.deadline {
            panic_with_error!(&e, Error::NotExpired);
        }
        p.state = PayState::Refunded;
        e.storage().persistent().set(&DataKey::Pay(id), &p);
        token_client(&e).transfer(&e.current_contract_address(), &p.agent, &p.amount);
    }

    /// Merchant authorizes a charge report. If `charged` exceeds the locked
    /// `max_price`, the agent is refunded and the merchant bond is slashed.
    pub fn prove_overcharge(e: Env, id: BytesN<32>, charged: i128) {
        let mut p = load(&e, &id);
        if p.state != PayState::Locked {
            panic_with_error!(&e, Error::BadState);
        }
        p.merchant.require_auth();
        if charged <= p.max_price {
            panic_with_error!(&e, Error::NoFraud);
        }
        slash(&e, &id, &mut p);
    }

    pub fn prove_substitution(e: Env, id: BytesN<32>, served: BytesN<32>) {
        let mut p = load(&e, &id);
        if p.state != PayState::Locked {
            panic_with_error!(&e, Error::BadState);
        }
        p.merchant.require_auth();
        if served == p.request_digest {
            panic_with_error!(&e, Error::NoFraud);
        }
        slash(&e, &id, &mut p);
    }

    pub fn payment(e: Env, id: BytesN<32>) -> Payment {
        load(&e, &id)
    }

    pub fn bond_of(e: Env, merchant: Address) -> i128 {
        e.storage()
            .persistent()
            .get(&DataKey::Bond(merchant))
            .unwrap_or(0)
    }
}

fn token_client(e: &Env) -> token::Client<'_> {
    let token: Address = e.storage().instance().get(&DataKey::Token).unwrap();
    token::Client::new(e, &token)
}

fn load(e: &Env, id: &BytesN<32>) -> Payment {
    e.storage()
        .persistent()
        .get(&DataKey::Pay(id.clone()))
        .unwrap_or_else(|| panic_with_error!(e, Error::BadState))
}

fn payment_id(
    e: &Env,
    agent: &Address,
    merchant: &Address,
    digest: &BytesN<32>,
    nonce: u64,
) -> BytesN<32> {
    let mut buf = soroban_sdk::Bytes::new(e);
    buf.extend_from_slice(&nonce.to_be_bytes());
    buf.append(&digest.clone().into());
    let _ = (agent, merchant);
    e.crypto().sha256(&buf).to_bytes()
}

fn slash(e: &Env, id: &BytesN<32>, p: &mut Payment) {
    p.state = PayState::Refunded;
    let bond: i128 = e
        .storage()
        .persistent()
        .get(&DataKey::Bond(p.merchant.clone()))
        .unwrap_or(0);
    e.storage()
        .persistent()
        .set(&DataKey::Bond(p.merchant.clone()), &0i128);
    e.storage().persistent().set(&DataKey::Pay(id.clone()), p);
    let token = token_client(e);
    token.transfer(&e.current_contract_address(), &p.agent, &(p.amount + bond));
}

#[cfg(test)]
mod test;

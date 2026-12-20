//! Hybrid smart account. `__check_auth` verifies ML-DSA and/or XMSS signatures
//! through the deployed verifier contracts, then asks the agility policy.
//!
//! The account, not the XMSS verifier, records which XMSS leaves were used, so a
//! signature seen in public cannot be used by anyone else to burn a leaf.
//!
//! Besides the owner keys the account holds:
//! - an offline XMSS recovery key that can only call `rotate`;
//! - agent sessions: short-lived ML-DSA keys limited to the session token and
//!   escrow, capped on-chain, and frozen whenever the guardian is not NORMAL.
#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, BytesN, Env, IntoVal, Symbol, Vec,
};

const TTL_THRESHOLD: u32 = 100_000;
const TTL_EXTEND: u32 = 500_000;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    MldsaVerifier,
    XmssVerifier,
    Policy,
    MldsaKey,
    XmssKey,
    RecoveryKey,
    /// 128 used-leaf bits of the owner XMSS key.
    Used(BytesN<32>, u32),
    NextSession,
    Session(u32),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSig {
    pub mldsa_sig: Bytes,
    pub xmss_sig: Bytes,
    /// 0 signs as the owner (or the recovery key); otherwise the session id.
    pub session: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub key_data: Bytes,
    pub token: Address,
    pub escrow: Address,
    pub cap: i128,
    pub spent: i128,
    pub expires_ledger: u32,
    pub revoked: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    BadSig = 1,
    LeafReused = 2,
    NoSession = 3,
    SessionExpired = 4,
    SessionRevoked = 5,
    SessionScope = 6,
    SessionCap = 7,
    RecoveryScope = 8,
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
        recovery_key: Bytes,
    ) {
        let s = e.storage().instance();
        s.set(&DataKey::MldsaVerifier, &mldsa_verifier);
        s.set(&DataKey::XmssVerifier, &xmss_verifier);
        s.set(&DataKey::Policy, &policy);
        s.set(&DataKey::MldsaKey, &mldsa_key);
        s.set(&DataKey::XmssKey, &xmss_key);
        s.set(&DataKey::RecoveryKey, &recovery_key);
        s.set(&DataKey::NextSession, &1u32);
    }

    pub fn mldsa_key(e: Env) -> Bytes {
        e.storage().instance().get(&DataKey::MldsaKey).unwrap()
    }

    pub fn xmss_key(e: Env) -> Bytes {
        e.storage().instance().get(&DataKey::XmssKey).unwrap()
    }

    pub fn recovery_key(e: Env) -> Bytes {
        e.storage().instance().get(&DataKey::RecoveryKey).unwrap()
    }

    /// Used-leaf bitmaps of the owner XMSS key, `count` words of 128 leaves
    /// starting at word `from`. The client picks a free leaf from these.
    pub fn xmss_used_words(e: Env, from: u32, count: u32) -> Vec<u128> {
        let mut out = Vec::new(&e);
        let mut i = 0;
        while i < count {
            let (id, _) = used_key(&e, false, 0);
            out.push_back(
                e.storage()
                    .persistent()
                    .get(&DataKey::Used(id, from + i))
                    .unwrap_or(0),
            );
            i += 1;
        }
        out
    }

    pub fn session(e: Env, id: u32) -> Option<Session> {
        e.storage().persistent().get(&DataKey::Session(id))
    }

    pub fn next_session(e: Env) -> u32 {
        e.storage()
            .instance()
            .get(&DataKey::NextSession)
            .unwrap_or(1)
    }

    /// Admin call: `__check_auth` requires a hybrid signature (hash under MIGRATING).
    pub fn add_session(
        e: Env,
        key_data: Bytes,
        token: Address,
        escrow: Address,
        cap: i128,
        expires_ledger: u32,
    ) -> u32 {
        e.current_contract_address().require_auth();
        let id = Self::next_session(e.clone());
        e.storage().instance().set(&DataKey::NextSession, &(id + 1));
        e.storage().persistent().set(
            &DataKey::Session(id),
            &Session {
                key_data,
                token,
                escrow,
                cap,
                spent: 0,
                expires_ledger,
                revoked: false,
            },
        );
        e.storage()
            .persistent()
            .extend_ttl(&DataKey::Session(id), TTL_THRESHOLD, TTL_EXTEND);
        id
    }

    /// Kill switch: `__check_auth` accepts the owner's ML-DSA key alone, in any
    /// guardian state.
    pub fn revoke_session(e: Env, id: u32) {
        e.current_contract_address().require_auth();
        let mut s: Session = e
            .storage()
            .persistent()
            .get(&DataKey::Session(id))
            .unwrap_or_else(|| panic_with_error_no_session(&e));
        s.revoked = true;
        e.storage().persistent().set(&DataKey::Session(id), &s);
    }

    /// Admin call. Replaces the owner keys and clears the used-leaf bitmap.
    /// Also the recovery path: the recovery key may authorize only this call.
    pub fn rotate(e: Env, mldsa_key: Bytes, xmss_key: Bytes) {
        e.current_contract_address().require_auth();
        let s = e.storage().instance();
        s.set(&DataKey::MldsaKey, &mldsa_key);
        s.set(&DataKey::XmssKey, &xmss_key);
        // Words of the old key are orphaned; the new key starts from word 0 again.
    }
}

/// Used-leaf words are namespaced by the owner XMSS key, so a rotated key
/// starts with a fresh bitmap and old words are simply orphaned.
fn used_key(e: &Env, recovery: bool, leaf: u32) -> (BytesN<32>, u32) {
    let key: Bytes = e
        .storage()
        .instance()
        .get(if recovery {
            &DataKey::RecoveryKey
        } else {
            &DataKey::XmssKey
        })
        .unwrap();
    (e.crypto().sha256(&key).to_bytes(), leaf >> 7)
}

fn panic_with_error_no_session(e: &Env) -> Session {
    soroban_sdk::panic_with_error!(e, Error::NoSession)
}

fn leaf_of(sig: &Bytes) -> Option<u32> {
    if sig.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([
        sig.get(0)?,
        sig.get(1)?,
        sig.get(2)?,
        sig.get(3)?,
    ]))
}

fn used(e: &Env, recovery: bool, leaf: u32) -> bool {
    let (id, word_idx) = used_key(e, recovery, leaf);
    let key = DataKey::Used(id, word_idx);
    let word: u128 = e.storage().persistent().get(&key).unwrap_or(0);
    word & (1u128 << (leaf & 127)) != 0
}

fn mark_used(e: &Env, recovery: bool, leaf: u32) {
    let (id, word_idx) = used_key(e, recovery, leaf);
    let key = DataKey::Used(id, word_idx);
    let word: u128 = e.storage().persistent().get(&key).unwrap_or(0);
    e.storage()
        .persistent()
        .set(&key, &(word | (1u128 << (leaf & 127))));
    e.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND);
}

fn verify_mldsa(e: &Env, hash: &Bytes, key: Bytes, sig: &Bytes) -> bool {
    let verifier: Address = e.storage().instance().get(&DataKey::MldsaVerifier).unwrap();
    e.invoke_contract(
        &verifier,
        &Symbol::new(e, "verify"),
        soroban_sdk::vec![
            e,
            hash.clone().into_val(e),
            key.into_val(e),
            sig.clone().into_val(e)
        ],
    )
}

fn verify_xmss(e: &Env, hash: &Bytes, key: Bytes, sig: &Bytes) -> bool {
    let verifier: Address = e.storage().instance().get(&DataKey::XmssVerifier).unwrap();
    e.invoke_contract(
        &verifier,
        &Symbol::new(e, "verify"),
        soroban_sdk::vec![
            e,
            hash.clone().into_val(e),
            key.into_val(e),
            sig.clone().into_val(e)
        ],
    )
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
        e.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND);
        let hash: Bytes = signature_payload.to_bytes().into();

        if signature.session != 0 {
            return check_session(&e, &hash, &signature, &auth_contexts);
        }

        let mut has_mldsa = false;
        let mut has_hash = false;
        let mut recovery = false;
        let mut leaf = 0u32;

        if signature.mldsa_sig.len() > 0 {
            let key: Bytes = e.storage().instance().get(&DataKey::MldsaKey).unwrap();
            if !verify_mldsa(&e, &hash, key, &signature.mldsa_sig) {
                return Err(Error::BadSig);
            }
            has_mldsa = true;
        }
        if signature.xmss_sig.len() > 0 {
            leaf = leaf_of(&signature.xmss_sig).ok_or(Error::BadSig)?;
            let owner: Bytes = e.storage().instance().get(&DataKey::XmssKey).unwrap();
            let rec: Bytes = e.storage().instance().get(&DataKey::RecoveryKey).unwrap();
            if verify_xmss(&e, &hash, owner, &signature.xmss_sig) {
                if used(&e, false, leaf) {
                    return Err(Error::LeafReused);
                }
            } else if rec.len() > 0 && verify_xmss(&e, &hash, rec, &signature.xmss_sig) {
                if used(&e, true, leaf) {
                    return Err(Error::LeafReused);
                }
                recovery = true;
            } else {
                return Err(Error::BadSig);
            }
            has_hash = true;
        }

        let info = inspect(&e, &auth_contexts);

        if recovery {
            // The recovery key can do exactly one thing: rotate the owner keys.
            if has_mldsa || !info.only_rotate {
                return Err(Error::RecoveryScope);
            }
            mark_used(&e, true, leaf);
            return Ok(());
        }

        let policy: Address = e.storage().instance().get(&DataKey::Policy).unwrap();
        if info.only_revoke {
            // Kill switch: the owner's ML-DSA key alone, in any guardian state.
            if !has_mldsa {
                return Err(Error::BadSig);
            }
        } else {
            let _: () = e.invoke_contract(
                &policy,
                &Symbol::new(&e, "enforce"),
                soroban_sdk::vec![
                    &e,
                    e.current_contract_address().into_val(&e),
                    has_mldsa.into_val(&e),
                    has_hash.into_val(&e),
                    info.amount.into_val(&e),
                    info.admin.into_val(&e),
                    info.name.into_val(&e)
                ],
            );
        }
        if has_hash {
            mark_used(&e, false, leaf);
        }
        Ok(())
    }
}

struct Info {
    amount: i128,
    admin: bool,
    name: Symbol,
    only_revoke: bool,
    only_rotate: bool,
}

/// Sums `transfer` and `lock` amounts over every context. A call counts as
/// admin only when it targets this account itself.
fn inspect(e: &Env, contexts: &Vec<Context>) -> Info {
    let me = e.current_contract_address();
    let mut info = Info {
        amount: 0,
        admin: false,
        name: Symbol::new(e, "call"),
        only_revoke: contexts.len() > 0,
        only_rotate: contexts.len() > 0,
    };
    for ctx in contexts.iter() {
        let Context::Contract(c) = ctx else {
            info.only_revoke = false;
            info.only_rotate = false;
            continue;
        };
        info.name = c.fn_name.clone();
        let fname = c.fn_name.clone();
        if fname == Symbol::new(e, "transfer") || fname == Symbol::new(e, "lock") {
            if let Some(arg) = c.args.get(2) {
                if let Ok(v) = i128::try_from_val(e, &arg) {
                    info.amount = info.amount.saturating_add(v);
                }
            }
        }
        let own = c.contract == me;
        if own
            && (fname == Symbol::new(e, "rotate")
                || fname == Symbol::new(e, "add_session")
                || fname == Symbol::new(e, "upgrade"))
        {
            info.admin = true;
        }
        if !(own && fname == Symbol::new(e, "revoke_session")) {
            info.only_revoke = false;
        }
        if !(own && fname == Symbol::new(e, "rotate")) {
            info.only_rotate = false;
        }
    }
    info
}

fn check_session(
    e: &Env,
    hash: &Bytes,
    signature: &AccountSig,
    contexts: &Vec<Context>,
) -> Result<(), Error> {
    let id = signature.session;
    let mut s: Session = e
        .storage()
        .persistent()
        .get(&DataKey::Session(id))
        .ok_or(Error::NoSession)?;
    if s.revoked {
        return Err(Error::SessionRevoked);
    }
    if e.ledger().sequence() > s.expires_ledger {
        return Err(Error::SessionExpired);
    }
    if signature.mldsa_sig.len() == 0 || signature.xmss_sig.len() > 0 {
        return Err(Error::BadSig);
    }
    if !verify_mldsa(e, hash, s.key_data.clone(), &signature.mldsa_sig) {
        return Err(Error::BadSig);
    }
    if contexts.len() == 0 {
        return Err(Error::SessionScope);
    }
    let mut amount: i128 = 0;
    for ctx in contexts.iter() {
        let Context::Contract(c) = ctx else {
            return Err(Error::SessionScope);
        };
        let f = c.fn_name.clone();
        let transfer = c.contract == s.token && f == Symbol::new(e, "transfer");
        let lock = c.contract == s.escrow && f == Symbol::new(e, "lock");
        let release = c.contract == s.escrow && f == Symbol::new(e, "release");
        if !(transfer || lock || release) {
            return Err(Error::SessionScope);
        }
        if transfer || lock {
            let v = c
                .args
                .get(2)
                .and_then(|a| i128::try_from_val(e, &a).ok())
                .ok_or(Error::SessionScope)?;
            amount = amount.saturating_add(v);
        }
    }
    if s.spent.saturating_add(amount) > s.cap {
        return Err(Error::SessionCap);
    }
    let policy: Address = e.storage().instance().get(&DataKey::Policy).unwrap();
    let _: () = e.invoke_contract(
        &policy,
        &Symbol::new(e, "enforce_session"),
        soroban_sdk::vec![
            e,
            e.current_contract_address().into_val(e),
            amount.into_val(e)
        ],
    );
    s.spent += amount;
    e.storage().persistent().set(&DataKey::Session(id), &s);
    e.storage()
        .persistent()
        .extend_ttl(&DataKey::Session(id), TTL_THRESHOLD, TTL_EXTEND);
    Ok(())
}

use soroban_sdk::TryFromVal;

#[cfg(test)]
mod test;

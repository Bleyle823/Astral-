#![cfg(test)]
extern crate std;

use super::*;
use guardian::Guardian;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{symbol_short, Address, Env};

fn setup(threshold: i128) -> (Env, AgilityPolicyClient<'static>, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let council = Address::generate(&env);
    let gid = env.register(Guardian, (admin, council, 0u64));
    let pid = env.register(AgilityPolicy, (gid, threshold));
    let account = Address::generate(&env);
    let client = AgilityPolicyClient::new(&env, &pid);
    (env, client, account)
}

#[test]
fn small_spend_allows_mldsa() {
    let (_env, policy, account) = setup(100);
    policy.enforce(
        &account,
        &true,
        &false,
        &50i128,
        &false,
        &symbol_short!("transfer"),
    );
}

#[test]
#[should_panic]
fn large_spend_rejects_mldsa_alone() {
    let (_env, policy, account) = setup(100);
    policy.enforce(
        &account,
        &true,
        &false,
        &500i128,
        &false,
        &symbol_short!("transfer"),
    );
}

#[test]
fn large_spend_allows_hybrid() {
    let (_env, policy, account) = setup(100);
    policy.enforce(
        &account,
        &true,
        &true,
        &500i128,
        &false,
        &symbol_short!("transfer"),
    );
}

#[test]
fn session_allowed_while_normal() {
    let (_env, policy, account) = setup(100);
    policy.enforce_session(&account, &50i128);
}

#[test]
#[should_panic]
fn session_frozen_when_not_normal() {
    let (env, policy, account) = setup(100);
    let guardian: Address = env
        .as_contract(&policy.address, || {
            env.storage().instance().get(&DataKey::Guardian).unwrap()
        });
    guardian::GuardianClient::new(&env, &guardian).alert();
    policy.enforce_session(&account, &1i128);
}

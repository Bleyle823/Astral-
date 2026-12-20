#![cfg(test)]
extern crate std;

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{Address, Env};

fn setup() -> (Env, GuardianClient<'static>, Address, Address, Address) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 1_000);
    let admin = Address::generate(&env);
    let council = Address::generate(&env);
    let id = env.register(Guardian, (admin.clone(), council.clone(), 10u64));
    let client = GuardianClient::new(&env, &id);
    let a1 = Address::generate(&env);
    let a2 = Address::generate(&env);
    client.register_attester(&a1, &4);
    client.register_attester(&a2, &5);
    (env, client, a1, a2, council)
}

#[test]
fn two_cirg_attesters_migrate() {
    let (_env, client, a1, a2, _) = setup();
    client.attest(&a1, &FAMILY_LATTICE, &DIR_LOWERS, &true, &true);
    assert_eq!(client.state(), NORMAL);
    client.attest(&a2, &FAMILY_LATTICE, &DIR_LOWERS, &true, &true);
    assert_eq!(client.state(), MIGRATING);
    assert_eq!(client.scheme(), FAMILY_HASH);
}

#[test]
fn one_attester_cannot_migrate() {
    let (_env, client, a1, _, _) = setup();
    client.attest(&a1, &FAMILY_LATTICE, &DIR_LOWERS, &true, &true);
    client.attest(&a1, &FAMILY_LATTICE, &DIR_LOWERS, &true, &true);
    assert_eq!(client.state(), NORMAL);
}

#[test]
fn galactic_does_not_migrate() {
    let (_env, client, a1, a2, _) = setup();
    client.attest(&a1, &FAMILY_LATTICE, &DIR_LOWERS, &false, &false);
    client.attest(&a2, &FAMILY_LATTICE, &DIR_LOWERS, &false, &false);
    assert_eq!(client.state(), NORMAL);
}

#[test]
fn alert_needs_council_reset() {
    let (_env, client, _, _, _) = setup();
    client.alert();
    assert_eq!(client.state(), ALERT);
    client.reset();
    assert_eq!(client.state(), NORMAL);
}

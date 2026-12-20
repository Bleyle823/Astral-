#![cfg(test)]
extern crate std;

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{token, Address, BytesN, Env};

fn token_setup(env: &Env, admin: &Address) -> (Address, token::StellarAssetClient<'static>, token::Client<'static>) {
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let addr = sac.address();
    (
        addr.clone(),
        token::StellarAssetClient::new(env, &addr),
        token::Client::new(env, &addr),
    )
}

#[test]
fn lock_release_and_overcharge() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 100);
    let admin = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let (token, admin_client, client) = token_setup(&env, &admin);
    admin_client.mint(&agent, &1_000);
    admin_client.mint(&merchant, &500);

    let eid = env.register(PqEscrow, (token, 100i128));
    let escrow = PqEscrowClient::new(&env, &eid);
    escrow.bond(&merchant, &100);
    let digest = BytesN::from_array(&env, &[1u8; 32]);
    let id = escrow.lock(&agent, &merchant, &50, &digest, &50, &200);
    escrow.release(&id);
    assert_eq!(client.balance(&merchant), 450);

    admin_client.mint(&agent, &50);
    escrow.bond(&merchant, &100);
    let id2 = escrow.lock(&agent, &merchant, &50, &digest, &50, &200);
    escrow.prove_overcharge(&id2, &80);
    assert_eq!(escrow.payment(&id2).state, PayState::Refunded);
}

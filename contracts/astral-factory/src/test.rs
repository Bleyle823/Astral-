#![cfg(test)]
extern crate std;

use super::*;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Bytes, Env};

#[test]
fn salt_and_address_are_bound_to_the_keys() {
    let env = Env::default();
    let factory = env.register(
        AstralFactory,
        (
            BytesN::from_array(&env, &[0u8; 32]),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
        ),
    );
    let client = AstralFactoryClient::new(&env, &factory);
    let a = Bytes::from_slice(&env, &[1u8; 32]);
    let b = Bytes::from_slice(&env, &[2u8; 65]);
    let c = Bytes::from_slice(&env, &[3u8; 65]);
    assert_eq!(client.salt(&a, &b, &c), client.salt(&a, &b, &c));
    let other = Bytes::from_slice(&env, &[9u8; 65]);
    assert_ne!(client.salt(&a, &b, &c), client.salt(&a, &other, &c));
    assert_eq!(client.predict(&a, &b, &c), client.predict(&a, &b, &c));
    assert_ne!(client.predict(&a, &b, &c), client.predict(&a, &other, &c));
}

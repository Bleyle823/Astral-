#![cfg(test)]
extern crate std;

use super::*;
use ml_dsa::{Generate, Keypair, MlDsa65, Signer};
use soroban_sdk::{Bytes, BytesN, Env};

fn cpu(env: &Env) -> u64 {
    env.cost_estimate().budget().cpu_instruction_cost()
}

#[test]
fn measure_sha256_and_mldsa() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let id = env.register(Spike, ());
    let client = SpikeClient::new(&env, &id);

    env.cost_estimate().budget().reset_unlimited();
    let _ = client.hash_n(&1);
    let one = cpu(&env);

    env.cost_estimate().budget().reset_unlimited();
    let _ = client.hash_n(&100);
    let hundred = cpu(&env);
    let per = (hundred.saturating_sub(one)) / 99;

    // Worst-case XMSS verify: 67 chains * 15 steps + leaf + 10 nodes ≈ 1016 hashes.
    let xmss_worst = per * 1016;
    // SLH-DSA-SHA2-128s verify is on the order of 4_000–8_000 SHA-256 calls.
    let slh_lo = per * 4000;
    let slh_hi = per * 8000;

    std::println!("sha256_1={one}");
    std::println!("sha256_100={hundred}");
    std::println!("sha256_per≈{per}");
    std::println!("xmss_worst_est={xmss_worst}");
    std::println!("slh_est_lo={slh_lo} slh_est_hi={slh_hi}");
    std::println!("tx_cpu_limit=100000000");

    // ML-DSA-65 host verify
    let kp = ml_dsa::SigningKey::<MlDsa65>::generate();
    let msg = [7u8; 32];
    let sig = kp.sign(&msg);
    let pk_bytes = kp.verifying_key().encode();
    let sig_bytes = sig.encode();

    let pk_slice: &[u8] = pk_bytes.as_ref();
    let sig_slice: &[u8] = sig_bytes.as_ref();
    let pk = BytesN::<1952>::from_array(&env, pk_slice.try_into().unwrap());
    let signature = BytesN::<3309>::from_array(&env, sig_slice.try_into().unwrap());
    let message = Bytes::from_slice(&env, &msg);
    let context = Bytes::new(&env);

    env.cost_estimate().budget().reset_unlimited();
    client.mldsa65(&pk, &message, &signature, &context);
    std::println!("mldsa65_cpu={}", cpu(&env));

    assert!(xmss_worst < 100_000_000, "XMSS must fit the tx budget");
}

# AGENTS.md

Astral is a Stellar Protocol 30 project. Use the Stellar docs MCP and Stellar raven MCP when changing contracts, auth, deploy scripts, or the dashboard.

## Build

- Contracts: `soroban-sdk` 30, target `wasm32v1-none`, `stellar contract build`.
- On this Windows GNU host, native tests need `crate-type = ["lib"]`. Restore `["lib", "cdylib"]` before `stellar contract build`.
- `CARGO_TARGET_DIR=D:\astral-build\cargo-target` keeps artifacts off a small C: drive.
- Live testnet `tx_max_instructions` is 400,000,000. The SDK test host default of 100,000,000 is lower than the network.

## Auth

- C-accounts sign auth entries, not envelopes.
- First simulation records auth and does not run `__check_auth`. Re-simulate in enforcing mode after signing.
- Astral `__check_auth` expects `AccountSig { mldsa_sig, xmss_sig }`.
- ML-DSA default context is `astral/v1`.
- Dashboard reads use `rpc.Server.queryContract` and `getEvents`. `getEvents` needs a `startLedger` inside the RPC retention window.

## Honesty

- Do not claim an audit.
- Label guardian demo evidence SIMULATED.
- Fee payers stay Ed25519.
- x402 uses ML-DSA; hybrid headers exceeded HTTP 431.
- SLH-DSA is a stretch verifier, not the default account signer.

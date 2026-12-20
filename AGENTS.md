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
- Astral `__check_auth` expects `AccountSig { mldsa_sig, xmss_sig, session }`. Session `0` is the owner.
- ML-DSA default context is `astral/v1`.
- The browser wallet relays through `/api/relay`. The Channels API key stays on the server.
- Dashboard reads use `rpc.Server.queryContract` and `getEvents`. `getEvents` needs a `startLedger` inside the RPC retention window.
- SDK 17 envelopes use `tx.toEnvelope().v1.tx.operations[0].body.invokeHostFunctionOp.hostFunction`.

## Honesty

- Do not claim an audit.
- Label guardian demo evidence SIMULATED.
- The fee payer is OpenZeppelin Channels. The user holds no Ed25519 key. Envelope signatures remain Ed25519.
- XMSS is stateful and not RFC 8391.
- Label the LOCAL SEED fallback when WebAuthn PRF is unavailable.
- x402 uses ML-DSA; hybrid headers exceeded HTTP 431.
- SLH-DSA is a stretch verifier, not the default account signer.
- OpenZeppelin contributions stay local until the repository owner signs and submits them.

# Submission notes

Hackathon: Stellar Hacks: Full Orbit. Deadline 29 Dec 2026, 20:00 UTC.

## What works

See README How to run and Live testnet. `npm run demo` reuses `deployments/testnet.json`.

Working path on testnet:

- ML-DSA and hybrid SAC transfers from the C-account
- Escrow bond, lock, release
- x402 payment with ML-DSA
- Guardian migration to MIGRATING after two SIMULATED CIRG attestations
- After migration, ML-DSA-only auth fails and hybrid auth succeeds
- SLH-DSA verifier deployed and measured
- Dashboard reads live guardian state

## Honesty

- Unaudited
- Envelope/fee-payer signatures are Ed25519
- Demo guardian evidence is SIMULATED
- XMSS is stateful
- Custom astral-account, not the OpenZeppelin accounts package
- Hybrid x402 returned HTTP 431; x402 demo uses ML-DSA
- SLH-DSA standalone verify fits in 400M CPU but is not on the default account path
- Dropped 0xGeez pieces: leanVM, HCS, Bonzo
- Lineage: 0xGeez on Hedera; this Stellar code was written in this repo during the hackathon window
- Windows GNU native `cargo test` needs `crate-type = ["lib"]`
- TLC model check was not run in this environment; `spec/Guardian.tla` is included
- DoraHacks form submission is still due before 29 Dec 2026, 20:00 UTC

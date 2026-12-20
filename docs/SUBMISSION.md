# Submission notes

Hackathon: Stellar Hacks: Full Orbit. Deadline 29 Dec 2026, 20:00 UTC.

## What works

See README How to run and Live testnet. `npm run demo` reuses `deployments/testnet.json`. `npm run session-demo --workspace=agent` exercises capped agent keys.

Working path on testnet:
- ML-DSA and hybrid SAC transfers from the v2 C-account
- Hybrid transfer submitted through OpenZeppelin Channels (`deployments/relay-fee.json`)
- Agent session x402 in USDC, escrow lock/release, over-cap reject, guardian freeze, revoke, rotate
- Escrow bond, lock, release
- Guardian migration to MIGRATING after two SIMULATED CIRG attestations
- After migration, ML-DSA-only auth fails and hybrid auth succeeds
- SLH-DSA verifier deployed and measured
- Dashboard reads live guardian state and can create a passkey wallet

## Honesty

- Unaudited
- The fee payer is OpenZeppelin Channels. Envelope signatures are Ed25519. The user holds no Ed25519 key
- Demo guardian evidence is SIMULATED
- XMSS is stateful and not RFC 8391
- Custom astral-account, not the OpenZeppelin accounts package
- Hybrid x402 returned HTTP 431; x402 demo uses ML-DSA
- SLH-DSA standalone verify fits in 400M CPU but is not on the default account path
- LOCAL SEED is a labelled fallback if WebAuthn PRF is unavailable
- Dropped 0xGeez pieces: leanVM, HCS, Bonzo
- Lineage: 0xGeez on Hedera; this Stellar code was written in this repo during the hackathon window
- Windows GNU native `cargo test` needs `crate-type = ["lib"]`
- TLC model check of `spec/Guardian.tla` completed with no error (26 distinct states)
- OpenZeppelin drafts live in `docs/upstream/` and are not submitted
- DoraHacks form submission is still due before 29 Dec 2026, 20:00 UTC
- Demo video is still due

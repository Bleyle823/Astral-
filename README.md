# Astral

Hybrid post-quantum authorization for Stellar contract accounts. ML-DSA is the primary signer (Protocol 30 / CAP-87 host verify). XMSS/WOTS+ over SHA-256 is the hash-based fallback. An on-chain guardian can migrate accounts from the lattice family to the hash-based family.

This is the Stellar counterpart of 0xGeez (Hedera). All code in this repository was written here during the Stellar Hacks: Full Orbit window.

## Architecture

```mermaid
flowchart LR
  signer[pq-signer]
  account[astral-account]
  mldsa[mldsa-verifier]
  xmss[xmss-verifier]
  policy[agility-policy]
  guardian[guardian]
  escrow[pq-escrow]
  slh[slh-dsa-verifier]
  dashboard[dashboard]
  signer -->|auth-entry signature| account
  account --> mldsa
  account --> xmss
  account --> policy
  policy --> guardian
  account --> escrow
  slh -.->|stretch verifier| account
  dashboard -->|queryContract and getEvents| guardian
  dashboard --> account
```

The fee payer signs the Stellar envelope with Ed25519. The C-account authorizes the inner invocation through `__check_auth`. Verifiers follow OpenZeppelin's `VerifierClientInterface`. SLH-DSA-SHA2-128s is deployed and measured; it is not on the default account path.

## Auth flow

```mermaid
flowchart TD
  record[Recording simulation]
  sign[Sign auth entry with ML-DSA or hybrid]
  enforce[Enforcing simulation]
  envelope[Fee-payer envelope]
  submit[Submit to testnet]
  record --> sign
  sign --> enforce
  enforce --> envelope
  envelope --> submit
```

The first simulation of a C-account invocation records auth and does not run `__check_auth`. Submit only after an enforcing simulation succeeds. Astral `__check_auth` expects `AccountSig { mldsa_sig, xmss_sig }`.

## Guardian states

```mermaid
stateDiagram-v2
  [*] --> NORMAL
  NORMAL --> AGGREGATING: first CIRG attestation
  AGGREGATING --> MIGRATING: second distinct CIRG attestation
  NORMAL --> ALERT: council or threshold alert
  AGGREGATING --> ALERT: council or threshold alert
  MIGRATING --> ALERT: council or threshold alert
  ALERT --> NORMAL: council reset
```

In NORMAL, ML-DSA alone is allowed at or under 1 XLM; larger spends need hybrid. In MIGRATING, a hash-based signature is required. Demo evidence is **SIMULATED** and labelled as such.

## Honesty

- Unaudited.
- Transaction envelopes and fee payers remain Ed25519. Only the contract account's `__check_auth` is post-quantum.
- Guardian evidence in the demo is **SIMULATED** and labelled as such.
- XMSS is stateful. Reusing a leaf is rejected on-chain; the client keystore reserves leaves with a write-ahead log.
- The live account is a custom `astral-account` contract, not the OpenZeppelin `stellar-accounts` package. The verifiers follow OpenZeppelin's `VerifierClientInterface`.
- Dropped from 0xGeez: leanVM/STARK aggregation (no STARK verifier on Soroban; ML-DSA is natively cheap), Hedera Consensus Service logging, and the Bonzo treasury.
- First simulation of a C-account invocation does not run `__check_auth`. Submit only after an enforcing simulation.
- x402 from this account uses ML-DSA. A hybrid ML-DSA+XMSS payment header returned HTTP 431 (too large). Hybrid stays on the SAC and escrow path.
- SLH-DSA-SHA2-128s is deployed as a stretch verifier. A standalone testnet verify used 302,530,056 CPU against a 400,000,000 instruction limit, so it is not on the default account path.
- After `npm run demo`, the live guardian is in **MIGRATING**. Re-running the demo resets it to NORMAL first.

## Live testnet

Network: Stellar testnet, Protocol 30. IDs are also in `deployments/testnet.json`.

Fee payer (Ed25519): [`GCDUOCV2J2M5VWYY54KZX4ASHTFCWG3KSNFYOAYNV6OHL26A5UVMGLEM`](https://stellar.expert/explorer/testnet/account/GCDUOCV2J2M5VWYY54KZX4ASHTFCWG3KSNFYOAYNV6OHL26A5UVMGLEM)

Native XLM SAC: [`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC)

| Contract | ID |
| --- | --- |
| ML-DSA verifier | [`CCV4AF2QQ2T3PB3EJVT7H3Z2GYZO3B3W5VRKRPMEWCT5PDCAVH4MOMKQ`](https://stellar.expert/explorer/testnet/contract/CCV4AF2QQ2T3PB3EJVT7H3Z2GYZO3B3W5VRKRPMEWCT5PDCAVH4MOMKQ) |
| XMSS verifier | [`CDOHSNIWKWNYYUUVKJCYES5FZ4LN4Z7XTVP7UMGXT3O6X7TUOKCOM3CL`](https://stellar.expert/explorer/testnet/contract/CDOHSNIWKWNYYUUVKJCYES5FZ4LN4Z7XTVP7UMGXT3O6X7TUOKCOM3CL) |
| Guardian | [`CBNADQZB2OFVRGRZZMXMOG3X7NJDGYJAWNZCCPHBTBASZGITSXR5LVOV`](https://stellar.expert/explorer/testnet/contract/CBNADQZB2OFVRGRZZMXMOG3X7NJDGYJAWNZCCPHBTBASZGITSXR5LVOV) |
| Agility policy | [`CA2RV4M533ZHV6ORCFNOWUQRBFPCSRHIZEV7T47344JXT77RC6WGAPRT`](https://stellar.expert/explorer/testnet/contract/CA2RV4M533ZHV6ORCFNOWUQRBFPCSRHIZEV7T47344JXT77RC6WGAPRT) |
| PQ escrow | [`CCCO2W2RDVK77LCTGRVIIO3JRKMDVWMIHA647RV3DNE4U5USOLBDW5QA`](https://stellar.expert/explorer/testnet/contract/CCCO2W2RDVK77LCTGRVIIO3JRKMDVWMIHA647RV3DNE4U5USOLBDW5QA) |
| Astral account | [`CBBY63MNAC4QYAEMFOKOAF5AHCLYRYGFNTXFT3F7W5FUM7U74DHLDEEL`](https://stellar.expert/explorer/testnet/contract/CBBY63MNAC4QYAEMFOKOAF5AHCLYRYGFNTXFT3F7W5FUM7U74DHLDEEL) |
| SLH-DSA verifier | [`CAXVAL4BY6A6P3GQ75VDEP34XAY2G7ICABPVNFDXVDY7JVWA7Y33HCYU`](https://stellar.expert/explorer/testnet/contract/CAXVAL4BY6A6P3GQ75VDEP34XAY2G7ICABPVNFDXVDY7JVWA7Y33HCYU) |

Demo transactions from the 20 Dec 2026 run:

| Step | Hash |
| --- | --- |
| ML-DSA SAC transfer | [`22667c57…e312`](https://stellar.expert/explorer/testnet/tx/22667c5795373d2144af1c098c34bd7f12cd4e6a1e84ce388cdb29c94424e312) |
| Hybrid large transfer | [`9ea1514f…459e`](https://stellar.expert/explorer/testnet/tx/9ea1514f1d6778739368f890b5290456401226c718f6f018cd5c86f7abb7459e) |
| Escrow release | [`5fb14993…6331`](https://stellar.expert/explorer/testnet/tx/5fb149932479abccc26d2f29bf0cefd404f46f4080a1cf899e5c729112ea6331) |
| x402 ML-DSA | [`4e7a18ed…b739`](https://stellar.expert/explorer/testnet/tx/4e7a18ed576c329541dbbf3c2c07aa74423a6638502ffd71faedc9cfe175b739) |
| Hybrid after MIGRATING | [`8662547f…d0aa`](https://stellar.expert/explorer/testnet/tx/8662547f1cee85ef66e383d9706fba98a35e610030060e8cf4cd8da1f2b9d0aa) |
| SLH-DSA verify | [`53a8ae51…d596`](https://stellar.expert/explorer/testnet/tx/53a8ae51d4a3ed47b305468ab3ecdcbf0010cc1a370f7dae444f3d658820d596) |

Measured CPU: ML-DSA transfer 4,935,329; hybrid transfer 24,013,494; SLH-DSA verify 302,530,056.

## How to run

Prerequisites: Rust GNU toolchain, Stellar CLI 30+, Node 22+.

```powershell
$env:CARGO_TARGET_DIR = "D:\astral-build\cargo-target"
cd contracts
stellar contract build
cd ..
npm install
npm test
cargo test --manifest-path contracts/Cargo.toml
node scripts/deploy.mjs
node scripts/hybrid-tx.mjs
node scripts/hybrid-tx.mjs --hybrid
npm run demo
npm run dashboard
```

`npm run demo` reuses `deployments/testnet.json` when it exists. It prints explorer links.

Native `cargo test` on Windows GNU uses `crate-type = ["lib"]` because MinGW cannot link the cdylib export table. `stellar contract build` still produces WASM. Restore `crate-type = ["lib", "cdylib"]` after native tests.

Keys for deploy live under `D:\astral-build\keys` and are not committed. Public IDs go in `deployments/testnet.json`.

Dashboard: `npm run dashboard`, then open `http://localhost:5173`. It reads guardian state with `queryContract` and the evidence feed with RPC `getEvents`. If RPC is unreachable it falls back to labelled REPLAY mode.

## Layout

- `contracts/` — ML-DSA verifier, XMSS verifier, guardian, agility policy, escrow, hybrid account, SLH-DSA stretch verifier
- `packages/pq-signer` — ML-DSA, XMSS, Windows-safe leaf keystore, auth-entry signature encoding
- `packages/cli` — `astral` CLI
- `packages/pq-vectors` — context/parameter compatibility matrix
- `packages/pq-bench` — testnet cost snapshot
- `agent/` — demo scenarios
- `dashboard/` — guardian, contracts, browser verification
- `spec/Guardian.tla` — guardian model

## Context strings

| Profile | Context |
| --- | --- |
| 0 | empty |
| 1 | `nido-mldsa-v1` |
| 2 | `manatee-wallet/v1` |
| 3 | `astral/v1` (default) |
| 4 | `stellar-pq-account:v1` |

`key_data` for ML-DSA is `sha256(pk)` plus an optional profile byte, matching OpenZeppelin's 256-byte external-key limit.

## Policy rules

| Guardian state | Spend | Required signature |
| --- | --- | --- |
| NORMAL | at or under 1 XLM | ML-DSA |
| NORMAL | above 1 XLM | ML-DSA + XMSS |
| MIGRATING | any | XMSS (hybrid still accepted) |
| ALERT | any | blocked until council reset |

## License

Apache-2.0

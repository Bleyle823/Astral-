# Astral

Post-quantum passkey wallet for people and their AI agents on Stellar. Both signers are post-quantum: ML-DSA (Protocol 30 / CAP-87 host verify) and XMSS/WOTS+ over SHA-256. OpenZeppelin Channels pays the fees, so the user holds no Ed25519 key. Agent session keys have on-chain caps that the guardian freezes. Keys can be rotated, and an offline XMSS recovery key can rotate a lost passkey.

This is the Stellar counterpart of 0xGeez (Hedera). All code in this repository was written here during the Stellar Hacks: Full Orbit window.

## Architecture

```mermaid
flowchart LR
  passkey[Passkey PRF]
  wallet[dashboard wallet]
  relay["/api/relay"]
  channels[OZ Channels]
  factory[astral-factory]
  account[astral-account]
  mldsa[mldsa-verifier]
  xmss[xmss-verifier]
  policy[agility-policy]
  guardian[guardian]
  escrow[pq-escrow]
  passkey --> wallet
  wallet --> relay
  relay --> channels
  channels --> factory
  channels --> account
  account --> mldsa
  account --> xmss
  account --> policy
  policy --> guardian
  account --> escrow
```

The Channels relayer signs the Stellar envelope with its own Ed25519 key. The C-account authorizes the inner invocation through `__check_auth`. The user never holds that fee-payer key. Verifiers follow OpenZeppelin's `VerifierClientInterface`. SLH-DSA-SHA2-128s is deployed and measured; it is not on the default account path.

## Auth flow

```mermaid
flowchart TD
  record[Recording simulation]
  sign[Sign auth entry with ML-DSA, hybrid, or a session key]
  enforce[Enforcing simulation]
  relay[POST /api/relay]
  channels[OZ Channels submits the envelope]
  record --> sign
  sign --> enforce
  enforce --> relay
  relay --> channels
```

The first simulation of a C-account invocation records auth and does not run `__check_auth`. Relay only after an enforcing simulation succeeds. Astral `__check_auth` expects `AccountSig { mldsa_sig, xmss_sig, session }`. Session `0` is the owner.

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

In NORMAL, ML-DSA alone is allowed at or under 1 XLM; larger spends need hybrid. In MIGRATING, a hash-based signature is required. Agent sessions are frozen whenever the guardian is not NORMAL. Demo evidence is **SIMULATED** and labelled as such.

## Honesty

- Unaudited.
- The fee payer is OpenZeppelin Channels. The relayer's envelope signature is Ed25519. The user holds no Ed25519 key. Only the contract account's `__check_auth` is post-quantum.
- Guardian evidence in the demo is **SIMULATED** and labelled as such.
- XMSS is stateful and is **not RFC 8391**. Reusing a leaf is rejected on-chain. The wallet picks a random free leaf from `xmss_used_words`.
- The live account is a custom `astral-account` contract, not the OpenZeppelin `stellar-accounts` package. The verifiers follow OpenZeppelin's `VerifierClientInterface`.
- If Windows Hello does not return a stable WebAuthn PRF output, the wallet uses a labelled **LOCAL SEED** fallback. That path is not a passkey wallet.
- Dropped from 0xGeez: leanVM/STARK aggregation (no STARK verifier on Soroban; ML-DSA is natively cheap), Hedera Consensus Service logging, and the Bonzo treasury.
- First simulation of a C-account invocation does not run `__check_auth`. Relay only after an enforcing simulation.
- x402 from this account uses ML-DSA. A hybrid ML-DSA+XMSS payment header returned HTTP 431 (too large). Hybrid stays on the SAC and escrow path.
- SLH-DSA-SHA2-128s is deployed as a stretch verifier. A standalone testnet verify used 302,530,056 CPU against a 400,000,000 instruction limit, so it is not on the default account path.
- After `npm run session-demo --workspace=agent`, the live guardian is in **MIGRATING**. Council reset restores NORMAL; it does not reset the migrated scheme.

## Live testnet

Network: Stellar testnet, Protocol 30. IDs are also in `deployments/testnet.json`.

Channels fee payer identity used for simulation reads: [`GCDUOCV2J2M5VWYY54KZX4ASHTFCWG3KSNFYOAYNV6OHL26A5UVMGLEM`](https://stellar.expert/explorer/testnet/account/GCDUOCV2J2M5VWYY54KZX4ASHTFCWG3KSNFYOAYNV6OHL26A5UVMGLEM)

Native XLM SAC: [`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC)

### v2

| Contract | ID |
| --- | --- |
| ML-DSA verifier | [`CCV4AF2QQ2T3PB3EJVT7H3Z2GYZO3B3W5VRKRPMEWCT5PDCAVH4MOMKQ`](https://stellar.expert/explorer/testnet/contract/CCV4AF2QQ2T3PB3EJVT7H3Z2GYZO3B3W5VRKRPMEWCT5PDCAVH4MOMKQ) |
| XMSS verifier | [`CDCVA7BS4TIYAP6IBIGATWNIJK556DV4OCW2J6NU7GKC4YGRPWHJYRIA`](https://stellar.expert/explorer/testnet/contract/CDCVA7BS4TIYAP6IBIGATWNIJK556DV4OCW2J6NU7GKC4YGRPWHJYRIA) |
| Guardian | [`CBNADQZB2OFVRGRZZMXMOG3X7NJDGYJAWNZCCPHBTBASZGITSXR5LVOV`](https://stellar.expert/explorer/testnet/contract/CBNADQZB2OFVRGRZZMXMOG3X7NJDGYJAWNZCCPHBTBASZGITSXR5LVOV) |
| Agility policy | [`CBBBLMNFCW3C5SX64JNIJJS7MX6JVKTWBYM6TJCJCWKASCSYQEJCJN7C`](https://stellar.expert/explorer/testnet/contract/CBBBLMNFCW3C5SX64JNIJJS7MX6JVKTWBYM6TJCJCWKASCSYQEJCJN7C) |
| PQ escrow | [`CCCO2W2RDVK77LCTGRVIIO3JRKMDVWMIHA647RV3DNE4U5USOLBDW5QA`](https://stellar.expert/explorer/testnet/contract/CCCO2W2RDVK77LCTGRVIIO3JRKMDVWMIHA647RV3DNE4U5USOLBDW5QA) |
| Factory | [`CCMLL2IJ2HUJ4NDMFGVEBO5ZFT7IJMN7MO2PEOUSOYXSQ7JJCZSVPHEY`](https://stellar.expert/explorer/testnet/contract/CCMLL2IJ2HUJ4NDMFGVEBO5ZFT7IJMN7MO2PEOUSOYXSQ7JJCZSVPHEY) |
| Astral account | [`CAR2TUYASUUNV4ZO373RRWB2S6OTWN6YEF7RGBCBLDPNQSIHYHJDBHU7`](https://stellar.expert/explorer/testnet/contract/CAR2TUYASUUNV4ZO373RRWB2S6OTWN6YEF7RGBCBLDPNQSIHYHJDBHU7) |
| SLH-DSA verifier | [`CAXVAL4BY6A6P3GQ75VDEP34XAY2G7ICABPVNFDXVDY7JVWA7Y33HCYU`](https://stellar.expert/explorer/testnet/contract/CAXVAL4BY6A6P3GQ75VDEP34XAY2G7ICABPVNFDXVDY7JVWA7Y33HCYU) |

Account WASM hash: `11a1f6b0d2b03f22cb03e477d74fe737f220e00bf7add41e02ab707e401351b6`

### v1 (kept)

| Contract | ID |
| --- | --- |
| XMSS verifier | [`CDOHSNIWKWNYYUUVKJCYES5FZ4LN4Z7XTVP7UMGXT3O6X7TUOKCOM3CL`](https://stellar.expert/explorer/testnet/contract/CDOHSNIWKWNYYUUVKJCYES5FZ4LN4Z7XTVP7UMGXT3O6X7TUOKCOM3CL) |
| Agility policy | [`CA2RV4M533ZHV6ORCFNOWUQRBFPCSRHIZEV7T47344JXT77RC6WGAPRT`](https://stellar.expert/explorer/testnet/contract/CA2RV4M533ZHV6ORCFNOWUQRBFPCSRHIZEV7T47344JXT77RC6WGAPRT) |
| Astral account | [`CBBY63MNAC4QYAEMFOKOAF5AHCLYRYGFNTXFT3F7W5FUM7U74DHLDEEL`](https://stellar.expert/explorer/testnet/contract/CBBY63MNAC4QYAEMFOKOAF5AHCLYRYGFNTXFT3F7W5FUM7U74DHLDEEL) |

Demo transactions from the 20 Dec 2026 v2 run:

| Step | Hash |
| --- | --- |
| ML-DSA SAC transfer | [`fb3dfc54…d65f`](https://stellar.expert/explorer/testnet/tx/fb3dfc5438fe5eed9b01e398abb7085c846c046aceaeb0b5cbbbdd6eb951d65f) |
| Hybrid large transfer | [`b74e8e81…0205`](https://stellar.expert/explorer/testnet/tx/b74e8e81cc18051b9d35b77d0cbbf8cb6b5b9defef4420ffaf985f34912d0205) |
| Hybrid via Channels | [`26843d25…4941`](https://stellar.expert/explorer/testnet/tx/26843d255267804257599bd6c9a5035acbae5c342f46d4614b0d922d382c4941) |
| Session x402 | [`67074a7f…1d0a`](https://stellar.expert/explorer/testnet/tx/67074a7f4d8a82dc4a674522a9af38ca7b7a9ef77fe5c8d8269bb980df821d0a) |
| Session escrow release | [`6b57404b…fb90`](https://stellar.expert/explorer/testnet/tx/6b57404b9cb713a9266aa2568e2665308108fb6a170a826348555651e05efb90) |
| Session revoke | [`03f513ec…8aae`](https://stellar.expert/explorer/testnet/tx/03f513ec0b20782e43f229597e30a153b8db71aa4d27b7af0af67efbee7c8aae) |
| Key rotate | [`afdd1f77…3d67`](https://stellar.expert/explorer/testnet/tx/afdd1f7744182d672d0bf707a86c59ad3e42660c3f4bb040dbd92a24c8873d67) |

Measured CPU: ML-DSA transfer 5,124,173; hybrid transfer 23,193,691; Channels hybrid 22,301,228. Channels fee charged: 35,340 stroops, under the 1,000,000 stroop default cap.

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
npm run session-demo --workspace=agent
npm run dashboard
```

`npm run demo` reuses `deployments/testnet.json` when it exists. It prints explorer links.

Native `cargo test` on Windows GNU uses `crate-type = ["lib"]` because MinGW cannot link the cdylib export table. `stellar contract build` still produces WASM. Restore `crate-type = ["lib", "cdylib"]` after native tests.

Keys for deploy live under `D:\astral-build\keys` and are not committed. Public IDs go in `deployments/testnet.json`. The Channels API key lives only in gitignored `dashboard/.env.local`.

Dashboard: `npm run dashboard`, then open `http://localhost:5173`. Create a wallet with a passkey, or run the PRF check at `/prf.html`. The four views are Wallet, Agent sessions, Guardian, and Recovery. Guardian reads use `queryContract` and `getEvents`. If RPC is unreachable the dashboard falls back to labelled REPLAY mode.

Set `CHANNELS_API_KEY` in `dashboard/.env.local` so `/api/relay` can submit. The browser never sees that key.

## Layout

- `contracts/` — ML-DSA verifier, stateless XMSS verifier, guardian, agility policy, escrow, hybrid account, factory, SLH-DSA stretch verifier
- `packages/pq-signer` — ML-DSA, XMSS, passkey PRF derivation, labelled LOCAL SEED fallback, auth-entry signature encoding
- `packages/cli` — `astral` CLI
- `packages/pq-vectors` — context/parameter compatibility matrix
- `packages/pq-bench` — testnet cost snapshot
- `agent/` — demo scenarios, including capped session keys
- `dashboard/` — wallet, sessions, guardian, recovery, Channels relay
- `docs/upstream/` — OpenZeppelin drafts, not submitted
- `spec/Guardian.tla` — guardian model

## Context strings

| Profile | Context |
| --- | --- |
| 0 | empty |
| 1 | `nido-mldsa-v1` |
| 2 | `manatee-wallet/v1` |
| 3 | `astral/v1` (default) |
| 4 | `stellar-pq-account:v1` |

`key_data` for ML-DSA is `sha256(pk)` plus an optional profile byte, matching OpenZeppelin's 256-byte external-key limit. See `docs/INTEROP.md`.

## Policy rules

| Guardian state | Spend | Required signature |
| --- | --- | --- |
| NORMAL | at or under 1 XLM | ML-DSA |
| NORMAL | above 1 XLM | ML-DSA + XMSS |
| MIGRATING | any | XMSS (hybrid still accepted) |
| ALERT | any | blocked until council reset |
| any except NORMAL | session key | frozen |

## License

Apache-2.0

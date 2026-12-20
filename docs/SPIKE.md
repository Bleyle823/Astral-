# Day-1 cost spike

Measured on the Soroban SDK 30 test host (`Env::default()`, unlimited budget reset around each call).

| Measurement | CPU instructions |
| --- | --- |
| One SHA-256 host call (after setup) | ~9,452 |
| 100 SHA-256 calls | 955,792 |
| ML-DSA-65 host verify | 2,549,430 |
| XMSS/WOTS+ worst-case estimate (1,016 hashes) | ~9.6M |
| SLH-DSA-SHA2-128s estimate (4,000–8,000 hashes) | ~37.8M–75.6M |
| Test-host default CPU limit (`reset_default`) | 100,000,000 |
| Live testnet `tx_max_instructions` (Protocol 30) | 400,000,000 |

**Go on XMSS.** Worst-case verification sits well inside the budget.

**SLH-DSA stretch, measured later on testnet.** The day-1 estimate used the 100M test-host default. Live testnet allows 400M instructions per transaction. A standalone SLH-DSA-SHA2-128s verify succeeded at 302,530,056 CPU ([tx](https://stellar.expert/explorer/testnet/tx/53a8ae51d4a3ed47b305468ab3ecdcbf0010cc1a370f7dae444f3d658820d596)). That leaves too little room for `__check_auth` plus a token transfer, so SLH-DSA stays a deployed verifier and is not on the default hybrid account path. XMSS remains the hash-based signer.

Reproduce:

```
cd contracts
cargo test -p astral-spike -- --nocapture
```

# Pull request draft: ML-DSA verifier for smart accounts

Do not open this until the #1014 discussion settles. OpenZeppelin requires signed commits; this working tree is unsigned and uncommitted.

```
Fixes #1014

Adds `stellar_accounts::verifiers::mldsa` and an example verifier contract at `examples/multisig-smart-account/mldsa-verifier`. `key_data` is `sha256(public_key)` because `MAX_EXTERNAL_KEY_SIZE` is 256 bytes. `sig_data` is `MlDsaSigData { public_key, signature }`. The parameter set comes from the public-key length (44, 65, or 87). The example contract uses the empty FIPS 204 context. A public key that does not match the commitment returns `false`. Malformed encodings panic with `MlDsaError` codes 3100–3103. A bad signature traps in the host, matching Ed25519.

This follows the Ed25519 / WebAuthn split: library helpers plus a deployable verifier that implements `Verifier`. The context is a verifier-contract constant, so wallets that already use `nido-mldsa-v1` can wrap the same helpers with that context.

#### PR Checklist

- [x] Tests
- [x] Documentation
```

Open only after the #1014 design discussion. Sign every commit. Do not add an AI `Co-Authored-By` trailer.

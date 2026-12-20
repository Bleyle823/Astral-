# Comment draft for OpenZeppelin/stellar-contracts#1014

This is a draft for the repository owner to post. It is not submitted.

---

Thanks @3emshh for writing this up, and for the testnet numbers.

We have been running ML-DSA on Stellar testnet in a custom account for the Stellar Hacks: Full Orbit window. Happy to coordinate so the library lands one format.

Answers to the five questions, from that work:

1. **Scope.** Yes, this belongs in `stellar-accounts` once the SDK 30 bump is in. A reviewed host-function verifier is more useful than several guest-WASM copies.

2. **Key binding.** Use `key_data = sha256(public_key)`. `MAX_EXTERNAL_KEY_SIZE` is 256 bytes and ML-DSA public keys are 1312 to 2592 bytes, so the full key cannot live in `key_data`. Putting the public key in verifier storage would make the verifier stateful. OpenZeppelin verifiers are documented as reusable and immutable. Keep the public key in `sig_data` and bind it by hashing.

3. **Format and context.** Keep `sig_data` as the XDR of `{ public_key, signature }`, matching Starseal, Perch, and Nido. For the context we would use the empty FIPS 204 default in the example contract, or an OpenZeppelin constant if you want domain separation. A Nido-specific context in the library would couple the reference verifier to one wallet. Callers that need `nido-mldsa-v1` can still pass that context from their own verifier contract.

4. **Parameter sets.** One verifier for 44, 65, and 87. The host already exposes all three, and the set is unambiguous from the public-key length.

5. **Failure behavior.** Agree with the revised plan: typed errors for malformed `sig_data` and unsupported lengths, `false` for a public key that does not match the commitment, and a host trap for a bad signature, matching Ed25519 and WebAuthn.

Our live v2 account on testnet uses ML-DSA-65 with context `astral/v1` and `key_data = sha256(pk)`:

- ML-DSA SAC transfer: 5,124,173 CPU, tx [`fb3dfc54…d65f`](https://stellar.expert/explorer/testnet/tx/fb3dfc5438fe5eed9b01e398abb7085c846c046aceaeb0b5cbbbdd6eb951d65f)
- Hybrid ML-DSA + XMSS transfer: 23,193,691 CPU, tx [`b74e8e81…0205`](https://stellar.expert/explorer/testnet/tx/b74e8e81cc18051b9d35b77d0cbbf8cb6b5b9defef4420ffaf985f34912d0205)

Those figures include `__check_auth`, the policy, and the SAC transfer, so they are higher than a standalone `verify`.

We have a local implementation against current `main` (`Verifier` trait, errors 3100–3109, tests for 44/65/87, wrong key, and a forged signature). We will not open a PR until you and the maintainers say which context and format you want. If it helps, we can share the patch or rebase onto your branch.

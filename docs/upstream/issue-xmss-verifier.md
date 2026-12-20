# Issue draft: stateless hash-based verifier for smart accounts

This is a draft for the repository owner to post if OpenZeppelin wants a hash-based fallback. Ask first. Do not open a PR until they say they are interested.

---

**Title:** Stateless XMSS/WOTS+ verifier for smart accounts

Protocol 30 gives contracts ML-DSA host verification. A hash-based fallback is still useful if a lattice break appears: the account can require a second family, and a guardian can force migration.

Would OpenZeppelin be interested in a hash-based verifier in `stellar-accounts`?

Design we would propose, based on a live testnet account:

- Verifier is **stateless**. `verify` reconstructs the XMSS root and writes nothing. Anyone can call it with a signature seen in public without burning a leaf.
- Used-leaf state lives in the **account**, not the verifier. That matches the existing rule that verifier contracts are reusable and immutable.
- `key_data` is `root || seed || height` (65 bytes), which fits `MAX_EXTERNAL_KEY_SIZE`.
- `sig_data` is `leaf || WOTS+ signature || authentication path`.

Honesty, up front:

- This is **not RFC 8391**. It is WOTS+ (`n=32`, `w=16`, `len=67`) under an XMSS tree, hashed with SHA-256. There is no bitmask, no ADRS structure, and no NIST parameter set.
- XMSS is **stateful**. Reusing a leaf must be rejected by the account. A stateless verifier alone is not enough.
- OpenZeppelin verifiers are expected to be stateless. Leaf tracking therefore cannot live in the verifier contract.

If this is out of scope, that is a useful answer too. We will keep the implementation in our own repository.

Live v2 XMSS verifier (stateless): [`CDCVA7BS4TIYAP6IBIGATWNIJK556DV4OCW2J6NU7GKC4YGRPWHJYRIA`](https://stellar.expert/explorer/testnet/contract/CDCVA7BS4TIYAP6IBIGATWNIJK556DV4OCW2J6NU7GKC4YGRPWHJYRIA)

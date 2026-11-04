# pq-finality-circuit

> **Note added 2026-11-04 (to the note of 2026-09-24 below).** Its sentence on vote attribution since block 24,300,000 had one exception until 2026-10-31 12:27Z: on one path of the second client (the Nethermind-derived one) the author of a proposal was taken at the height named in its payload, so for a payload height below 24,300,000 it was the signer of the ECDSA envelope. Since 2026-10-31 12:27Z that client refuses at decoding a proposal whose block number differs from its payload height. See the correction of 2026-11-01 to rule 3 in section 4 of AIP-22 (`aips/AIP-22.md` in this repository). The note below is kept as it was written.

> **Note added 2026-10-30 (consensus).** Since block 25,080,000 (AIP-22 stage 5) headers no longer carry ECDSA commit seals: each carries the Falcon-512 seal of its proposer instead, and a commit still carries the ECDSA commit seal of its validator as an additional check. Where the note of 2026-09-24 below describes the headers, it describes chain 2800 below that block.

> **Note added 2026-09-24 (consensus).** Where this document says that consensus is classical secp256k1 ECDSA and not post-quantum, read it as the per-block finality statement it was until block 24,300,000 (AIP-22 stage 4, 2026-10-25). Since that block every validator attributes a consensus vote only through its verified post-quantum seal, and a block is post-quantum final once the next anchor, at most 32 blocks later, carries the certificate that covers it; headers still carry classical ECDSA commit seals until AIP-22 stage 5 (this sentence corrected on 2026-10-25). It no longer describes all of consensus on chain 2800: since 2026-08-14 every anchor block must carry a certificate of validator post-quantum seals under its hash (Falcon-512, with SLH-DSA as well since 2026-09-04), and since 2026-09-05 (block 17,250,000) the nine AERE-client validators (nine of the ten) refuse a commit message without a valid Falcon-512 seal of its author, and since 2026-09-08 (block 17,700,000) any QBFT consensus message without one, while the tenth, the second client, enforced that seal only on commit messages until block 24,300,000 and attributes every consensus message only through it since (this clause corrected on 2026-10-12, 2026-10-25 and 2026-10-28; until 2026-10-28 it dated the refusal of every message type to 2026-09-05, the date of the commit layer alone). (Note applied to this document on 2026-10-28.)

The off-chain research core of the Aere Network Post-Quantum Finality Certificate
(research item #4).

## What is here

`xmss-verify-core/` is the IMPLEMENTED and TESTED per-validator VERIFICATION CORE: an
RFC 8391 XMSS-SHA2_10_256 hash-based signature verifier (WOTS+ one-time signature plus
the XMSS Merkle authentication-path check that recovers the root public key). It is the
exact inner computation the aggregation zkVM guest runs for each validator. It is
`no_std`, allocation-free, float-free, hash-only, deterministic, and has ZERO external
dependencies, so it tests fully offline.

It is validated against the OFFICIAL github.com/XMSS/xmss-reference known-answer vector
committed at `../../contracts/test/fixtures/xmss-sha2_10_256-kat.json`, the same vector
the deployed on-chain `AereXmssVerifier.sol` uses.

## Run the test

```
cd xmss-verify-core
cargo test --offline
```

Expected: 12 tests pass. The genuine official signature verifies (recovers the official
root); every tamper (WOTS+ value, checksum chain, auth node, message, leaf index,
claimed root, R randomizer) fails; and the bundled SHA-256 matches FIPS 180-4.

## Regenerate the test vector

```
node scripts/gen_vectors.mjs
```

Reads the committed official KAT JSON and rewrites `xmss-verify-core/src/vectors.rs`, so
the Rust vector is provably derived from the official fixture with no hand transcription.

## Honest scope

- IMPLEMENTED and TESTED: the verification core (this crate).
- NOT implemented, `[MEASURE]`, multi-week specialist work: the full zkVM aggregation
  guest, the SP1 proving pipeline, and the end-to-end certificate.
- UNCHANGED and fail-closed: the on-chain verifier and registry under
  `../../contracts/contracts/pqfinality/`.

This is the ADDITIVE post-quantum finality-attestation read path. Aere consensus stays
classical ECDSA QBFT. Post-quantum finality is NOT live end to end.

Full design and effort estimate: `../../docs/AERE-XMSS-AGGREGATION-CIRCUIT.md`.

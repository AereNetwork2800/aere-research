# AIP-22 conformance vectors

The corpus that section 9 of [AIP-22](../AIP-22.md) asks for: header and registry cases on which every client of chain 2800 must reach the same verdict, each case with the verdict the two existing clients reached on it. Published 2026-09-27. `VECTORS.json` is generated from the working corpus in one place; do not edit it by hand.

`config-<chain>/` holds, for each chain the header vectors come from, what the two harnesses judged with: the Besu-derived client's options (`besu/`, as Java system properties) and the Nethermind-derived client's variables (`nethermind/`), with the registries, manifests, v3 epochs and genesis they name. A vector's own `chainId` says which configuration applies. For chain 28001 the two v3 registry epochs the options name (`registry-v3-3080010.json`, `registry-v3-3097600.json`) are the published ones, served beside the testnet's key manifests (`pq/manifests/`), and pinned by the hashes in the options.

## What a vector is

| field | meaning |
|---|---|
| `kind` | one of the nine kinds listed in section 9 |
| `valid` | `true`: a conforming client admits it; `false`: a conforming client refuses it |
| `blocks` | what is judged: for a header rule `[parent, header]` (a rule on the validator list or on an anchor needs the parent); block fields as `eth_getBlockByNumber` returns them |
| `mutatedField` | for a generated vector, the single field in which it differs from the vector it is `derivedFrom` |
| `expectedReason`, `reasonTag` | for an invalid vector, the reason a conforming client must refuse it for; refusing it for another reason does not conform |
| `registryVector` | for the registry kind: the manifest judged and the one before it |
| `verdicts` | what each client did: `admitted` or `refused`, the refusal text it wrote, the tag that text maps to, and `conforms` |

When a vector changes something under the block hash (the anchor certificate, through the digest in `vanityData`), the header hash is recomputed from the header in its on-chain form, and the digest is re-bound, so that the vector fails only for the field it names. The `kinds` list at the top of `VECTORS.json` counts, per kind, the valid and invalid vectors and how many of them both clients judged conformingly.

## Where the vectors come from

- **Valid vectors** are real blocks of the public testnet 28001, each read from the nodes of both clients and identical there (hash and `extraData`): the set translation at `H_id`, an anchor on the Falcon-512 grid, a hybrid anchor, a stage-5 header with its proposer seal, a registry epoch with a key rotation.
- **Generated vectors** are derived from them, one field each: every invalid one, and the short certificate cut to exactly K rows, which is valid.
- **Registry vectors** are the 19 shared vectors of the v3 registry forms (section 3; two valid epochs, seventeen refusals, one per refusal code).
- **Equivocation pairs** are the objects recorded on chain 28001 by the stage-6 drill, judged by the evidence contract through each client's EVM and Falcon-512 precompile (`eth_call`, no transaction).
- **The certificate with a surplus scheme** needed a seal that no node had made: on chain 28001, SLH-DSA-SHA2-128s is required only on its 128-block grid, so no anchor on the 32-block Falcon-512 grid carries one. It was made for this corpus on 2026-09-27: the SLH-DSA-SHA2-128s key of the testnet validator holding row 0 of the v3 epoch in force signed `M(parent)` of anchor 3,288,320, on that validator's own host, with the node's own classes; before the signature was kept, a real Falcon-512 seal of the same certificate was checked to verify over the same `M` (and not over a changed one), and the new signature to verify under row 0's published key (and not over a changed `M`). The provenance is inline in the vector (`sealProvenance`).

## How the verdicts were reached

Each client's own rule classes were run on the vectors, in each client's test build (a Besu-derived and a Nethermind-derived client), with the published configuration of chain 28001: the v3 registry epochs, the anchor-interval and scheme schedules, the stage heights. The verdicts are those of the rules in the clients' source at the date; that the nodes of chain 28001 run those rules is shown separately, on the live chain, in the stage records of AIP-22. The two harnesses are not part of this directory.

A third client conforms on a vector when it admits a valid one, and refuses an invalid one for the reason in `reasonTag`.

## The classical-only fork (chain 28099)

Section 4 rule 4: a reader fed a classical-only fork of up to 31 blocks moves to the anchored chain within one interval. The fork's blocks can only be made with a validator's ECDSA key, so these vectors come from the rehearsal network 28099 (one validator; the attack of 2026-09-24): an attacker holding the validator's ECDSA key and no post-quantum key, started from the validator's database at block 2,691, wrote blocks 2,692 to 2,719 and, with the anchor rule disarmed on it and on the reader, also the anchor height 2,720. Each vector names the fork point and lists the fork's blocks (`forkPoint`, `forkTail`).

- `28099-fork-honest-anchor-2720` (valid): the honest anchor at 2,720, certified by the validator's Falcon-512 seal over `M(parent)`.
- `28099-fork-anchor-2720-no-certificate` (invalid): the fork's own block at 2,720, as the attacker wrote it; refused because an anchor height carries no certificate.
- `28099-fork-anchor-2720-honest-certificate` (invalid): the same block carrying the honest anchor's certificate (digest re-bound); refused because a certificate signs `M(parent)` and does not verify over the fork's parent.

The move from the fork to the anchored chain is behaviour, not a single header: it was measured on the live rehearsal network in both clients, with a negative control (AIP-22 stage record of 2026-09-27). A header of the fork between anchors is not a vector here, because the anchor rule does not judge it.

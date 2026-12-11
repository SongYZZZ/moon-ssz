# SongYZZZ/moon-ssz

Pure MoonBit implementation of the Ethereum Consensus Specification **SSZ (Simple Serialize)** binary codec, zero-hash sparse **HashTreeRoot** Merkleization engine, **Generalized-Index (`Gindex`)** single & multi-proof generator/verifier, path-to-Gindex compiler, incremental `MerkleCache`, and **EIP-7495 `StableContainer` / EIP-7916 `ProgressiveList`** extensions.

- **Zero external dependencies**: uses only `moonbitlang/core` (pure MoonBit FIPS 180-4 SHA-256, `UInt128`, `UInt256`, JSON/DSL parser, zero C FFI).
- **Cross-target parity**: compiles and passes all 165 tests identically on `native`, `js`, and `wasm-gc` (`moonc v1.0.0-rc2+ca74ebe6d`).
- **Officially differential-tested**: 84/84 cases (66 valid codec + `HashTreeRoot` types including sparse `List[uint64, 2^40]`, 6 single/multi-proofs, and 12 malformed rejection vectors) verified against Ethereum's official Python `remerkleable` library with 0 mismatches.

## Installation

```bash
moon add SongYZZZ/moon-ssz
```

In your `moon.pkg`:

```moonbit
import {
  "SongYZZZ/moon-ssz" @ssz,
}
```

## Quick Start

```moonbit
let header_ty = @ssz.ssz_container("BeaconBlockHeader", [
  @ssz.ssz_field("slot", @ssz.ssz_uint64()),
  @ssz.ssz_field("proposer_index", @ssz.ssz_uint64()),
  @ssz.ssz_field("parent_root", @ssz.ssz_byte_vector(32)),
  @ssz.ssz_field("state_root", @ssz.ssz_byte_vector(32)),
  @ssz.ssz_field("body_root", @ssz.ssz_byte_vector(32)),
])

let header = @ssz.val_container([
  ("slot", @ssz.val_uint64(10_240_000UL)),
  ("proposer_index", @ssz.val_uint64(512UL)),
  ("parent_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
  ("state_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
  ("body_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
])

let encoded = @ssz.ssz_encode(header_ty, header)
let root = @ssz.hash_tree_root(header_ty, header)
let proof = @ssz.prove_by_path(header_ty, header, "state_root")
```

## Key Capabilities

| Area | APIs | Highlights |
| --- | --- | --- |
| Primitives & Crypto | `sha256`, `sha256_pair`, `zero_hash`, `UInt128`, `UInt256` | FIPS 180-4 SHA-256, 65-level `ZERO_HASHES[0..64]` cache, exact base-10/hex big-int parsing |
| Schema & Values | `ssz_bool`, `ssz_uint8..256`, `ssz_vector`, `ssz_list`, `ssz_bitvector`, `ssz_bitlist`, `ssz_container`, `ssz_union`, `ssz_stable_container`, `ssz_progressive_list`, `parse_schema_json` | Full Ethereum SSZ + EIP-7495 + EIP-7916 type system with JSON/DSL interchange |
| Canonical Codec | `ssz_encode`, `ssz_decode`, `ssz_decode_with_budget` | Strict offset monotonicity, zero-gap checks, trailing-byte rejection, bool `0x00`/`0x01`, Bitvector unused-bit checks, Bitlist sentinel checks, `SszBudget` DoS guards |
| Sparse Merkleization | `hash_tree_root`, `merkleize_chunks`, `merkleize_progressive`, `mix_in_length`, `mix_in_selector`, `mix_in_active_fields`, `get_merkle_node` | $O(n + \log L)$ sparse zero-hash folding handles `List[T, 2^40]` in microseconds |
| Proofs & Paths | `concat_generalized_indices`, `get_helper_indices`, `create_single_proof`, `verify_single_proof`, `create_multi_proof`, `verify_multi_proof`, `compile_path`, `prove_by_path`, `prove_paths` | Checked `UInt64` Gindex algebra, minimal deduplicated Multi-Proof helper sets, human-readable paths (`validators[42].effective_balance`, `.__length__`, `.__active_fields__`) |
| Incremental Cache | `MerkleCache::new`, `update_field`, `root`, `prove_field` | $O(\log N)$ top-level field updates and cached proof extraction |

## CLI Usage

The bundled CLI (`cmd/main`) runs identically on `native`, `js`, and `wasm-gc` and emits structured JSON on stdout (`exit 0` on success, `exit 1` on error).

Available commands (12): `version`, `help`, `encode`, `decode`, `hash-tree-root`, `gindex`, `prove`, `verify-proof`, `multiproof`, `verify-multiproof`, `inspect`, `bench`.

```bash
moon run cmd/main -- version
moon run cmd/main -- encode '{"kind":"container","name":"Pair","fields":[{"name":"a","type":"uint64"},{"name":"b","type":"bool"}]}' '{"a":"42","b":true}'
moon run cmd/main -- hash-tree-root '{"kind":"list","element":"uint64","limit":"1099511627776"}' '["100","200","300","400"]'
moon run cmd/main -- gindex '{"kind":"container","name":"BeaconBlockHeader","fields":[{"name":"slot","type":"uint64"},{"name":"proposer_index","type":"uint64"},{"name":"parent_root","type":"bytes32"},{"name":"state_root","type":"bytes32"},{"name":"body_root","type":"bytes32"}]}' state_root
moon run cmd/main -- bench 200
```

## Runnable Examples

All 10 examples can be executed directly via `moon run examples/<name>`:

1. `examples/basic_codec` — basic integers, booleans, and mixed `Container` round-trip
2. `examples/bitlist_bitvector` — `Bitvector` & `Bitlist` sentinel encoding and malformed rejection
3. `examples/beacon_header_root` — Ethereum `BeaconBlockHeader` & `Checkpoint` `HashTreeRoot`
4. `examples/sparse_large_list` — $O(\log L)$ sparse `HashTreeRoot` on `List[uint64, 2^40]`
5. `examples/single_merkle_proof` — Generalized-Index single-field proof generation and verification
6. `examples/multi_merkle_proof` — minimal-branch Multi-Proof across differing tree depths
7. `examples/path_to_gindex` — compiling human-readable paths (`validators[2].effective_balance`) to Gindex
8. `examples/union_and_nested` — SSZ `Union` (with `None` variant) and nested `List[Container]`
9. `examples/stable_and_progressive` — EIP-7495 `StableContainer` and EIP-7916 `ProgressiveList`
10. `examples/adversarial_malformed` — strict rejection of bad bools, non-monotonic offsets, trailing bytes, missing sentinel bits, and budget bombs

## Interoperability & Verification Summary

- **Unit, Conformance, Property & Adversarial Tests**: 165 named tests passing 100% on `native`, `js`, and `wasm-gc` (`--deny-warn`), including 1,450+ deterministic PRNG randomized & fuzz iterations.
- **Ethereum `remerkleable` Differential Oracle** (`scripts/diff_remerkleable.py`): 84/84 passed (66 valid codec + `HashTreeRoot` cases, 6 independent Single/Multi-Proof verifications, 12 malformed SSZ rejections; full machine-readable results in `docs/interop-results.json`).

## Documentation

- [Project Goal & Specification](goal.md)
- [Architecture & Design](docs/DESIGN.md)
- [Specification Coverage Matrix](docs/SPEC_COVERAGE.md)
- [Testing & Differential Verification](docs/TESTING.md)
- [Cross-Backend Benchmarks](docs/BENCHMARKS.md)
- [Ecosystem Dedup Review](docs/ECOSYSTEM_REVIEW.md)
- [References](docs/REFERENCES.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Standard Target & Scope Boundaries

`SongYZZZ/moon-ssz` targets complete conformance with all data types, canonical encoding/deserialization rules, Merkleization primitives, and Generalized-Index single/multi-proof algorithms defined in the official Ethereum Consensus **Simple Serialize (`simple-serialize.md`)** and **SSZ Merkle Proofs (`merkle-proofs.md`)** specifications, plus EIP-7495 `StableContainer` and EIP-7916 `ProgressiveList`. Any discrepancy against the SSZ specification is treated as a bug to address rather than a permanently excluded standard feature. Separate non-SSZ protocol layers (Beacon Chain state-transition execution, libp2p/Snappy networking, BLS12-381 signatures, and KZG polynomial commitments) belong to distinct modules outside SSZ.

## License

Copyright 2026 SongYZZZ.

This repository and the published `SongYZZZ/moon-ssz` module are licensed under the full, unmodified standard text of the [Apache License, Version 2.0](LICENSE) (Sections 1 through 9 and Appendix, verbatim from `https://www.apache.org/licenses/LICENSE-2.0.txt`, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`) without reservation or modification. See also [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

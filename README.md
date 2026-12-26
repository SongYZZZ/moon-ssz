# SongYZZZ/moon-ssz

Pure MoonBit implementation of the Ethereum Consensus Specification **SSZ (Simple Serialize)** binary codec, zero-full-decode **offset-guided partial SSZ slicing**, zero-hash sparse **HashTreeRoot** Merkleization engine, **Generalized-Index (`Gindex`)** single & multi-proof generator/verifier, path-to-Gindex compiler, incremental `MerkleCache`, and **EIP-7495 `StableContainer` / EIP-7916 `ProgressiveList` & `ProgressiveBitlist`** draft extensions.

- **Zero external runtime dependencies**: uses only `moonbitlang/core` (pure MoonBit FIPS 180-4 SHA-256, `UInt128`, `UInt256`, JSON/DSL parser, zero C FFI).
- **Cross-target parity**: compiles in Debug & Release and passes all **174** named tests identically on `native`, `js`, and `wasm-gc` (`moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`, `--deny-warn`).
- **Differential-tested against `ethereum/remerkleable`**: **90/90** cases (72 valid codec + `HashTreeRoot` cases including `limit=0`, chunk boundary neighbors, 128-option `Union`, and sparse `List[uint64, 2^40]`; 6 single/multi-proofs; 12 malformed rejection vectors) verified with 0 mismatches.

## Environment & Toolchain

- **MoonBit toolchain**: `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`
- **Supported targets**: `native`, `js` (Node.js >= 20), `wasm-gc` (`moonrun`)
- **Optional differential test dependency**: Python >= 3.10 with `pip install remerkleable`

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

## Build & Test

```bash
moon fmt --check
moon check --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn

moon test --target native --deny-warn
moon test --target js --deny-warn
moon test --target wasm-gc --deny-warn

moon build --target native --release
moon build --target js --release
moon build --target wasm-gc --release
```

## Quick Start (API)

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
| Primitives & Crypto | `sha256`, `sha256_pair`, `zero_hash`, `UInt128`, `UInt256` | FIPS 180-4 SHA-256, 65-level `ZERO_HASHES[0..64]` cache, overflow-checked base-10/hex big-int parsing |
| Schema & Values | `ssz_bool`, `ssz_uint8..256`, `ssz_vector`, `ssz_list`, `ssz_bitvector`, `ssz_bitlist`, `ssz_container`, `ssz_union`, `ssz_stable_container`, `ssz_progressive_list`, `ssz_progressive_bitlist`, `parse_schema_json` | Ethereum Consensus SSZ basic/composite types + EIP-7495 + EIP-7916 with `Int64`-checked fixed-size validation and JSON/DSL interchange |
| Canonical Codec & Partial Slicing | `ssz_encode`, `ssz_decode`, `ssz_slice_by_path`, `ssz_decode_by_path` | Strict offset monotonicity, zero-gap checks, trailing-byte rejection, bool `0x00`/`0x01`, Bitvector unused-bit checks, Bitlist sentinel checks, $O(\text{depth})$ offset-table partial slicing without decoding sibling fields |
| Sparse Merkleization | `hash_tree_root`, `merkleize_chunks`, `merkleize_progressive`, `mix_in_length`, `mix_in_selector`, `mix_in_active_fields`, `get_merkle_node` | Overflow-free chunk ceiling division + $O(n + \log L)$ sparse zero-hash folding handles `List[T, 2^40]` to `2^60+` in microseconds |
| Proofs & Paths | `concat_generalized_indices`, `get_helper_indices`, `create_single_proof`, `verify_single_proof`, `create_multi_proof`, `verify_multi_proof`, `compile_path`, `prove_by_path`, `prove_paths` | Checked `UInt64` Gindex algebra, minimal deduplicated Multi-Proof helper sets, human-readable paths (`validators[42].effective_balance`, `.__length__`, `.__active_fields__`) |
| Incremental Cache | `MerkleCache::new`, `update_field`, `root`, `prove_field` | $O(\log N)$ top-level field updates and cached proof extraction |

## CLI Usage

The bundled CLI (`cmd/main`) runs identically on `native`, `js`, and `wasm-gc` and emits structured JSON on stdout (`exit 0` on success, `exit 1` on error).

Available commands (13): `version`, `help`, `encode`, `decode`, `slice`, `hash-tree-root`, `gindex`, `prove`, `verify-proof`, `multiproof`, `verify-multiproof`, `inspect`, `bench`.

### Linux / macOS (Bash)

```bash
moon run cmd/main -- version
moon run cmd/main -- encode '{"kind":"container","name":"Pair","fields":[{"name":"a","type":"uint64"},{"name":"b","type":"bool"}]}' '{"a":"42","b":true}'
moon run cmd/main -- hash-tree-root '{"kind":"list","element":"uint64","limit":"1099511627776"}' '["100","200","300","400"]'
moon run cmd/main -- gindex '{"kind":"container","name":"BeaconBlockHeader","fields":[{"name":"slot","type":"uint64"},{"name":"proposer_index","type":"uint64"},{"name":"parent_root","type":"bytes32"},{"name":"state_root","type":"bytes32"},{"name":"body_root","type":"bytes32"}]}' state_root
moon run cmd/main -- bench 200
```

### Windows PowerShell 5.1

In Windows PowerShell 5.1, escape inner double quotes as `\"` when passing inline JSON to native executables:

```powershell
moon build --target native --release
.\_build\native\release\build\cmd\main\main.exe version
.\_build\native\release\build\cmd\main\main.exe encode '{\"kind\":\"container\",\"name\":\"Pair\",\"fields\":[{\"name\":\"a\",\"type\":\"uint64\"},{\"name\":\"b\",\"type\":\"bool\"}]}' '{\"a\":\"42\",\"b\":true}'
.\_build\native\release\build\cmd\main\main.exe bench 200
```

## Representative Application Scenarios & Runnable Examples

All 10 examples can be executed directly via `moon run examples/<name>`:

1. `examples/basic_codec` — basic integers, booleans, and mixed `Container` round-trip (foundational usage)
2. `examples/bitlist_bitvector` — `Bitvector` & `Bitlist` sentinel encoding and malformed rejection
3. `examples/beacon_header_root` — Ethereum `BeaconBlockHeader` & `Checkpoint` `HashTreeRoot`
4. `examples/sparse_large_list` — $O(\log L)$ sparse `HashTreeRoot` on `List[uint64, 2^40]` without allocating empty subtrees
5. `examples/single_merkle_proof` — Generalized-Index single-field proof generation and verification
6. `examples/multi_merkle_proof` — minimal-branch Multi-Proof across differing tree depths (browser/Wasm light-client state proof verification)
7. `examples/path_to_gindex` — compiling human-readable paths (`validators[2].effective_balance`) to Gindex for selective audit disclosure
8. `examples/union_and_nested` — SSZ `Union` (with `None` variant) and nested `List[Container]`
9. `examples/stable_and_progressive` — EIP-7495 `StableContainer` and EIP-7916 `ProgressiveList` forward-compatible Gindex proofs
10. `examples/adversarial_malformed` — strict rejection of bad bools, non-monotonic offsets, trailing bytes, missing sentinel bits, and budget bombs

## Comparison with Mature External Implementations

| Dimension | `SongYZZZ/moon-ssz` (MoonBit) | `ethereum/remerkleable` (Python) | `ChainSafe/ssz` (TypeScript) | `sigp/ethereum_ssz` (Rust) |
| --- | --- | --- | --- | --- |
| Core SSZ Types & Merkleization | Basic + 6 composite types + sparse `2^40+` `HashTreeRoot` | Reference implementation for Ethereum specs | Full SSZ with JS/TS views | High-performance SSZ derive macros |
| Gindex Single & Multi-Proofs | Built-in (`get_helper_indices`, `SingleProof`, `MultiProof`, `compile_path`) | Gindex helpers & tree views | Via `@chainsafe/persistent-merkle-tree` | Separate proof crates in Lighthouse |
| Strict Deserialization | Rejects `bool 0x02..0xff` and `Union[None]` trailing bytes | Permissive on `bool 0x02` and `Union[None]` trailing bytes | Strict | Strict |
| Runtime Targets | `native`, `js`, `wasm-gc` from single source | CPython / PyPy | Node.js / Browser JS | Native / `wasm32-unknown-unknown` |
| External Dependencies | 0 (`moonbitlang/core` only, zero C FFI) | Python stdlib + `typing` | Multiple npm packages + native/Wasm SHA-256 | Multiple crates (`sha2`, `ethereum_hashing`, etc.) |
| Ecosystem Role | Fills MoonBit ecosystem gap for SSZ & Wasm light-client proofs | Official Python executable spec oracle | JS/Lodestar production stack | Rust/Lighthouse production stack |

## Documentation

- [Project Goal & Specification](goal.md)
- [Clause-by-Clause Standard Conformance Matrix](docs/CONFORMANCE.md)
- [Requirements & Acceptance Traceability Matrix](docs/REQUIREMENTS_TRACEABILITY.md)
- [Full-Lifecycle Final Acceptance Report](docs/ACCEPTANCE_REPORT.md)
- [Architecture & Design](docs/DESIGN.md)
- [Specification Coverage Summary](docs/SPEC_COVERAGE.md)
- [Testing & Differential Verification](docs/TESTING.md)
- [Cross-Backend Benchmarks](docs/BENCHMARKS.md)
- [Ecosystem Dedup Review](docs/ECOSYSTEM_REVIEW.md)
- [References](docs/REFERENCES.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Standard Target & Scope Boundaries

`SongYZZZ/moon-ssz` targets conformance with the data types, canonical encoding/deserialization rules, Merkleization primitives, and Generalized-Index single/multi-proof algorithms defined in the official Ethereum Consensus **Simple Serialize (`simple-serialize.md`)** and **SSZ Merkle Proofs (`merkle-proofs.md`)** specifications, plus NIST FIPS 180-4 SHA-256 and optional draft extensions EIP-7495 `StableContainer[N]` and EIP-7916 `ProgressiveList[T]` / `ProgressiveBitlist`. Clause-level verification status and known draft boundaries are recorded in [docs/CONFORMANCE.md](docs/CONFORMANCE.md). Separate non-SSZ protocol layers (Beacon Chain state-transition execution, libp2p/Snappy networking, BLS12-381 signatures, and KZG polynomial commitments) belong to distinct modules outside SSZ.

## License

Copyright 2026 SongYZZZ.

This repository and the published `SongYZZZ/moon-ssz` module are licensed under the unmodified standard text of the [Apache License, Version 2.0](LICENSE) (Sections 1 through 9 and Appendix, verbatim from `https://www.apache.org/licenses/LICENSE-2.0.txt`, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`) without reservation or modification. See also [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

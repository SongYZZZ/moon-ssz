# Testing & Verification Strategy

`SongYZZZ/moon-ssz` (`v0.3.0`) uses a 5-layer verification pyramid across all 4 MoonBit targets (`native`, `js`, `wasm-gc`, `wasm`) in both Debug and Release modes:

## 1. Module, Conformance & Red-Team Unit Tests (177 Named Tests)

| Test File | Coverage |
| --- | --- |
| `error_budget_test.mbt` | Version (`"0.3.0"`), `SszBudget` defaults/validation, hex codec, `SszError` formatting & JSON |
| `sha256_uint_test.mbt` | NIST FIPS 180-4 SHA-256 vectors, `zero_hash(0..64)` chain, `UInt128` / `UInt256` boundaries & overflow |
| `schema_value_test.mbt` | Fixed/variable detection, schema validation, DSL/JSON round-trips, `default_value` |
| `codec_test.mbt` | Canonical encoding/decoding for all SSZ types and strict malformed rejection |
| `merkle_test.mbt` | `HashTreeRoot`, sparse `List[uint64, 2^40]`, `Bitlist` sentinel exclusion, `Union`, `get_merkle_node` |
| `proof_test.mbt` | Checked Gindex algebra, branch/path indices, `SingleProof` & tamper detection, sparse `2^40` proof |
| `multiproof_test.mbt` | `get_helper_indices`, differing-depth Multi-Proofs, tamper detection, ancestor/descendant overlap check |
| `path_cache_test.mbt` | `compile_path`, `prove_by_path`, `prove_paths`, `MerkleCache` incremental updates & cached proofs |
| `eip_extensions_test.mbt` | EIP-7495 `StableContainer` upgrade compatibility & EIP-7916 `ProgressiveList` multi-tier proofs |
| `slice_progressive_test.mbt` | Offset-guided `ssz_slice_by_path` / `ssz_decode_by_path`, `ProgressiveBitlist` codec/HTR/proofs, CLI `slice` |
| `slice_patch_proof_test.mbt` | Variable-element `Vector` `N*4` overflow & budget checks, `[bit_idx]` slicing, fixed & variable-delta `ssz_patch_by_path`, typed `verify_single_proof_by_path` / `verify_multi_proof_by_paths`, closed `limit=0` bounds |
| `conformance_test.mbt` | Boundary values, edge cases, nested structures, JSON/DSL error handling, 250 randomized Multi-Proofs |
| `spec_vectors_test.mbt` | SHA-256 block boundaries, all `SszError` kinds, schema/path/budget corner cases, tier-3 progressive proofs |
| `ethereum_types_test.mbt` | Ethereum Beacon types (`Fork`, `Eth1Data`, `Withdrawal`, `SyncAggregate`, `DepositData`, `ExecutionPayloadHeader`, `SignedBeaconBlockHeader`, `HistoricalSummary`, `LightClientHeader`) |
| `cli_test.mbt` | All 14 CLI subcommands (including `slice` and `patch`), round-trips, verification commands, and error exits |
| `property_test.mbt` | 1,050 deterministic Park-Miller PRNG randomized codec/JSON/HTR/Single-Proof iterations |
| `adversarial_test.mbt` | Truncations, all 254 invalid bool bytes, Bitvector unused high bits 1..15, offset bombs, budget bombs, 400 fuzz inputs |
| `redteam_boundary_test.mbt` | `limit=0` lists, 128/129-variant `Union`, `Int32` fixed-size overflow guards, `2^60..2^64-1` `UInt64` list chunk limits, 7/8/9 & 31/32/33 & 255/256/257 threshold neighbors, RFC 8259 JSON edge cases |

All 177 named tests execute identically on `native`, `js`, `wasm-gc`, and `wasm` under `moon test --target all --deny-warn` and `moon test --target all --release --deny-warn`.

## 2. Deterministic Property & Adversarial Fuzz Harness

- Uses a self-contained Park-Miller PRNG (Schrage method, fixed seeds, zero wall-clock or platform RNG dependence), guaranteeing identical test sequences across Windows/Linux and all 4 MoonBit targets.
- Total deterministic randomized iterations across `property_test.mbt`, `adversarial_test.mbt`, and `conformance_test.mbt`: **1,700 iterations**.

## 3. Live External Differential Oracle (`scripts/diff_remerkleable.py`)

Compares the compiled native `moon-ssz` CLI directly against Ethereum's official Python `remerkleable 0.1.28` reference library and independent Python EIP-7495 / EIP-7916 spec oracles (**126 total cases**):

- **72 valid codec + `HashTreeRoot` cases** vs `remerkleable`.
- **6 Single-Proof & Multi-Proof interop cases** verified with an independent Python Merkle proof root calculator against `remerkleable.hash_tree_root()`.
- **12 malformed SSZ rejection cases** (documenting 2 permissive quirks in `remerkleable.deserialize`).
- **12 partial `slice` & variable-delta binary `patch` cases** comparing patched SSZ payloads byte-for-byte against `remerkleable` full re-serialization.
- **24 EIP-7495 `StableContainer` & EIP-7916 `ProgressiveList` / `ProgressiveBitlist` oracle cases** cross-checking binary bytes, 32-byte `HashTreeRoot`, and Gindex Single/Multi-Proofs against independent Python spec encoders/Merkleizers.
- Full machine-readable verification artifact: [interop-results.json](interop-results.json) (**126/126 passed, 0 failed**).

## 4. Running the Full Verification Matrix

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/verify_all.ps1
```

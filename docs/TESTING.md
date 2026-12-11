# Testing & Verification Strategy

`SongYZZZ/moon-ssz` (`v0.2.2`) uses a 5-layer verification pyramid across `native`, `js`, and `wasm-gc`:

## 1. Module, Conformance & Red-Team Unit Tests (170 Named Tests)

| Test File | Coverage |
| --- | --- |
| `error_budget_test.mbt` | Version, `SszBudget` defaults/validation, hex codec, `SszError` formatting & JSON |
| `sha256_uint_test.mbt` | NIST FIPS 180-4 SHA-256 vectors, `zero_hash(0..64)` chain, `UInt128` / `UInt256` boundaries & overflow |
| `schema_value_test.mbt` | Fixed/variable detection, schema validation, DSL/JSON round-trips, `default_value` |
| `codec_test.mbt` | Canonical encoding/decoding for all SSZ types and strict malformed rejection |
| `merkle_test.mbt` | `HashTreeRoot`, sparse `List[uint64, 2^40]`, `Bitlist` sentinel exclusion, `Union`, `get_merkle_node` |
| `proof_test.mbt` | Checked Gindex algebra, branch/path indices, `SingleProof` & tamper detection, sparse `2^40` proof |
| `multiproof_test.mbt` | `get_helper_indices`, differing-depth Multi-Proofs, tamper detection, ancestor/descendant overlap check |
| `path_cache_test.mbt` | `compile_path`, `prove_by_path`, `prove_paths`, `MerkleCache` incremental updates & cached proofs |
| `eip_extensions_test.mbt` | EIP-7495 `StableContainer` upgrade compatibility & EIP-7916 `ProgressiveList` multi-tier proofs |
| `conformance_test.mbt` | Boundary values, edge cases, nested structures, JSON/DSL error handling, 250 randomized Multi-Proofs |
| `spec_vectors_test.mbt` | SHA-256 block boundaries, all `SszError` kinds, schema/path/budget corner cases, tier-3 progressive proofs |
| `ethereum_types_test.mbt` | Ethereum Beacon types (`Fork`, `Eth1Data`, `Withdrawal`, `SyncAggregate`, `DepositData`, `ExecutionPayloadHeader`, `SignedBeaconBlockHeader`, `HistoricalSummary`, `LightClientHeader`) |
| `cli_test.mbt` | All 12 CLI subcommands, round-trips, verification commands, and error exits |
| `property_test.mbt` | 1,050 deterministic Park-Miller PRNG randomized codec/JSON/HTR/Single-Proof iterations |
| `adversarial_test.mbt` | Truncations, all 254 invalid bool bytes, Bitvector unused high bits 1..15, offset bombs, budget bombs, 400 fuzz inputs |
| `redteam_boundary_test.mbt` | `limit=0` lists, 128/129-variant `Union`, `Int32` fixed-size overflow guards, `2^60..2^64-1` `UInt64` list chunk limits, 7/8/9 & 31/32/33 & 255/256/257 threshold neighbors, exact `max_depth` endpoints |

All 170 named tests execute identically on `native`, `js`, and `wasm-gc` with `--deny-warn`.

## 2. Deterministic Property & Adversarial Fuzz Harness

- Uses a self-contained Park-Miller PRNG (Schrage method, fixed seeds, zero wall-clock or platform RNG dependence), guaranteeing identical test sequences across Windows/Linux and `native`/`js`/`wasm-gc`.
- Total deterministic randomized iterations across `property_test.mbt`, `adversarial_test.mbt`, and `conformance_test.mbt`: **1,700 iterations** (300 basic + 250 bitfields + 250 nested containers + 250 single proofs + 250 multi-proofs + 400 random fuzz inputs asserting canonical re-encoding whenever accepted).

## 3. Live External Differential Oracle (`scripts/diff_remerkleable.py`)

Compares the compiled native `moon-ssz` CLI directly against Ethereum's official Python `remerkleable` reference library:

- **72 valid codec + `HashTreeRoot` cases**: basic types, byte arrays (including 31/32/33 chunk neighbors), bitvectors, bitlists, `limit=0` lists/bytelists/bitlists, fixed/variable vectors & lists, sparse `List[uint64, 2^40]` and `List[Bytes32, 2^40]`, 128-variant `Union` (`selector=127`), and 12+ Ethereum consensus containers. Asserts exact SSZ byte match, 32-byte `HashTreeRoot` match, and canonical decode/re-encode round-trip.
- **6 Single-Proof & Multi-Proof interop cases**: extracts proofs via `moon-ssz` CLI (`gindex`, `prove`, `multiproof`) and verifies them with an independent Python Merkle proof root calculator against `remerkleable`'s `hash_tree_root()`.
- **12 malformed SSZ rejection cases**: verifies strict decoding rejects all 12 invalid payloads (and documents the 2 cases where `moon-ssz` enforces stricter Ethereum SSZ compliance than `remerkleable.deserialize`).
- Full machine-readable verification artifact: [interop-results.json](interop-results.json) (**90/90 passed, 0 failed**).

## 4. Running the Full Verification Matrix

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/verify_all.ps1
```

# Changelog

All notable changes to `SongYZZZ/moon-ssz` are documented in this file.

## [0.3.0] - 2026-12-27

### Fixed
- **Variable-element `Vector(elem, n)` offset-table overflow & `SszBudget` guard (`schema.mbt`, `codec.mbt`, `slice.mbt`)**: checked `n * 4 <= 2_147_483_647` during schema validation for variable-element `Vector` (preventing 32-bit `Int32` multiplication overflow on oversized schemas such as `Vector(ByteList(10), 600_000_000)`), and enforced `n <= budget.max_list_elements` on `Vector` across decoding and partial slicing.

### Added
- **Zero-full-decode binary SSZ patching & bit-level slice indexing (`slice.mbt`, `cli.mbt`)**: added `ssz_patch_by_path`, `ssz_patch_by_path_with_budget`, `resolve_slice_value_type`, and CLI `patch <schema-json> <ssz-hex> <path> <new-value-json>` (**14 CLI commands** total) to rewrite fixed or variable-size fields (recomputing ancestor 4-byte little-endian offset tables without decoding untouched sibling subtrees), and extended `ssz_decode_by_path` to support `[bit_idx]` queries on `Bitvector`, `Bitlist`, and `ProgressiveBitlist`.
- **Typed path-level Merkle proof verifiers (`path.mbt`)**: added `verify_single_proof_by_path`, `verify_single_proof_by_path_with_budget`, `verify_multi_proof_by_paths`, and `verify_multi_proof_by_paths_with_budget` so callers verify human-readable `(path, SszValue)` pairs directly against a 32-byte `HashTreeRoot` (including basic packed chunk offset and `Bitvector`/`Bitlist`/`ProgressiveBitlist` bit-position checks).
- **11th runnable example, 4-target Debug/Release CI & 126-case external differential oracle**: added `examples/slice_and_patch` and `slice_patch_proof_test.mbt` (**177/177** tests passing across all 4 targets `native`, `js`, `wasm-gc`, and `wasm` in both Debug and Release modes under `moonc v1.0.0-rc3+59b6157b9`), and expanded `scripts/diff_remerkleable.py` from 90 to **126 differential cases** (`126/126` passed: adding 12 `slice` & variable-delta `patch` cases vs `ethereum/remerkleable` plus 24 independent Python EIP-7495 `StableContainer` and EIP-7916 `ProgressiveList` / `ProgressiveBitlist` oracle vectors).

## [0.2.4] - 2026-12-26

### Added
- **Offset-guided zero-full-decode partial SSZ slicing (`slice.mbt`)**: added `SszSlice`, `ssz_slice_by_path`, `ssz_slice_by_path_with_budget`, `ssz_decode_by_path`, `ssz_decode_by_path_with_budget`, and CLI `slice <schema-json> <ssz-hex> <path>` (13 CLI commands total) for $O(\text{path\_depth})$ extraction and single-field decoding across nested fixed/variable `Container`, `StableContainer`, `Vector`, `List`, `ProgressiveList`, `ByteVector`, `ByteList`, and `Union` payloads while enforcing full offset-table monotonicity and zero-gap checks.
- **EIP-7916 `ProgressiveBitlist`**: added `SszType::ProgressiveBitlist` / `ssz_progressive_bitlist()` across schema validation, JSON/DSL (`"progressive_bitlist"`), binary sentinel codec, `merkleize_progressive(pack_bits(bits))` + `mix_in_length`, and `[chunk_idx]` / `.__length__` path proof compilation.
- **Toolchain & test suite update**: updated `.mbti` interface snapshots for `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`, expanding named tests to **174/174** across `native`, `js`, and `wasm-gc` (`--deny-warn`) alongside **90/90** `ethereum/remerkleable` differential verification.

## [0.2.3] - 2026-12-20

### Fixed
- **RFC 8259 strict JSON interchange hardening** (`json_codec.mbt`): added UTF-16 surrogate-pair (`\uD800..\uDBFF` + `\uDC00..\uDFFF`) decoding with unpaired-surrogate rejection, rejected unescaped ASCII control characters (`U+0000..U+001F`) inside strings, rejected leading-zero JSON numbers (`01`, `-00`) while parsing scientific exponent syntax cleanly, and rejected duplicate JSON object keys.

### Added
- Added RFC 8259 JSON red-team regression suite (`redteam_boundary_test.mbt`, **171/171** tests passing across `native`, `js`, and `wasm-gc`), subpackage `README.md` documentation for `cmd/main` and all 10 `examples/*` packages on Mooncakes, and upgraded CI to `hustcer/setup-moonbit@v1.27`.

## [0.2.2] - 2026-12-11

### Fixed
- **Overflow-free chunk & fixed-size schema bounds**: replaced `(limit * elem_size + 31) / 32` and `(limit + 31) / 32` with multiplication-free `ceil_div_u64` / `basic_seq_chunk_count` across `merkle.mbt` and `path.mbt` (preventing `UInt64` overflow on huge list limits `2^60..2^64-1`), added 64-bit checked fixed byte-size validation in `schema.mbt` (preventing `Int32` overflow on oversized nested fixed vectors/containers), and bounded `MerkleCache` leaf-slot materialization under `SszBudget`.
- **Portable clean-environment scripts**: removed developer-machine fallback paths from `scripts/diff_remerkleable.py` and `scripts/verify_all.ps1` so tool discovery uses `MOON_BIN`, `MOON_HOME`, `~/.moon`, and `PATH`.

### Added
- **Red-team boundary suite** (`redteam_boundary_test.mbt`, bringing named tests to **170/170** across `native`, `js`, and `wasm-gc`) and 6 additional `ethereum/remerkleable` differential vectors (**90/90** passed: `limit=0` lists, 31/33-byte chunk neighbors, 128-variant `Union` upper endpoint).
- **Full-lifecycle conformance & acceptance audit documentation**: added `docs/CONFORMANCE.md`, `docs/REQUIREMENTS_TRACEABILITY.md`, and `docs/ACCEPTANCE_REPORT.md`, plus Release builds and native CLI subcommand/exit-code checks in `.github/workflows/ci.yml`.

## [0.2.1] - 2026-12-11

### Fixed
- **Canonical Apache-2.0 license compliance**: replaced the abbreviated root `LICENSE` file with the complete, unmodified 202-line official Apache License, Version 2.0 text (`https://www.apache.org/licenses/LICENSE-2.0.txt`, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`), restoring all clauses of Sections 1 through 9 and the Appendix verbatim without reservation.
- Added root `NOTICE` file (`Copyright 2026 SongYZZZ`) and CI SHA-256 verification of `LICENSE` to guarantee consistent, unmodified Apache-2.0 licensing across repository metadata, source distribution, and `mooncakes.io` packaging.
- Synchronized documentation (`README.md`, `goal.md`, `THIRD_PARTY_NOTICES.md`, `docs/SPEC_COVERAGE.md`, `docs/SUBMISSION_NOTES.md`) with official `moonc v1.0.0-rc2+ca74ebe6d` verification metrics.

## [0.2.0] - 2026-12-09

### Added
- **Multi-Proof engine** (`gindex.mbt`, `proof.mbt`): `get_helper_indices`, `MultiProof`, `calculate_multi_merkle_root`, `create_multi_proof`, `verify_multi_proof` with ancestor/descendant consistency verification.
- **Path-to-Gindex compiler** (`path.mbt`): `parse_ssz_path`, `compile_path`, `compile_paths`, `prove_by_path`, `prove_paths` supporting nested container fields, `[index]` addressing, `.__length__`, `.__selector__`, and `.__active_fields__`.
- **Incremental `MerkleCache`** (`cache.mbt`): $O(\log N)$ top-level container field updates and direct cached `SingleProof` extraction.
- **EIP-7495 `StableContainer`** and **EIP-7916 `ProgressiveList`** across schema, value, JSON/DSL, strict codec, sparse/progressive Merkleization (`merkleize_progressive`, `mix_in_active_fields`), and path proofs.
- **Full 12-command CLI** (`cli.mbt`, `cmd/main/`) adding `gindex`, `multiproof`, `verify-multiproof`, `inspect`, and `bench`.
- **Examples 6–10**: `multi_merkle_proof`, `path_to_gindex`, `union_and_nested`, `stable_and_progressive`, `adversarial_malformed`.
- **External `remerkleable` differential oracle** (`scripts/diff_remerkleable.py`): 84/84 passing cases recorded in `docs/interop-results.json`.
- Full documentation suite (`docs/`) and 3-backend GitHub Actions CI workflow (`.github/workflows/ci.yml`).

## [0.1.0] - 2026-12-09

### Added
- Foundation contracts (`error.mbt`, `budget.mbt`, `hex.mbt`, `version.mbt`).
- Pure MoonBit FIPS 180-4 SHA-256, `sha256_pair`, 65-level `ZERO_HASHES[0..64]` table, and `UInt128` / `UInt256` (`sha256.mbt`, `uint256.mbt`).
- SSZ type system, runtime values, JSON codec, and Schema DSL (`schema.mbt`, `value.mbt`, `json_codec.mbt`, `schema_dsl.mbt`).
- Strict canonical SSZ binary encoder and decoder (`codec.mbt`).
- Zero-hash sparse `HashTreeRoot` Merkleization engine and node inspector (`merkle.mbt`).
- Checked `UInt64` Generalized-Index algebra and Single-Proof generator/verifier (`gindex.mbt`, `proof.mbt`).
- Initial cross-backend CLI (`cmd/main/`), first 5 runnable examples, deterministic Park-Miller PRNG property tests, and adversarial malformed input harness.

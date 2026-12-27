# Specification Coverage Summary

This document summarizes `SongYZZZ/moon-ssz` (`v0.3.0`) against the Ethereum Consensus SSZ specification, SSZ Merkle Proofs specification, EIP-7495, EIP-7916, and NIST FIPS 180-4. For the full clause-by-clause conformance table with normative status, code locations, test mappings, and draft notes, see [CONFORMANCE.md](CONFORMANCE.md).

## 1. Ethereum Consensus Specs — Simple Serialize (SSZ)

| Spec Feature | Status | Implementation | Verification |
| --- | --- | --- | --- |
| `boolean` (strict `0x00`/`0x01`) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + adversarial (254 invalid bytes) + `remerkleable` |
| `uint8`, `uint16`, `uint32`, `uint64` | Implemented | `codec.mbt`, `merkle.mbt` | Unit + property + `remerkleable` |
| `uint128`, `uint256` (little-endian) | Implemented | `uint256.mbt`, `codec.mbt` | Unit + overflow tests + `remerkleable` |
| `ByteVector[N]` / `ByteList[N]` | Implemented | `schema.mbt`, `codec.mbt`, `merkle.mbt` | Unit + `remerkleable` |
| `Bitvector[N]` (unused high bits = 0) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + exhaustive 1..15 unused-bit tests + `remerkleable` |
| `Bitlist[N]` (sentinel bit, no trailing 0, limit check) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + property + `remerkleable` |
| `Vector[T, N]` (fixed & variable elements) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + `remerkleable` |
| `List[T, N]` (fixed & variable elements, `UInt64` limit up to `2^40+`) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + sparse `2^40` tests + `remerkleable` |
| `Container` (fixed & mixed variable fields) | Implemented | `codec.mbt`, `merkle.mbt` | Unit + 12 Ethereum Beacon types + `remerkleable` |
| `Union[T...]` (`None` at selector 0, 1..128 variants) | Implemented | `schema.mbt`, `codec.mbt`, `merkle.mbt` | Unit + selector boundary tests + `remerkleable` |
| Strict offset table validation (first offset, monotonicity, bounds, zero gaps) | Implemented | `codec.mbt` | Conformance + adversarial + `remerkleable` |
| `pack`, `pack_bits`, sparse `merkleize`, `mix_in_length`, `mix_in_selector` | Implemented | `merkle.mbt` | Unit + `remerkleable` |

### Strictness Difference vs Python `remerkleable`

During live differential testing (`scripts/diff_remerkleable.py`), we verified two known permissive quirks in `remerkleable.deserialize`:
- `boolean.deserialize(b"\x02", 1)` silently returns `1` in `remerkleable`, whereas Ethereum SSZ requires strict rejection (`0x00` or `0x01` only). `moon-ssz` strictly rejects `0x02..0xff` with `InvalidBool`.
- `Union[None, uint16].deserialize(b"\x00\x01", 2)` ignores the trailing byte in `remerkleable`, whereas Ethereum SSZ requires `None` selector payload to be 0 bytes. `moon-ssz` strictly rejects it with `TrailingBytes`.

## 2. Ethereum Consensus Specs — SSZ Merkle Proofs

| Spec Feature | Status | Implementation | Verification |
| --- | --- | --- | --- |
| `get_generalized_index_length`, `bit`, `sibling`, `parent`, `child` | Implemented (overflow-checked) | `gindex.mbt` | Unit + identity tests across depths 1..20 |
| `concat_generalized_indices` | Implemented (overflow-checked) | `gindex.mbt` | Unit + associativity + depth > 62 overflow test |
| `get_branch_indices`, `get_path_indices` | Implemented | `gindex.mbt` | Unit + spec vectors |
| `get_helper_indices` | Implemented | `gindex.mbt` | Unit + sibling/mixed-depth + Python verifier |
| `calculate_merkle_root`, `create_single_proof`, `verify_single_proof` | Implemented | `proof.mbt` | Unit + 250 property tests + `remerkleable` |
| `calculate_multi_merkle_root`, `create_multi_proof`, `verify_multi_proof` | Implemented | `proof.mbt` | Unit + overlap consistency + 250 property tests + `remerkleable` |
| Path-to-Gindex compiler, typed proof verifiers & zero-full-decode slice/patch (`compile_path`, `prove_by_path`, `prove_paths`, `verify_single_proof_by_path`, `verify_multi_proof_by_paths`, `ssz_slice_by_path`, `ssz_patch_by_path`) | Implemented | `path.mbt`, `slice.mbt` | Unit + nested containers/lists/bitfields + `remerkleable` slice/patch differential |

## 3. EIP Extensions

| Spec | Status | Notes |
| --- | --- | --- |
| EIP-7495 `StableContainer[N]` | Implemented | Implements `Bitvector[N]` `active_fields` prefix + active sub-container serialization + `merkleize(field_roots, limit=N)` + `mix_in_active_fields` + stable Gindex path proofs (`__active_fields__`), cross-checked against 10 independent Python EIP-7495 oracle vectors in `scripts/diff_remerkleable.py`. Note: later EIP-7495 drafts evolved toward `ProgressiveContainer` without an inline bitmask; `moon-ssz` implements the `StableContainer[N]` model explicitly documented here. |
| EIP-7916 `ProgressiveList[T]` & `ProgressiveBitlist` | Implemented | Exact `merkleize_progressive(chunks, num_leaves=1)` with subtree capacities `1, 4, 16, 64, ...` + `mix_in_length` + stable tier path compilation and Multi-Proof verification across tiers 0–3+, cross-checked against 14 independent Python EIP-7916 oracle vectors. |

## 4. Cryptographic Primitives

| Standard | Status | Verification |
| --- | --- | --- |
| NIST FIPS 180-4 SHA-256 | Implemented (pure MoonBit) | Verified against empty, `"abc"`, 448-bit 2-block, 896-bit multi-block, single-zero-byte, and `ZERO_HASHES[0..64]` vectors |

## 5. Explicitly Out of Scope

- Full Ethereum Beacon Chain state-transition execution (`process_slot`, `process_block`, fork choice).
- libp2p / ReqResp transport and Snappy framing.
- BLS12-381 signature verification and KZG polynomial commitments.

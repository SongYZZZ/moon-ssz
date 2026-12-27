# Ecosystem Deduplication & Comparative Research (`SongYZZZ/moon-ssz`)

- **Initial Audit Date**: 2026-12-09
- **Re-verification Date**: 2026-12-27
- **Target Module**: `SongYZZZ/moon-ssz` (`v0.3.0`)

## 1. Dual-Site Ecosystem Search Summary

We searched the live `mooncakes.io` module registry (**4,353** indexed modules) and public GitHub MoonBit repositories using standard names, abbreviations, algorithm terms, and domain keywords:

- `ssz`, `simple serialize`
- `hash_tree_root`, `HashTreeRoot`, `merkleize`
- `gindex`, `generalized index`, `multiproof`
- `remerkleable`, `beacon`, `eip-7495`, `eip-7916`

**Result**: 0 pre-existing MoonBit modules on `mooncakes.io` or public GitHub implementing Ethereum SSZ binary serialization, `HashTreeRoot` sparse Merkleization, or Generalized-Index Merkle single/multi-proofs.

## 2. Feature-by-Feature Adjacent Project Audit

We inspected the README, public API, source code, and license of adjacent MoonBit repositories to evaluate overlap and reuse potential:

| Repository / Module | Inspected Scope & License | Implemented Capabilities | Unimplemented SSZ Capabilities | Overlap & Reuse Assessment |
| --- | --- | --- | --- | --- |
| `poteto0/endor` | GitHub repository source tree | General project skeleton; contains zero SSZ codec or Merkleization `.mbt` files | All SSZ basic/composite types, offset tables, SHA-256 Merkleization, Gindex proofs | Zero functional overlap; nothing reusable |
| `ShiChengxu/moonappend` | Mooncakes / GitHub source & tests | RFC 9162 Certificate Transparency append-only log inclusion and consistency proofs | SSZ 32-byte chunking, 4-byte little-endian offset tables, `Bitlist` sentinel bit, `mix_in_length` / `mix_in_selector`, Gindex Multi-Proofs | Different standard (RFC 9162 vs Ethereum SSZ); distinct tree topology |
| `MoonSecureCodec` | Workspace / repository source inspection | File manifest hash tree and general framing codec utilities | Ethereum SSZ type system, strict offset monotonicity, `UInt128`/`UInt256` little-endian basic types, Gindex path compiler | Zero overlap with Ethereum SSZ wire or tree format |

## 3. Target Users, Real-World Scenarios & Comparative Baseline Experiment

- **Target Users**: MoonBit developers building browser/Wasm Ethereum light-client verifiers, verifiable state-snapshot audit tools, or cross-platform `.ssz` inspection pipelines.
- **Real-World Scenarios**:
  1. Wasm/JS light-client verification of `BeaconBlockHeader.state_root` and nested validator balances via minimal Multi-Proofs (`examples/multi_merkle_proof`).
  2. Selective field disclosure over audited state snapshots using `compile_path` and EIP-7495 `StableContainer` (`examples/path_to_gindex`, `examples/stable_and_progressive`).
  3. Strict offline `.ssz` deserialization rejecting malformed offset bombs, bad booleans, and invalid bitfields (`examples/adversarial_malformed`).
- **Comparative Verification Experiment**: `scripts/diff_remerkleable.py` runs **126** live differential checks comparing `SongYZZZ/moon-ssz` CLI output directly against Ethereum's official Python `ethereum/remerkleable 0.1.28` implementation and independent Python EIP-7495 / EIP-7916 spec oracles (`72` valid codec + `HashTreeRoot` cases, `6` Single/Multi-Proof cases, `12` malformed SSZ rejection vectors, `12` partial `slice` & variable-delta `patch` cases, and `24` EIP-7495/7916 cases), achieving `126/126` agreement and catching two permissive deserialization quirks in `remerkleable` (`bool 0x02` and `Union[None]` trailing bytes).

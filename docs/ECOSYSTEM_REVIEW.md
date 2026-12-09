# Ecosystem Deduplication Review

**Audit Date**: 2026-12-09  
**Target Module**: `SongYZZZ/moon-ssz`

## 1. Dual-Site Search Summary

Before starting implementation, we audited both the Mooncakes package registry index (**4,353** indexed modules) and public GitHub MoonBit repositories using the following keywords:

- `ssz`
- `simple serialize`
- `hash_tree_root` / `HashTreeRoot`
- `gindex` / `generalized index`
- `remerkleable`
- `eip-7495` / `eip-7916`

**Result**: 0 existing MoonBit packages implementing Ethereum SSZ binary serialization, `HashTreeRoot` Merkleization, or Generalized-Index Merkle proofs.

## 2. Adjacent Project Source Audit

Three adjacent projects in the MoonBit ecosystem were inspected directly to confirm non-overlap:

| Project | Inspected Scope | Why It Differs from `SongYZZZ/moon-ssz` |
| --- | --- | --- |
| `poteto0/endor` | Inspected repository source tree | Contains no SSZ codec or SSZ Merkleization source files |
| `ShiChengxu/moonappend` | RFC 9162 Certificate Transparency append-only log | Implements sequential transparency log inclusion/consistency proofs, not SSZ 32-byte chunking, offset tables, bitlists, or `mix_in_length` generalized-index trees |
| `MoonSecureCodec` | File manifest hash tree and general codec utilities | Does not implement Ethereum SSZ wire layout, strict offset monotonicity, `Bitlist` sentinel rules, or Gindex Single/Multi-Proofs |

## 3. Conclusion

`SongYZZZ/moon-ssz` fills a clear gap in the MoonBit ecosystem by delivering a pure MoonBit, zero-dependency, cross-target (`native` / `js` / `wasm-gc`) Ethereum SSZ and Merkle proof engine validated against Ethereum's official `remerkleable` oracle.

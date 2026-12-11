# Third-Party Notices

`SongYZZZ/moon-ssz` is licensed in full and without reservation under the unmodified standard **Apache License, Version 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)), and has **zero external runtime dependencies** beyond the MoonBit standard library (`moonbitlang/core`, Apache-2.0).

## Referenced Specifications

- **Ethereum Consensus Specifications — Simple Serialize (SSZ) & Merkle Proofs**: public domain / CC0 specification by the Ethereum Foundation and contributors (`https://github.com/ethereum/consensus-specs`).
- **EIP-7495 (SSZ StableContainer)** and **EIP-7916 (SSZ ProgressiveList)**: Ethereum Improvement Proposals (`https://eips.ethereum.org/`).
- **NIST FIPS 180-4 (Secure Hash Standard — SHA-256)**: public domain U.S. federal standard test vectors and algorithm specification.

## External Test-Only Tools (Not Bundled)

- **`ethereum/remerkleable`** (MIT License, `https://github.com/ethereum/remerkleable`): invoked exclusively as an external Python differential oracle by `scripts/diff_remerkleable.py` during testing and CI. No code from `remerkleable` is bundled or distributed in this MoonBit package.

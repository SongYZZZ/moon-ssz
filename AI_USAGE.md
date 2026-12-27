# AI Usage Disclosure

This repository (`SongYZZZ/moon-ssz` `v0.3.0`) was developed with AI-assisted engineering under automated and red-team verification:

- **Where AI was used**: drafting MoonBit module implementations, test cases, example programs, engineering documentation, and Python differential harness scripts.
- **How correctness was independently verified**:
  1. Compiled in both Debug and Release modes and tested with zero warnings (`moon check --target all --deny-warn`, `moon test --target all --deny-warn`, `moon test --target all --release --deny-warn`, `moon fmt --check`) on `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` across all four MoonBit backends (`native`, `js`, `wasm-gc`, `wasm`, **177/177** named tests).
  2. Verified pure MoonBit SHA-256 against official NIST FIPS 180-4 test vectors.
  3. Differential-tested **126** cases (`72` valid codec + `HashTreeRoot` cases, `6` Single/Multi-Proofs with an independent Python root verifier, `12` malformed SSZ rejection cases, `12` offset-guided `slice` & variable-delta `patch` cases vs `remerkleable`, and `24` independent Python EIP-7495 `StableContainer` & EIP-7916 `ProgressiveList` / `ProgressiveBitlist` spec oracle vectors) live via `scripts/diff_remerkleable.py` (output saved in `docs/interop-results.json`).
  4. Executed red-team arithmetic overflow & boundary testing (`redteam_boundary_test.mbt`, `slice_patch_proof_test.mbt`), native Release CLI end-to-end checks across all 14 subcommands, cold-start GitHub clone verification, and independent `mooncakes.io` consumer installation.
- **License & provenance**: no proprietary or third-party copyleft source code was copied into this repository. All code in this repository is original pure MoonBit licensed under the unmodified official Apache License, Version 2.0 (`LICENSE`).

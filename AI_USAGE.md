# AI Usage Disclosure

This repository (`SongYZZZ/moon-ssz`) was developed with AI-assisted engineering under automated and red-team verification:

- **Where AI was used**: drafting MoonBit module implementations, test cases, example programs, engineering documentation, and Python differential harness scripts.
- **How correctness was independently verified**:
  1. Compiled in both Debug and Release modes and tested with zero warnings (`moon check --deny-warn`, `moon test --deny-warn`, `moon fmt --check`) on `moon 0.1.20261207` / `moonc v1.0.0-rc2+ca74ebe6d` across all three backends (`native`, `js`, `wasm-gc`, **170/170** named tests).
  2. Verified pure MoonBit SHA-256 against official NIST FIPS 180-4 test vectors.
  3. Differential-tested **90** cases (72 valid codec + `HashTreeRoot` cases, 6 Single/Multi-Proofs with an independent Python root verifier, and 12 malformed SSZ rejection cases) live against Ethereum's official Python `remerkleable` reference library (`scripts/diff_remerkleable.py`, output saved in `docs/interop-results.json`).
  4. Executed red-team arithmetic overflow & boundary testing (`redteam_boundary_test.mbt`), native Release CLI end-to-end checks across all 12 subcommands, cold-start GitHub clone verification, and independent `mooncakes.io` consumer installation.
- **License & provenance**: no proprietary or third-party copyleft source code was copied into this repository. All code in this repository is original pure MoonBit licensed under the complete, unmodified official Apache License, Version 2.0 (`LICENSE`).

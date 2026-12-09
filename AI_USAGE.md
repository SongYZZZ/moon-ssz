# AI Usage Disclosure

This repository (`SongYZZZ/moon-ssz`) was developed with AI-assisted engineering under strict automated verification:

- **Where AI was used**: drafting initial MoonBit module implementations, test cases, example programs, documentation structure, and Python differential harness scaffolding.
- **How correctness was independently verified**:
  1. Compiled and tested with zero warnings (`moon check --deny-warn`, `moon test --deny-warn`, `moon fmt --check`) on `moonc v0.10.9+6e6c44045` across all three backends (`native`, `js`, `wasm-gc`).
  2. Verified pure MoonBit SHA-256 against official NIST FIPS 180-4 test vectors.
  3. Differential-tested 84 cases (66 valid codec + `HashTreeRoot` cases, 6 Single/Multi-Proofs with an independent Python root verifier, and 12 malformed SSZ rejection cases) live against Ethereum's official Python `remerkleable` reference library (`scripts/diff_remerkleable.py`, output saved in `docs/interop-results.json`).
  4. Verified all reported line counts, test counts, and benchmark timings directly from live local runs (`scripts/count_code.py`, `scripts/verify_all.ps1`).
- **License & provenance**: no proprietary or third-party copyleft source code was copied into this repository. All code in this repository is original pure MoonBit licensed under Apache-2.0.

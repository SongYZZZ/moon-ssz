# Submission Notes (`SongYZZZ/moon-ssz` v0.3.0)

Factual engineering summary for project registration and acceptance review:

- **Module**: `SongYZZZ/moon-ssz` (`v0.3.0`, unmodified official Apache-2.0 `LICENSE` + `NOTICE`)
- **Repository**: `https://github.com/SongYZZZ/moon-ssz`
- **Dependencies**: Zero third-party dependencies (pure MoonBit + `moonbitlang/core` only; zero C FFI)
- **Toolchain**: `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` (`native`, `js`, `wasm-gc`, `wasm`, `moonc >= 1.0.0-rc3`)
- **Codebase Scale**: 52 `.mbt` files, **14,730** effective non-empty non-comment MoonBit lines (`9,934` core library + `4,239` tests + `62` CLI entrypoint + `495` examples; `16,135` total lines, measured by `scripts/count_code.py`)
- **Automated Tests**: **177** named tests passing across all 4 targets (`native`, `js`, `wasm-gc`, `wasm`) in both Debug and Release (`--deny-warn`), including 1,700 deterministic PRNG property & fuzz iterations and dedicated red-team arithmetic/boundary/slice/patch/proof suites
- **External Differential Verification**: **126/126** cases passed (`0` failed) against Ethereum's official Python `remerkleable 0.1.28` library and independent Python EIP-7495 / EIP-7916 spec oracles (`scripts/diff_remerkleable.py`, results in `docs/interop-results.json`)
- **CLI & Examples**: 14 CLI subcommands (`cmd/main`, adding `slice` and `patch`) verified in Debug & Release (including exit code `1` on invalid inputs) + 11 runnable examples (`examples/*`, adding `examples/slice_and_patch`)
- **Benchmarks**: 5,000 end-to-end pipelines (including `List[uint64, 2^40]` sparse Merkleization + Multi-Proof verification) complete in 413.91 ms (`wasm-gc`), 568.50 ms (`native`), and 1,197.50 ms (`js`) with identical JSON & 32-byte roots.

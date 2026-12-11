# Submission Notes (`SongYZZZ/moon-ssz` v0.2.0)

Factual engineering summary for project registration and review:

- **Module**: `SongYZZZ/moon-ssz` (`v0.2.1`, full unmodified Apache-2.0 `LICENSE` + `NOTICE`)
- **Repository**: `https://github.com/SongYZZZ/moon-ssz`
- **Dependencies**: Zero third-party dependencies (pure MoonBit + `moonbitlang/core` only; zero C FFI)
- **Toolchain**: `moonc v1.0.0-rc2+ca74ebe6d` (`native`, `js`, `wasm-gc`)
- **Codebase Scale**: 47 `.mbt` files, 11,669 effective non-empty non-comment MoonBit lines (7,563 core library + 3,624 tests + 62 CLI entrypoint + 420 examples, measured by `scripts/count_code.py`)
- **Automated Tests**: 165 named tests passing 100% on `native`, `js`, and `wasm-gc` (`--deny-warn`), including 1,700 deterministic PRNG property & fuzz iterations
- **External Differential Verification**: 84/84 cases passed (0 failed) against Ethereum's official Python `remerkleable` library (`scripts/diff_remerkleable.py`, results in `docs/interop-results.json`)
- **CLI & Examples**: 12 CLI subcommands (`cmd/main`) verified across all 3 targets + 10 runnable examples (`examples/*`)
- **Benchmarks**: 5,000 full end-to-end pipelines (including `List[uint64, 2^40]` sparse Merkleization + Multi-Proof verification) complete in 413.55 ms (`wasm-gc`), 572.23 ms (`native`), and 901.82 ms (`js`) with 100% hash parity.

# Submission Notes (`SongYZZZ/moon-ssz` v0.2.2)

Factual engineering summary for project registration and acceptance review:

- **Module**: `SongYZZZ/moon-ssz` (`v0.2.2`, unmodified official Apache-2.0 `LICENSE` + `NOTICE`)
- **Repository**: `https://github.com/SongYZZZ/moon-ssz`
- **Dependencies**: Zero third-party dependencies (pure MoonBit + `moonbitlang/core` only; zero C FFI)
- **Toolchain**: `moon 0.1.20261207` / `moonc v1.0.0-rc2+ca74ebe6d` (`native`, `js`, `wasm-gc`)
- **Codebase Scale**: 48 `.mbt` files, **11,947** effective non-empty non-comment MoonBit lines (`7,697` core library + `3,768` tests + `62` CLI entrypoint + `420` examples; `13,202` total lines, measured by `scripts/count_code.py`)
- **Automated Tests**: **170** named tests passing on `native`, `js`, and `wasm-gc` (`--deny-warn`), including 1,700 deterministic PRNG property & fuzz iterations and dedicated red-team arithmetic/boundary tests
- **External Differential Verification**: **90/90** cases passed (`0` failed) against Ethereum's official Python `remerkleable` library (`scripts/diff_remerkleable.py`, results in `docs/interop-results.json`)
- **CLI & Examples**: 12 CLI subcommands (`cmd/main`) verified in Debug & Release across all 3 targets (including exit code `1` on invalid inputs) + 10 runnable examples (`examples/*`)
- **Benchmarks**: 5,000 end-to-end pipelines (including `List[uint64, 2^40]` sparse Merkleization + Multi-Proof verification) complete in 413.91 ms (`wasm-gc`), 589.40 ms (`native`), and 1,197.50 ms (`js`) with identical JSON & 32-byte roots.

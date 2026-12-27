# Cross-Backend Benchmarks

All numbers below were measured directly on Windows x86_64 (`moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`, Node.js v24, `--release` builds, single-process invocations via `cmd/main bench <iterations>`).

## Workload Definition

Each iteration of `cmd/main bench <N>` executes an end-to-end Ethereum consensus pipeline:

1. Construct a `BeaconBlockHeader` (112 bytes, chaining the previous iteration's `state_root`).
2. SSZ encode (`ssz_encode`) and strict SSZ decode (`ssz_decode`).
3. Compute `hash_tree_root` on the decoded `BeaconBlockHeader`.
4. Compute sparse zero-hash `hash_tree_root` on `List[uint64, 2^40]` (limit = `1_099_511_627_776`, tree depth 38).
5. Generate a 2-target `MultiProof` (`gindices = [8, 11]`) and verify it against the header root (`verify_multi_proof`).

## Measured Results (`v0.3.0`, `--release`, `moonc v1.0.0-rc3+59b6157b9`)

| Iterations | `native` (`main.exe`) | `js` (Node.js `main.js`) | `wasm-gc` (`moonrun main.wasm`) | Cross-Backend Hash Parity |
| ---: | ---: | ---: | ---: | --- |
| 200 | 48.16 ms | 152.94 ms | 71.25 ms | Identical JSON & 32-byte roots |
| 1,000 | 132.34 ms | 326.17 ms | 116.40 ms | Identical JSON & 32-byte roots |
| 5,000 | 568.50 ms | 1,197.50 ms | 413.91 ms | Identical JSON & 32-byte roots |

At `N = 5,000` iterations (wall-clock including process startup):

- `wasm-gc`: **~12,080 pipelines/sec** (~82.8 µs per iteration)
- `native`: **~8,795 pipelines/sec** (~113.7 µs per iteration)
- `js`: **~4,175 pipelines/sec** (~239.5 µs per iteration)

Every iteration includes a `List[uint64, 2^40]` Merkleization; using `ZERO_HASHES[0..64]` sparse folding, computing a depth-38 `HashTreeRoot` completes in tens of microseconds without allocating empty zero subtrees.

## Reproducing Locally

```bash
moon build --target native --release
moon build --target js --release
moon build --target wasm-gc --release

_build/native/release/build/cmd/main/main bench 5000
node _build/js/release/build/cmd/main/main.js bench 5000
moonrun _build/wasm-gc/release/build/cmd/main/main.wasm bench 5000
```

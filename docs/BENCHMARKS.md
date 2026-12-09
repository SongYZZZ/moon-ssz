# Cross-Backend Benchmarks

All numbers below were measured directly on Windows (local workstation, `moonc v0.10.9+6e6c44045`, `--release` builds, warm-start single process invocations via `cmd/main bench <iterations>`).

## Workload Definition

Each iteration of `cmd/main bench <N>` executes a full end-to-end Ethereum consensus pipeline:

1. Construct a `BeaconBlockHeader` (112 bytes, chaining the previous iteration's `state_root`).
2. SSZ encode (`ssz_encode`) and strict SSZ decode (`ssz_decode`).
3. Compute `hash_tree_root` on the decoded `BeaconBlockHeader`.
4. Compute sparse zero-hash `hash_tree_root` on `List[uint64, 2^40]` (limit = `1_099_511_627_776`, tree depth 38).
5. Generate a 2-target `MultiProof` (`gindices = [8, 11]`) and verify it against the header root (`verify_multi_proof`).

## Measured Warm Results (`--release`)

| Iterations | `native` (`main.exe`) | `js` (Node.js `main.js`) | `wasm-gc` (`moonrun main.wasm`) | Cross-Backend Hash Parity |
| ---: | ---: | ---: | ---: | --- |
| 200 | 55.37 ms | 141.37 ms | 74.59 ms | 100% identical JSON & roots |
| 1,000 | 122.97 ms | 296.43 ms | 133.32 ms | 100% identical JSON & roots |
| 5,000 | 572.23 ms | 901.82 ms | 413.55 ms | 100% identical JSON & roots |

At `N = 5,000` iterations (wall-clock including process startup):

- `wasm-gc`: **~12,090 full pipelines/sec** (~82.7 µs per iteration)
- `native`: **~8,738 full pipelines/sec** (~114.4 µs per iteration)
- `js`: **~5,544 full pipelines/sec** (~180.4 µs per iteration)

Note that every iteration includes a `List[uint64, 2^40]` Merkleization; thanks to `ZERO_HASHES[0..64]` sparse folding, computing a depth-38 `HashTreeRoot` completes in tens of microseconds with negligible memory overhead across all three targets.

## Reproducing Locally

```powershell
$env:MOON_HOME = "D:\Moonbit"
& D:\Moonbit\bin\moon.exe build --target native --release
& D:\Moonbit\bin\moon.exe build --target js --release
& D:\Moonbit\bin\moon.exe build --target wasm-gc --release
Measure-Command { & _build\native\release\build\cmd\main\main.exe bench 5000 }
Measure-Command { node _build\js\release\build\cmd\main\main.js bench 5000 }
Measure-Command { & D:\Moonbit\bin\moonrun.exe _build\wasm-gc\release\build\cmd\main\main.wasm bench 5000 }
```

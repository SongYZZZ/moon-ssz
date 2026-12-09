# Security Policy

## Scope & Threat Model

`SongYZZZ/moon-ssz` processes untrusted binary `.ssz` payloads, JSON inputs, and Merkle proofs (for example, in browser/Wasm light clients and offline audit verifiers). Security-critical invariants enforced by the library:

1. **No panics on untrusted input**: all public APIs return `Result[T, SszError]`; internal `raise` errors are caught at public boundaries and converted into structured `SszError` diagnostics with stage, kind, byte offset, and path.
2. **Strict canonical decoding**: rejects non-canonical booleans (`0x02..0xff`), non-monotonic or out-of-bounds offset tables, misaligned first offsets, trailing garbage bytes, set unused high bits in `Bitvector`, missing sentinel bits or trailing zero bytes in `Bitlist`, invalid `Union` selectors, and invalid `StableContainer` active-field bits.
3. **Resource budgets (`SszBudget`)**: bounds input byte length (`max_bytes`), schema/value nesting depth (`max_depth`), list element counts (`max_list_elements`), proof node counts (`max_proof_nodes`), and generalized index depth (`max_gindex_depth <= 62`). Callers handling untrusted data in browser or Wasm environments should prefer `SszBudget::strict()` or tighter custom budgets.
4. **Checked `UInt64` Gindex arithmetic**: every shift, child derivation, and concatenation checks depth bounds before bit manipulation to prevent silent integer overflow.
5. **Sparse zero-hash Merkleization**: large `List` limits (such as `2^40`) never allocate dense zero subtrees, preventing OOM denial-of-service.
6. **Pure MoonBit, zero C FFI**: eliminates C memory-safety bugs across `native`, `js`, and `wasm-gc`.

## Reporting a Vulnerability

If you discover a consensus divergence, proof verification bypass, crash/panic on malformed input, or resource-exhaustion bug:

- Please open a private security advisory on GitHub at `https://github.com/SongYZZZ/moon-ssz/security/advisories/new` (or report minimal reproduction bytes and schema without exploiting live networks).
- Include the library version (`library_version()`), target backend (`native`, `js`, or `wasm-gc`), schema JSON, and hex-encoded input triggering the issue.

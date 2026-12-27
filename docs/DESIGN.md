# Architecture & Design (`SongYZZZ/moon-ssz`)

## 1. Layered Module Layout

`SongYZZZ/moon-ssz` (`v0.3.0`) is organized as a single dependency-free root library package plus a thin cross-target CLI entrypoint (`cmd/main/`) and 11 standalone example packages (`examples/*/`).

```text
  cmd/main/ (thin entrypoint + target-specific cli_exit_*.mbt)
       |
       v
  cli.mbt (pure run_cli dispatcher -> JSON, 14 commands)
       |
       +--> schema_dsl.mbt / json_codec.mbt (Schema DSL & JSON interchange)
       +--> codec.mbt / slice.mbt (canonical SSZ codec + zero-full-decode slice & patch)
       +--> merkle.mbt (sparse zero-hash HashTreeRoot & EIP-7916 progressive tree)
       +--> gindex.mbt / proof.mbt (checked UInt64 Gindex, Single-Proof & Multi-Proof)
       +--> path.mbt / cache.mbt (Path-to-Gindex, typed path proof verifiers & MerkleCache)
       |
       v
  schema.mbt / value.mbt / sha256.mbt / uint256.mbt / hex.mbt / budget.mbt / error.mbt
```

## 2. Error Architecture

- Internal functions use MoonBit `raise` with a single package error type `pub suberror SszError(SszErrorStage, SszErrorKind, Int, String, String)`.
- Every public entry point catches internal raises and returns `Result[T, SszError]`. Public functions never panic or unwrap on untrusted inputs.
- Errors record 5 fields: `stage`, `kind`, `byte_offset`, `path`, and `message`, with both human-readable (`to_display()`) and machine-readable (`to_json()`) renderers.

## 3. Sparse Zero-Hash Merkleization

Naive SSZ Merkleization pads a `List[T, limit]` to `next_power_of_two(limit)` chunks, which would allocate over $10^{12}$ chunks for `limit = 2^40`.

`merkle.mbt` avoids empty subtree allocation completely:

1. `sha256.mbt` lazily computes and caches `ZERO_HASHES[0..64]`, where `ZERO_HASHES[0]` is 32 zero bytes and `ZERO_HASHES[d] = sha256(ZERO_HASHES[d-1] || ZERO_HASHES[d-1])`.
2. `merkleize_sparse_inner` folds only the populated prefix at each layer. Whenever a layer has odd length, the trailing left node is paired with `ZERO_HASHES[layer]`.
3. `resolve_node_by_bits` short-circuits any subtree whose starting leaf index exceeds the populated length directly to `ZERO_HASHES[sub_depth]`.

This achieves $O(n + \log L)$ time and $O(n)$ memory for both `hash_tree_root` and Single/Multi-Proof extraction.

## 4. Multi-Proof Algorithm & Overlap Safety

`get_helper_indices` computes the minimal helper node set as `(union of branch indices) \ (union of ancestor path indices)` sorted in strictly descending order.

During verification (`calculate_multi_merkle_root_with_budget`), nodes are folded bottom-up by repeatedly selecting the largest active generalized index `k > 1`, pairing with `k ^ 1`, and storing the parent hash at `k >> 1`. If `k >> 1` was already provided as a target leaf (ancestor/descendant overlap), the verifier checks exact 32-byte equality and rejects any inconsistent overlap with `InvalidProof`.

## 5. Incremental `MerkleCache`

`MerkleCache` materializes the full top-level binary tree (`layers[0..depth]`) for a `Container`. Updating field `i` recomputes only `hash_tree_root(field_i)` plus `depth` SHA-256 pairs along the spine to `layers[depth][0]`, and `prove_field` extracts the sibling branch directly from `layers[level][pos ^ 1]` in $O(\log N)$ without re-hashing sibling fields.

## 6. Cross-Target CLI Parity

`cmd/main/` separates pure dispatch (`@ssz.run_cli`) from runtime glue:

- `strip_program_name` normalizes `argv` across `native`/`wasm-gc` (`[exe, ...]`) and `js` (`[node, script.js, ...]`).
- Target-conditional `cli_exit_{native,js,wasm,fallback}.mbt` maps JSON errors (`{"ok":false,...}`) to exit code `1` identically across all three backends.

///|
fn main {
  println(
    "=== Example 11: Zero-Full-Decode SSZ Slicing, Variable-Delta Patching & Typed Path Proof Verification ===",
  )
  let tx_ty = @ssz.ssz_container("ExecutionEnvelope", [
    @ssz.ssz_field("slot", @ssz.ssz_uint64()),
    @ssz.ssz_field("memo", @ssz.ssz_byte_list(64UL)),
    @ssz.ssz_field("flags", @ssz.ssz_bitvector(8)),
    @ssz.ssz_field("payloads", @ssz.ssz_list(@ssz.ssz_byte_list(64UL), 16UL)),
  ])
  let initial = @ssz.val_container([
    ("slot", @ssz.val_uint64(100UL)),
    ("memo", @ssz.val_bytes([b'\xaa', b'\xbb'])),
    (
      "flags",
      @ssz.val_bits([true, false, false, false, false, false, false, true]),
    ),
    (
      "payloads",
      @ssz.val_seq([
        @ssz.val_bytes([b'\x01']),
        @ssz.val_bytes([b'\x02', b'\x03']),
      ]),
    ),
  ])
  let raw = match @ssz.ssz_encode(tx_ty, initial) {
    Ok(b) => b
    Err(e) => abort(e.to_display())
  }
  // Patch variable field `memo` (growing from 2B to 5B -> shifts trailing variable offset!)
  // and flip `flags[2]` directly on raw SSZ bytes without full container deserialization
  let p1 = match
    @ssz.ssz_patch_by_path(
      tx_ty,
      raw,
      "memo",
      @ssz.val_bytes([b'\x10', b'\x20', b'\x30', b'\x40', b'\x50']),
    ) {
    Ok(b) => b
    Err(e) => abort(e.to_display())
  }
  let p2 = match
    @ssz.ssz_patch_by_path(tx_ty, p1, "flags[2]", @ssz.val_bool(true)) {
    Ok(b) => b
    Err(e) => abort(e.to_display())
  }
  let flag2 = match @ssz.ssz_decode_by_path(tx_ty, p2, "flags[2]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let decoded = match @ssz.ssz_decode(tx_ty, p2) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let root = match @ssz.hash_tree_root(tx_ty, decoded) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let paths = ["slot", "memo", "payloads.__length__"]
  let mp = match @ssz.prove_paths(tx_ty, decoded, paths) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  let claimed = [
    @ssz.val_uint64(100UL),
    @ssz.val_bytes([b'\x10', b'\x20', b'\x30', b'\x40', b'\x50']),
    @ssz.val_uint64(2UL),
  ]
  let ok = match
    @ssz.verify_multi_proof_by_paths(tx_ty, paths, claimed, mp, root) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  println(
    "Patched bytes: \{raw.length()} -> \{p2.length()} | flags[2]=\{flag2.equal(@ssz.val_bool(true))} | typed MultiProof ok=\{ok}",
  )
}

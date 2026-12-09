///|
fn main {
  println("=== Example 5: Generalized-Index Single-Field Merkle Proof ===")
  let header_ty = @ssz.ssz_container("BeaconBlockHeader", [
    @ssz.ssz_field("slot", @ssz.ssz_uint64()),
    @ssz.ssz_field("proposer_index", @ssz.ssz_uint64()),
    @ssz.ssz_field("parent_root", @ssz.ssz_byte_vector(32)),
    @ssz.ssz_field("state_root", @ssz.ssz_byte_vector(32)),
    @ssz.ssz_field("body_root", @ssz.ssz_byte_vector(32)),
  ])
  let state_root = @ssz.zero_bytes(32)
  state_root[0] = b'\xca'
  state_root[1] = b'\xfe'
  let hdr = @ssz.val_container([
    ("slot", @ssz.val_uint64(8_888_888UL)),
    ("proposer_index", @ssz.val_uint64(404UL)),
    ("parent_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
    ("state_root", @ssz.val_bytes(state_root)),
    ("body_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
  ])
  let root = match @ssz.hash_tree_root(header_ty, hdr) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  // Field 3 (state_root) in 5-field container (padded to 8 leaves) -> gindex 11
  match @ssz.create_single_proof(header_ty, hdr, 11UL) {
    Ok(proof) => {
      println("Root: \{@ssz.bytes_to_hex(root)}")
      println(
        "Proof gindex: \{proof.gindex}, branch depth: \{proof.branch.length()}",
      )
      println("Leaf: \{@ssz.bytes_to_hex(proof.leaf)}")
      match @ssz.verify_single_proof(proof, root) {
        Ok(valid) => println("Verification passed: \{valid}")
        Err(e) => println("Verify error: \{e.to_display()}")
      }
    }
    Err(e) => println("Prove error: \{e.to_display()}")
  }
}

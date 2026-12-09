///|
fn main {
  println("=== Example 7: Path-to-Gindex Compiler & End-to-End Proof ===")
  let validator_ty = @ssz.ssz_container("Validator", [
    @ssz.ssz_field("pubkey", @ssz.ssz_byte_vector(48)),
    @ssz.ssz_field("effective_balance", @ssz.ssz_uint64()),
    @ssz.ssz_field("slashed", @ssz.ssz_bool()),
  ])
  let state_ty = @ssz.ssz_container("BeaconStateLite", [
    @ssz.ssz_field("slot", @ssz.ssz_uint64()),
    @ssz.ssz_field("validators", @ssz.ssz_list(validator_ty, 1_048_576UL)),
  ])
  let paths : Array[String] = [
    "slot", "validators.__length__", "validators[2].effective_balance", "validators[2].pubkey[0]",
  ]
  for p in paths {
    match @ssz.compile_path(state_ty, p) {
      Ok(g) => {
        let d = match @ssz.get_generalized_index_length(g) {
          Ok(v) => v
          Err(_) => 0
        }
        println("  path '\{p}' -> gindex=\{g} (depth=\{d})")
      }
      Err(e) => println("  path '\{p}' error: \{e.to_display()}")
    }
  }
  let v_entry = @ssz.val_container([
    ("pubkey", @ssz.val_bytes(@ssz.zero_bytes(48))),
    ("effective_balance", @ssz.val_uint64(32_000_000_000UL)),
    ("slashed", @ssz.val_bool(false)),
  ])
  let st = @ssz.val_container([
    ("slot", @ssz.val_uint64(777UL)),
    ("validators", @ssz.val_seq([v_entry, v_entry, v_entry])),
  ])
  let root = match @ssz.hash_tree_root(state_ty, st) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  match @ssz.prove_by_path(state_ty, st, "validators[2].effective_balance") {
    Ok(proof) =>
      match @ssz.verify_single_proof(proof, root) {
        Ok(valid) =>
          println("Verified validators[2].effective_balance proof: \{valid}")
        Err(e) => println("Verify error: \{e.to_display()}")
      }
    Err(e) => println("Prove error: \{e.to_display()}")
  }
}

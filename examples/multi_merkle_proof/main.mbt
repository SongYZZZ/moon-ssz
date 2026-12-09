///|
fn main {
  println(
    "=== Example 6: Minimal-Branch Merkle Multi-Proof (Differing Depths) ===",
  )
  let validator_ty = @ssz.ssz_container("Validator", [
    @ssz.ssz_field("pubkey", @ssz.ssz_byte_vector(48)),
    @ssz.ssz_field("effective_balance", @ssz.ssz_uint64()),
    @ssz.ssz_field("slashed", @ssz.ssz_bool()),
  ])
  let state_ty = @ssz.ssz_container("MiniState", [
    @ssz.ssz_field("slot", @ssz.ssz_uint64()),
    @ssz.ssz_field("genesis_time", @ssz.ssz_uint64()),
    @ssz.ssz_field("validators", @ssz.ssz_list(validator_ty, 16UL)),
    @ssz.ssz_field("finalized_root", @ssz.ssz_byte_vector(32)),
  ])
  let pk = @ssz.zero_bytes(48)
  pk[0] = b'\xaa'
  let st = @ssz.val_container([
    ("slot", @ssz.val_uint64(123456UL)),
    ("genesis_time", @ssz.val_uint64(1606824023UL)),
    (
      "validators",
      @ssz.val_seq([
        @ssz.val_container([
          ("pubkey", @ssz.val_bytes(pk)),
          ("effective_balance", @ssz.val_uint64(32_000_000_000UL)),
          ("slashed", @ssz.val_bool(false)),
        ]),
      ]),
    ),
    ("finalized_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
  ])
  let root = match @ssz.hash_tree_root(state_ty, st) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  // Prove 3 fields at differing depths: slot (depth 2), validators.__length__ (depth 3), validators[0].effective_balance (depth 9)
  let paths : Array[String] = [
    "slot", "validators.__length__", "validators[0].effective_balance",
  ]
  match @ssz.prove_paths(state_ty, st, paths) {
    Ok(mp) => {
      println("State root: \{@ssz.bytes_to_hex(root)}")
      println(
        "Target gindices: \{mp.gindices.length()}, minimal helper hashes: \{mp.helpers.length()}",
      )
      match @ssz.verify_multi_proof(mp, root) {
        Ok(valid) => println("Multi-Proof verification passed: \{valid}")
        Err(e) => println("Verify error: \{e.to_display()}")
      }
    }
    Err(e) => println("Multi-Proof error: \{e.to_display()}")
  }
}

///|
fn main {
  println(
    "=== Example 9: EIP-7495 StableContainer & EIP-7916 ProgressiveList ===",
  )
  let tx_ty = @ssz.ssz_stable_container(
    "StableTx",
    [
      @ssz.ssz_field("nonce", @ssz.ssz_uint64()),
      @ssz.ssz_field("memo", @ssz.ssz_byte_list(64UL)),
      @ssz.ssz_field("tags", @ssz.ssz_progressive_list(@ssz.ssz_uint64())),
    ],
    8,
  )
  let tx = @ssz.val_stable_container([
    ("nonce", Some(@ssz.val_uint64(7UL))),
    ("memo", None),
    (
      "tags",
      Some(
        @ssz.val_seq([
          @ssz.val_uint64(10UL),
          @ssz.val_uint64(20UL),
          @ssz.val_uint64(30UL),
        ]),
      ),
    ),
  ])
  match @ssz.ssz_encode(tx_ty, tx) {
    Ok(raw) => {
      println("StableTx SSZ (\{raw.length()} B): \{@ssz.bytes_to_hex(raw)}")
      match @ssz.ssz_decode(tx_ty, raw) {
        Ok(dec) => println("Round-trip equal: \{dec.equal(tx)}")
        Err(e) => println("Decode error: \{e.to_display()}")
      }
    }
    Err(e) => println("Encode error: \{e.to_display()}")
  }
  match @ssz.hash_tree_root(tx_ty, tx) {
    Ok(root) => {
      println("StableTx HashTreeRoot: \{@ssz.bytes_to_hex(root)}")
      match
        @ssz.prove_paths(tx_ty, tx, [
          "nonce", "__active_fields__", "tags.__length__",
        ]) {
        Ok(mp) =>
          match @ssz.verify_multi_proof(mp, root) {
            Ok(ok) => println("EIP-7495/7916 Multi-Proof verified: \{ok}")
            Err(e) => println("Verify error: \{e.to_display()}")
          }
        Err(e) => println("Prove error: \{e.to_display()}")
      }
    }
    Err(e) => println("HTR error: \{e.to_display()}")
  }
}

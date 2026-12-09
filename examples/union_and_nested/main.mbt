///|
fn main {
  println("=== Example 8: SSZ Union & Nested Variable-Size List[Container] ===")
  let op_ty = @ssz.ssz_container("Operation", [
    @ssz.ssz_field("kind", @ssz.ssz_uint8()),
    @ssz.ssz_field(
      "payload",
      @ssz.ssz_union([
        None,
        Some(@ssz.ssz_uint64()),
        Some(@ssz.ssz_byte_list(64UL)),
      ]),
    ),
  ])
  let batch_ty = @ssz.ssz_list(op_ty, 32UL)
  let batch = @ssz.val_seq([
    @ssz.val_container([
      ("kind", @ssz.val_uint8(0)),
      ("payload", @ssz.val_union(0, None)),
    ]),
    @ssz.val_container([
      ("kind", @ssz.val_uint8(1)),
      ("payload", @ssz.val_union(1, Some(@ssz.val_uint64(9999UL)))),
    ]),
    @ssz.val_container([
      ("kind", @ssz.val_uint8(2)),
      (
        "payload",
        @ssz.val_union(
          2,
          Some(@ssz.val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef'])),
        ),
      ),
    ]),
  ])
  match @ssz.ssz_encode(batch_ty, batch) {
    Ok(raw) => {
      println(
        "Encoded List[Operation] (\{raw.length()} B): \{@ssz.bytes_to_hex(raw)}",
      )
      match @ssz.ssz_decode(batch_ty, raw) {
        Ok(dec) => println("Decoded round-trip equal: \{dec.equal(batch)}")
        Err(e) => println("Decode error: \{e.to_display()}")
      }
      match @ssz.hash_tree_root(batch_ty, batch) {
        Ok(r) => println("HashTreeRoot: \{@ssz.bytes_to_hex(r)}")
        Err(e) => println("HTR error: \{e.to_display()}")
      }
    }
    Err(e) => println("Encode error: \{e.to_display()}")
  }
}

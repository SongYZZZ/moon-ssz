///|
fn main {
  println("=== Example 2: Bitvector & Bitlist Sentinel Encoding ===")
  let bv_schema = @ssz.ssz_bitvector(10)
  let bv_val = @ssz.val_bits([
    true, false, true, true, false, false, false, false, true, false,
  ])
  match @ssz.ssz_encode(bv_schema, bv_val) {
    Ok(bs) => println("Bitvector[10] SSZ: \{@ssz.bytes_to_hex(bs)}")
    Err(e) => println("Bitvector error: \{e.to_display()}")
  }
  let bl_schema = @ssz.ssz_bitlist(16UL)
  let bl_val = @ssz.val_bits([true, false, true, false, true])
  match @ssz.ssz_encode(bl_schema, bl_val) {
    Ok(bs) => {
      println("Bitlist[16] (5 bits + sentinel) SSZ: \{@ssz.bytes_to_hex(bs)}")
      match @ssz.hash_tree_root(bl_schema, bl_val) {
        Ok(root) =>
          println("Bitlist[16] HashTreeRoot: \{@ssz.bytes_to_hex(root)}")
        Err(e) => println("HTR error: \{e.to_display()}")
      }
    }
    Err(e) => println("Bitlist error: \{e.to_display()}")
  }
  // Demonstrate strict rejection of trailing-zero malformed bitlist
  match @ssz.ssz_decode(bl_schema, [b'\x05', b'\x00']) {
    Ok(_) => println("Unexpected success on malformed bitlist")
    Err(e) => println("Rejected malformed bitlist: \{e.to_display()}")
  }
}

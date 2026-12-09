///|
fn main {
  println(
    "=== Example 4: Sparse O(log limit) HashTreeRoot on List[uint64, 2^40] ===",
  )
  let limit_2_40 : UInt64 = 1_099_511_627_776UL
  let ty = @ssz.ssz_list(@ssz.ssz_uint64(), limit_2_40)
  let val = @ssz.val_seq([
    @ssz.val_uint64(100UL),
    @ssz.val_uint64(200UL),
    @ssz.val_uint64(300UL),
    @ssz.val_uint64(400UL),
  ])
  println("Schema: \{ty.to_string()}")
  println(
    "Chunk limit: \{ty.chunk_count()} (depth \{@ssz.merkle_tree_depth(ty.chunk_count())})",
  )
  match @ssz.hash_tree_root(ty, val) {
    Ok(root) => println("Sparse HashTreeRoot: \{@ssz.bytes_to_hex(root)}")
    Err(e) => println("Error: \{e.to_display()}")
  }
}

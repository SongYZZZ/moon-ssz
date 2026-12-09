///|
fn main {
  println(
    "=== Example 3: Ethereum BeaconBlockHeader & Checkpoint HashTreeRoot ===",
  )
  let checkpoint_ty = @ssz.ssz_container("Checkpoint", [
    @ssz.ssz_field("epoch", @ssz.ssz_uint64()),
    @ssz.ssz_field("root", @ssz.ssz_byte_vector(32)),
  ])
  let cp_root_bytes = @ssz.zero_bytes(32)
  cp_root_bytes[0] = b'\x11'
  cp_root_bytes[31] = b'\xee'
  let checkpoint = @ssz.val_container([
    ("epoch", @ssz.val_uint64(320000UL)),
    ("root", @ssz.val_bytes(cp_root_bytes)),
  ])
  match @ssz.hash_tree_root(checkpoint_ty, checkpoint) {
    Ok(r) => println("Checkpoint HashTreeRoot: \{@ssz.bytes_to_hex(r)}")
    Err(e) => println("Error: \{e.to_display()}")
  }
  let header_ty = @ssz.ssz_container("BeaconBlockHeader", [
    @ssz.ssz_field("slot", @ssz.ssz_uint64()),
    @ssz.ssz_field("proposer_index", @ssz.ssz_uint64()),
    @ssz.ssz_field("parent_root", @ssz.ssz_byte_vector(32)),
    @ssz.ssz_field("state_root", @ssz.ssz_byte_vector(32)),
    @ssz.ssz_field("body_root", @ssz.ssz_byte_vector(32)),
  ])
  let header = @ssz.val_container([
    ("slot", @ssz.val_uint64(10_240_000UL)),
    ("proposer_index", @ssz.val_uint64(512UL)),
    ("parent_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
    ("state_root", @ssz.val_bytes(cp_root_bytes)),
    ("body_root", @ssz.val_bytes(@ssz.zero_bytes(32))),
  ])
  match @ssz.ssz_encode(header_ty, header) {
    Ok(ssz) => println("BeaconBlockHeader SSZ size: \{ssz.length()} bytes")
    Err(e) => println("Encode error: \{e.to_display()}")
  }
  match @ssz.hash_tree_root(header_ty, header) {
    Ok(r) => println("BeaconBlockHeader HashTreeRoot: \{@ssz.bytes_to_hex(r)}")
    Err(e) => println("HTR error: \{e.to_display()}")
  }
}

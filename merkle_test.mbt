///|
fn must_root(ty : SszType, val : SszValue) -> Array[Byte] {
  match hash_tree_root(ty, val) {
    Ok(r) => r
    Err(e) => abort("must_root failed: \{e.to_display()}")
  }
}

///|
test "basic types hash_tree_root matches 32-byte zero-padded LE bytes" {
  let r_bool = must_root(ssz_bool(), val_bool(true))
  inspect(
    bytes_to_hex(r_bool),
    content="0x0100000000000000000000000000000000000000000000000000000000000000",
  )
  let r_u64 = must_root(ssz_uint64(), val_uint64(0x0102030405060708UL))
  inspect(
    bytes_to_hex(r_u64),
    content="0x0807060504030201000000000000000000000000000000000000000000000000",
  )
}

///|
test "BeaconBlockHeader zero container hash_tree_root" {
  // 5 fields -> padded to 8 leaves (depth 3). All zero -> ZERO_HASHES[3].
  let header_ty = ssz_container("BeaconBlockHeader", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
  ])
  let zero_hdr = match default_value(header_ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let root = must_root(header_ty, zero_hdr)
  let z3 = match zero_hash(3) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(root, z3),
    msg="all-zero 5-field container root must equal ZERO_HASHES[3]",
  )
}

///|
test "sparse List[uint64, 2^40] hash_tree_root runs instantly without OOM" {
  // limit = 2^40 = 1_099_511_627_776 uint64 elements -> 2^38 chunks -> depth 38
  let huge_limit : UInt64 = 1_099_511_627_776UL
  let ty = ssz_list(ssz_uint64(), huge_limit)
  // Empty list: data_root = ZERO_HASHES[38], mixed with length 0
  let r_empty = must_root(ty, val_seq([]))
  let z38 = match zero_hash(38) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  let expected_empty = match mix_in_length(z38, 0UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(r_empty, expected_empty),
    msg="sparse empty 2^40 list root mismatch",
  )
  // Single element [42]: chunk 0 = 42 LE padded to 32 bytes, folded with ZERO_HASHES[0..37], mixed with len=1
  let r_one = must_root(ty, val_seq([val_uint64(42UL)]))
  let mut manual = u64_to_chunk(42UL)
  for d = 0; d < 38; d = d + 1 {
    let zd = match zero_hash(d) {
      Ok(h) => h
      Err(e) => abort(e.to_display())
    }
    manual = match sha256_pair(manual, zd) {
      Ok(h) => h
      Err(e) => abort(e.to_display())
    }
  }
  let expected_one = match mix_in_length(manual, 1UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(r_one, expected_one),
    msg="sparse 1-elem 2^40 list root mismatch",
  )
}

///|
test "Bitlist hash_tree_root excludes sentinel bit and mixes in bit length" {
  // Bitlist[8] with [true, false, true] (3 bits -> 0b00000101 = 0x05, NO sentinel bit!)
  let ty = ssz_bitlist(8UL)
  let root = must_root(ty, val_bits([true, false, true]))
  let chunk = zero_bytes(32)
  chunk[0] = b'\x05'
  let expected = match mix_in_length(chunk, 3UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(root, expected),
    msg="Bitlist hash_tree_root mismatch",
  )
}

///|
test "Union hash_tree_root mixes value root with selector" {
  let ty = ssz_union([None, Some(ssz_uint64())])
  let r0 = must_root(ty, val_union(0, None))
  let exp0 = match mix_in_selector(zero_bytes(32), 0) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(r0, exp0), msg="Union None root mismatch")
  let r1 = must_root(ty, val_union(1, Some(val_uint64(99UL))))
  let exp1 = match mix_in_selector(u64_to_chunk(99UL), 1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(r1, exp1), msg="Union Some root mismatch")
}

///|
test "merkle_tree_depth edge cases" {
  inspect(merkle_tree_depth(0UL), content="0")
  inspect(merkle_tree_depth(1UL), content="0")
  inspect(merkle_tree_depth(2UL), content="1")
  inspect(merkle_tree_depth(3UL), content="2")
  inspect(merkle_tree_depth(4UL), content="2")
  inspect(merkle_tree_depth(5UL), content="3")
  inspect(merkle_tree_depth(1_099_511_627_776UL), content="40")
}

///|
test "get_merkle_node resolves root, container fields, and list length chunk" {
  let ty = ssz_container("Pair", [
    ssz_field("id", ssz_uint64()),
    ssz_field("items", ssz_list(ssz_uint64(), 16UL)),
  ])
  let v = val_container([
    ("id", val_uint64(123UL)),
    ("items", val_seq([val_uint64(7UL), val_uint64(8UL)])),
  ])
  let root = must_root(ty, v)
  // gindex 1 = root, 2 = id, 3 = items root, 7 = items.__length__
  match get_merkle_node(ty, v, 1UL) {
    Ok(n) => assert_true(bytes_equal(n, root), msg="gindex 1 == root")
    Err(e) => abort(e.to_display())
  }
  match get_merkle_node(ty, v, 2UL) {
    Ok(n) =>
      assert_true(bytes_equal(n, u64_to_chunk(123UL)), msg="gindex 2 == id")
    Err(e) => abort(e.to_display())
  }
  match get_merkle_node(ty, v, 7UL) {
    Ok(n) =>
      assert_true(bytes_equal(n, u64_to_chunk(2UL)), msg="gindex 7 == len(2)")
    Err(e) => abort(e.to_display())
  }
}

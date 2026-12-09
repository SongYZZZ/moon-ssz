// Comprehensive SSZ conformance, edge-case, proof, and error-contract tests.

///|
test "conformance: uint8 boundary values 0, 1, 127, 128, 255" {
  for v in [0, 1, 127, 128, 255] {
    let enc = must_encode(ssz_uint8(), val_uint8(v))
    inspect(enc.length(), content="1")
    assert_true(must_decode(ssz_uint8(), enc).equal(val_uint8(v)))
  }
}

///|
test "conformance: uint8 rejects out-of-range values on encode" {
  match ssz_encode(ssz_uint8(), val_uint8(-1)) {
    Ok(_) => assert_true(false, msg="-1 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
  match ssz_encode(ssz_uint8(), val_uint8(256)) {
    Ok(_) => assert_true(false, msg="256 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
}

///|
test "conformance: uint16 boundary values and endianness" {
  inspect(
    bytes_to_hex(must_encode(ssz_uint16(), val_uint16(0))),
    content="0x0000",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint16(), val_uint16(1))),
    content="0x0100",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint16(), val_uint16(256))),
    content="0x0001",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint16(), val_uint16(65535))),
    content="0xffff",
  )
  expect_decode_err_kind(ssz_uint16(), [b'\x00'], "TruncatedInput")
  expect_decode_err_kind(
    ssz_uint16(),
    [b'\x00', b'\x00', b'\x00'],
    "TrailingBytes",
  )
}

///|
test "conformance: uint32 boundary values and endianness" {
  inspect(
    bytes_to_hex(must_encode(ssz_uint32(), val_uint32(0U))),
    content="0x00000000",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint32(), val_uint32(1U))),
    content="0x01000000",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint32(), val_uint32(0xdeadbeefU))),
    content="0xefbeadde",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint32(), val_uint32(0xffffffffU))),
    content="0xffffffff",
  )
  expect_decode_err_kind(ssz_uint32(), zero_bytes(3), "TruncatedInput")
  expect_decode_err_kind(ssz_uint32(), zero_bytes(5), "TrailingBytes")
}

///|
test "conformance: uint64 boundary values and endianness" {
  inspect(
    bytes_to_hex(must_encode(ssz_uint64(), val_uint64(0UL))),
    content="0x0000000000000000",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint64(), val_uint64(0xffffffffffffffffUL))),
    content="0xffffffffffffffff",
  )
  expect_decode_err_kind(ssz_uint64(), zero_bytes(7), "TruncatedInput")
  expect_decode_err_kind(ssz_uint64(), zero_bytes(9), "TrailingBytes")
}

///|
test "conformance: uint128 boundary parsing and comparisons" {
  let a = match UInt128::parse("0x0") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let b = match UInt128::parse("18446744073709551616") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  assert_true(a.is_zero())
  assert_true(b.lo == 0UL && b.hi == 1UL)
  assert_true(a.compare(b) < 0)
  assert_true(b.compare(a) > 0)
  assert_true(b.compare(b) == 0)
  expect_decode_err_kind(ssz_uint128(), zero_bytes(15), "TruncatedInput")
  expect_decode_err_kind(ssz_uint128(), zero_bytes(17), "TrailingBytes")
}

///|
test "conformance: uint256 limb ordering and edge comparisons" {
  let w0 = UInt256::from_limbs(1UL, 0UL, 0UL, 0UL)
  let w1 = UInt256::from_limbs(0UL, 1UL, 0UL, 0UL)
  let w2 = UInt256::from_limbs(0UL, 0UL, 1UL, 0UL)
  let w3 = UInt256::from_limbs(0UL, 0UL, 0UL, 1UL)
  assert_true(w0.compare(w1) < 0)
  assert_true(w1.compare(w2) < 0)
  assert_true(w2.compare(w3) < 0)
  assert_true(w3.compare(w0) > 0)
  assert_true(UInt256::zero().to_decimal() == "0")
  expect_decode_err_kind(ssz_uint256(), zero_bytes(31), "TruncatedInput")
  expect_decode_err_kind(ssz_uint256(), zero_bytes(33), "TrailingBytes")
}

///|
test "conformance: ByteVector exact lengths 1, 20, 32, 48, 96" {
  for n in [1, 20, 32, 48, 96] {
    let ty = ssz_byte_vector(n)
    let bs = zero_bytes(n)
    bs[0] = b'\x42'
    bs[n - 1] = b'\x99'
    let enc = must_encode(ty, val_bytes(bs))
    assert_true(bytes_equal(enc, bs))
    assert_true(must_decode(ty, enc).equal(val_bytes(bs)))
    expect_decode_err_kind(ty, zero_bytes(n - 1), "TruncatedInput")
    expect_decode_err_kind(ty, zero_bytes(n + 1), "TrailingBytes")
  }
}

///|
test "conformance: ByteList empty, exact limit, and over-limit rejection" {
  let ty = ssz_byte_list(8UL)
  assert_true(must_decode(ty, []).equal(val_bytes([])))
  let max_v = zero_bytes(8)
  assert_true(must_decode(ty, max_v).equal(val_bytes(max_v)))
  expect_decode_err_kind(ty, zero_bytes(9), "LengthOutOfBounds")
  let ty0 = ssz_byte_list(0UL)
  assert_true(must_decode(ty0, []).equal(val_bytes([])))
  expect_decode_err_kind(ty0, [b'\x00'], "LengthOutOfBounds")
}

///|
test "conformance: Bitvector byte boundaries 1, 7, 8, 9, 16, 256, 257" {
  for n in [1, 7, 8, 9, 16, 256, 257] {
    let ty = ssz_bitvector(n)
    let bits : Array[Bool] = []
    for i = 0; i < n; i = i + 1 {
      bits.push(i % 3 == 0)
    }
    let enc = must_encode(ty, val_bits(bits))
    assert_true(enc.length() == (n + 7) / 8)
    assert_true(must_decode(ty, enc).equal(val_bits(bits)))
    let r = must_root(ty, val_bits(bits))
    inspect(r.length(), content="32")
  }
}

///|
test "conformance: Bitlist byte boundaries 0, 1, 7, 8, 9, 255, 256, 257" {
  let ty = ssz_bitlist(512UL)
  for n in [0, 1, 7, 8, 9, 255, 256, 257] {
    let bits : Array[Bool] = []
    for i = 0; i < n; i = i + 1 {
      bits.push(i % 2 == 1)
    }
    let enc = must_encode(ty, val_bits(bits))
    assert_true(enc.length() == n / 8 + 1)
    assert_true(must_decode(ty, enc).equal(val_bits(bits)))
    let r = must_root(ty, val_bits(bits))
    inspect(r.length(), content="32")
  }
}

///|
test "conformance: Bitlist limit=0 only accepts empty bitlist [0x01]" {
  let ty = ssz_bitlist(0UL)
  assert_true(must_decode(ty, [b'\x01']).equal(val_bits([])))
  expect_decode_err_kind(ty, [b'\x02'], "LengthOutOfBounds")
  expect_decode_err_kind(ty, [b'\x03'], "LengthOutOfBounds")
  expect_decode_err_kind(ty, [b'\x00'], "MissingSentinelBit")
}

///|
test "conformance: fixed Vector[uint32, 4] packs into single 32-byte chunk" {
  let ty = ssz_vector(ssz_uint32(), 4)
  inspect(ty.chunk_count(), content="1")
  let val = val_seq([
    val_uint32(1U),
    val_uint32(2U),
    val_uint32(3U),
    val_uint32(4U),
  ])
  let enc = must_encode(ty, val)
  inspect(enc.length(), content="16")
  let root = must_root(ty, val)
  // Single chunk = enc right-padded with 16 zero bytes
  let expected = zero_bytes(32)
  for i = 0; i < 16; i = i + 1 {
    expected[i] = enc[i]
  }
  assert_true(
    bytes_equal(root, expected),
    msg="Vector[uint32, 4] root == padded bytes",
  )
}

///|
test "conformance: fixed Vector[uint64, 5] spans two chunks" {
  let ty = ssz_vector(ssz_uint64(), 5)
  inspect(ty.chunk_count(), content="2")
  let val = val_seq([
    val_uint64(1UL),
    val_uint64(2UL),
    val_uint64(3UL),
    val_uint64(4UL),
    val_uint64(5UL),
  ])
  let enc = must_encode(ty, val)
  let chunks = pack_bytes(enc)
  inspect(chunks.length(), content="2")
  let manual = match sha256_pair(chunks[0], chunks[1]) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(must_root(ty, val), manual))
}

///|
test "conformance: fixed List[uint16, 10] rejects non-multiple byte length" {
  let ty = ssz_list(ssz_uint16(), 10UL)
  expect_decode_err_kind(ty, [b'\x01', b'\x02', b'\x03'], "TrailingBytes")
  expect_decode_err_kind(ty, zero_bytes(22), "LengthOutOfBounds")
}

///|
test "conformance: variable Vector[List[uint8, 4], 3] with empty elements" {
  let ty = ssz_vector(ssz_list(ssz_uint8(), 4UL), 3)
  let val = val_seq([val_seq([]), val_seq([val_uint8(7)]), val_seq([])])
  let enc = must_encode(ty, val)
  // Offsets: [12, 12, 13], body: [7] -> 13 bytes
  inspect(bytes_to_hex(enc), content="0x0c0000000c0000000d00000007")
  assert_true(must_decode(ty, enc).equal(val))
}

///|
test "conformance: variable List[ByteList[4], 4] with all empty items" {
  let ty = ssz_list(ssz_byte_list(4UL), 4UL)
  let val = val_seq([val_bytes([]), val_bytes([]), val_bytes([])])
  let enc = must_encode(ty, val)
  // Offsets: [12, 12, 12] -> 12 bytes
  inspect(bytes_to_hex(enc), content="0x0c0000000c0000000c000000")
  assert_true(must_decode(ty, enc).equal(val))
}

///|
test "conformance: variable List rejects count exceeding limit" {
  let ty = ssz_list(ssz_byte_list(4UL), 2UL)
  // 3 empty elements: offsets [12, 12, 12]
  let raw : Array[Byte] = [
    b'\x0c', b'\x00', b'\x00', b'\x00', b'\x0c', b'\x00', b'\x00', b'\x00', b'\x0c',
    b'\x00', b'\x00', b'\x00',
  ]
  expect_decode_err_kind(ty, raw, "LengthOutOfBounds")
}

///|
test "conformance: Container with 1 field has depth 0 and root equals field root" {
  let ty = ssz_container("SingleField", [ssz_field("only", ssz_uint64())])
  let v = val_container([("only", val_uint64(555UL))])
  assert_true(bytes_equal(must_root(ty, v), u64_to_chunk(555UL)))
  match compile_path(ty, "only") {
    Ok(g) => inspect(g, content="1")
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: Container with 2 fields hashes left and right directly" {
  let ty = ssz_container("Pair", [
    ssz_field("x", ssz_uint64()),
    ssz_field("y", ssz_uint64()),
  ])
  let v = val_container([("x", val_uint64(1UL)), ("y", val_uint64(2UL))])
  let manual = match sha256_pair(u64_to_chunk(1UL), u64_to_chunk(2UL)) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(must_root(ty, v), manual))
}

///|
test "conformance: Container with 3 fields pads 4th leaf with ZERO_HASHES[0]" {
  let ty = ssz_container("Triple", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_uint64()),
    ssz_field("c", ssz_uint64()),
  ])
  let v = val_container([
    ("a", val_uint64(10UL)),
    ("b", val_uint64(20UL)),
    ("c", val_uint64(30UL)),
  ])
  let left = match sha256_pair(u64_to_chunk(10UL), u64_to_chunk(20UL)) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  let right = match sha256_pair(u64_to_chunk(30UL), zero_bytes(32)) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  let manual = match sha256_pair(left, right) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(must_root(ty, v), manual))
}

///|
test "conformance: fixed Container rejects trailing bytes" {
  let ty = ssz_container("Fixed", [
    ssz_field("a", ssz_uint16()),
    ssz_field("b", ssz_uint16()),
  ])
  expect_decode_err_kind(
    ty,
    [b'\x01', b'\x00', b'\x02', b'\x00', b'\x00'],
    "TrailingBytes",
  )
}

///|
test "conformance: Container with variable field between fixed fields" {
  let ty = ssz_container("Sandwiched", [
    ssz_field("pre", ssz_uint8()),
    ssz_field("mid", ssz_byte_list(32UL)),
    ssz_field("post", ssz_uint16()),
  ])
  let v = val_container([
    ("pre", val_uint8(0x11)),
    ("mid", val_bytes([b'\xaa', b'\xbb', b'\xcc'])),
    ("post", val_uint16(0x2233)),
  ])
  let enc = must_encode(ty, v)
  // fixed part: 1 + 4 + 2 = 7; offset = 7 -> 0x11 07000000 3322 aabbcc
  inspect(bytes_to_hex(enc), content="0x11070000003322aabbcc")
  assert_true(must_decode(ty, enc).equal(v))
}

///|
test "conformance: Union with single non-None variant" {
  let ty = ssz_union([Some(ssz_uint32())])
  let v = val_union(0, Some(val_uint32(12345U)))
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="5")
  assert_true(must_decode(ty, enc).equal(v))
  let r = must_root(ty, v)
  let exp = match mix_in_selector(u64_to_chunk(12345UL), 0) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(r, exp))
}

///|
test "conformance: Union selector 127 boundary accepted and 128 rejected" {
  let variants : Array[SszType?] = []
  for _i = 0; _i < 128; _i = _i + 1 {
    variants.push(Some(ssz_uint8()))
  }
  let ty = ssz_union(variants)
  let v = val_union(127, Some(val_uint8(42)))
  let enc = must_encode(ty, v)
  inspect(bytes_to_hex(enc), content="0x7f2a")
  assert_true(must_decode(ty, enc).equal(v))
  expect_decode_err_kind(ty, [b'\x80', b'\x2a'], "InvalidUnionSelector")
  // 129 variants invalid schema
  variants.push(Some(ssz_uint8()))
  match validate_schema(ssz_union(variants), SszBudget::default()) {
    Ok(_) => assert_true(false, msg="129 union variants must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
}

///|
test "conformance: Union path compilation for __selector__ and variant subtree" {
  let inner = ssz_container("Payload", [
    ssz_field("x", ssz_uint64()),
    ssz_field("y", ssz_uint64()),
  ])
  let u = ssz_union([None, Some(inner)])
  match compile_path(u, "__selector__") {
    Ok(g) => inspect(g, content="3")
    Err(e) => abort(e.to_display())
  }
  match compile_path(u, "[1].y") {
    Ok(g) => inspect(g, content="5")
    Err(e) => abort(e.to_display())
  }
  let v = val_union(
    1,
    Some(val_container([("x", val_uint64(11UL)), ("y", val_uint64(22UL))])),
  )
  let root = must_root(u, v)
  let mp = match prove_paths(u, v, ["__selector__", "[1].y"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="union multi-proof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: gindex bit, child, parent, sibling identities across depths 1..20" {
  for d = 1; d <= 20; d = d + 1 {
    let left_most = 1UL << d
    let right_most = (1UL << (d + 1)) - 1UL
    match get_generalized_index_length(left_most) {
      Ok(l) => assert_true(l == d)
      Err(e) => abort(e.to_display())
    }
    match get_generalized_index_length(right_most) {
      Ok(l) => assert_true(l == d)
      Err(e) => abort(e.to_display())
    }
    match get_generalized_index_bit(left_most, 0) {
      Ok(b) => assert_true(!b)
      Err(e) => abort(e.to_display())
    }
    match get_generalized_index_bit(right_most, 0) {
      Ok(b) => assert_true(b)
      Err(e) => abort(e.to_display())
    }
    match get_generalized_index_parent(left_most) {
      Ok(p) =>
        match get_generalized_index_child(p, false) {
          Ok(c) => assert_true(c == left_most)
          Err(e) => abort(e.to_display())
        }
      Err(e) => abort(e.to_display())
    }
  }
}

///|
test "conformance: gindex root has no parent and no sibling" {
  match get_generalized_index_parent(1UL) {
    Ok(_) => assert_true(false, msg="root has no parent")
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
  match get_generalized_index_sibling(1UL) {
    Ok(_) => assert_true(false, msg="root has no sibling")
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
}

///|
test "conformance: gindex_from_chunk rejects out-of-range chunk_index" {
  match get_generalized_index_from_chunk(3, 7UL) {
    Ok(g) => inspect(g, content="15")
    Err(e) => abort(e.to_display())
  }
  match get_generalized_index_from_chunk(3, 8UL) {
    Ok(_) => assert_true(false, msg="chunk 8 >= 2^3 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
  match get_generalized_index_from_chunk(63, 0UL) {
    Ok(_) => assert_true(false, msg="depth 63 must overflow")
    Err(e) => inspect(e.kind().to_string(), content="GindexOverflow")
  }
}

///|
test "conformance: concat_generalized_indices associativity and identity" {
  match concat_generalized_indices([]) {
    Ok(g) => inspect(g, content="1")
    Err(e) => abort(e.to_display())
  }
  match concat_generalized_indices([1UL, 5UL, 1UL]) {
    Ok(g) => inspect(g, content="5")
    Err(e) => abort(e.to_display())
  }
  let ab = match concat_generalized_indices([6UL, 5UL]) {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  let abc1 = match concat_generalized_indices([ab, 7UL]) {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  let abc2 = match concat_generalized_indices([6UL, 5UL, 7UL]) {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  assert_true(abc1 == abc2)
}

///|
test "conformance: SingleProof at root gindex 1 has empty branch" {
  let ty = ssz_uint64()
  let v = val_uint64(123456UL)
  let root = must_root(ty, v)
  let p = match create_single_proof(ty, v, 1UL) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  inspect(p.branch.length(), content="0")
  assert_true(bytes_equal(p.leaf, root))
  match verify_single_proof(p, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: SingleProof rejects wrong branch length and bad leaf size" {
  match calculate_merkle_root(zero_bytes(31), [], 1UL) {
    Ok(_) => assert_true(false, msg="31-byte leaf must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
  match calculate_merkle_root(zero_bytes(32), [], 4UL) {
    Ok(_) => assert_true(false, msg="empty branch for depth 2 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
  match calculate_merkle_root(zero_bytes(32), [zero_bytes(16)], 2UL) {
    Ok(_) => assert_true(false, msg="16-byte sibling must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
}

///|
test "conformance: MultiProof rejects empty indices, mismatched lengths, conflicting duplicates" {
  match calculate_multi_merkle_root([], [], []) {
    Ok(_) => assert_true(false, msg="empty multiproof must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
  match calculate_multi_merkle_root([zero_bytes(32)], [], [4UL, 5UL]) {
    Ok(_) => assert_true(false, msg="leaves/indices mismatch must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
  // Conflicting duplicate gindex 2 with two different leaves
  let a = u64_to_chunk(1UL)
  let b = u64_to_chunk(2UL)
  match calculate_multi_merkle_root([a, b], [zero_bytes(32)], [2UL, 2UL]) {
    Ok(_) => assert_true(false, msg="conflicting duplicate gindex must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
}

///|
test "conformance: MultiProof identical duplicate gindex is consistent and verifies" {
  let ty = ssz_container("Pair", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_uint64()),
  ])
  let v = val_container([("a", val_uint64(10UL)), ("b", val_uint64(20UL))])
  let root = must_root(ty, v)
  let mp = match create_multi_proof(ty, v, [2UL, 2UL]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: MultiProof proving all leaves of a 4-field container needs 0 helpers" {
  let ty = ssz_container("Quad", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_uint64()),
    ssz_field("c", ssz_uint64()),
    ssz_field("d", ssz_uint64()),
  ])
  let v = val_container([
    ("a", val_uint64(1UL)),
    ("b", val_uint64(2UL)),
    ("c", val_uint64(3UL)),
    ("d", val_uint64(4UL)),
  ])
  let root = must_root(ty, v)
  let mp = match create_multi_proof(ty, v, [4UL, 5UL, 6UL, 7UL]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  inspect(mp.helpers.length(), content="0")
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: MultiProof on sparse List[Container, 2^40] proves item 0 and length" {
  let item_ty = ssz_container("Entry", [
    ssz_field("id", ssz_uint64()),
    ssz_field("tag", ssz_uint32()),
  ])
  let list_ty = ssz_list(item_ty, 1_099_511_627_776UL)
  let list_val = val_seq([
    val_container([("id", val_uint64(777UL)), ("tag", val_uint32(99U))]),
  ])
  let root = must_root(list_ty, list_val)
  let mp = match
    prove_paths(list_ty, list_val, ["[0].id", "[0].tag", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  // Notice: [0].id and [0].tag are siblings, so they share the 40-step zero-hash spine!
  inspect(mp.helpers.length(), content="40")
  match verify_multi_proof(mp, root) {
    Ok(ok) =>
      assert_true(ok, msg="sparse 2^40 container list multiproof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: MerkleCache handles 1-field, 8-field, and 9-field containers" {
  for field_n in [1, 8, 9] {
    let fields : Array[SszField] = []
    let entries : Array[(String, SszValue)] = []
    for i = 0; i < field_n; i = i + 1 {
      let name = "f\{i}"
      fields.push(ssz_field(name, ssz_uint64()))
      entries.push((name, val_uint64((i + 1).to_uint64())))
    }
    let ty = ssz_container("C\{field_n}", fields)
    let val = val_container(entries)
    let cache = match MerkleCache::new(ty, val) {
      Ok(c) => c
      Err(e) => abort(e.to_display())
    }
    assert_true(bytes_equal(cache.root(), must_root(ty, val)))
    // Update last field
    let last_name = "f\{field_n - 1}"
    let updated_root = match cache.update_field(last_name, val_uint64(9999UL)) {
      Ok(r) => r
      Err(e) => abort(e.to_display())
    }
    entries[field_n - 1] = (last_name, val_uint64(9999UL))
    let expected = must_root(ty, val_container(entries))
    assert_true(bytes_equal(updated_root, expected))
    let pf = match cache.prove_field(last_name) {
      Ok(p) => p
      Err(e) => abort(e.to_display())
    }
    match verify_single_proof(pf, expected) {
      Ok(ok) => assert_true(ok)
      Err(e) => abort(e.to_display())
    }
  }
}

///|
test "conformance: MerkleCache rejects non-container schema and unknown field" {
  match MerkleCache::new(ssz_uint64(), val_uint64(1UL)) {
    Ok(_) => assert_true(false, msg="non-container must fail")
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
  let ty = ssz_container("One", [ssz_field("a", ssz_uint64())])
  let c = match MerkleCache::new(ty, val_container([("a", val_uint64(1UL))])) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  match c.field_root("missing") {
    Ok(_) => assert_true(false, msg="missing field must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
  match c.update_field("missing", val_uint64(2UL)) {
    Ok(_) => assert_true(false, msg="missing field update must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
}

///|
test "conformance: EIP-7495 StableContainer all-inactive encodes to zero bitvector only" {
  let ty = ssz_stable_container(
    "AllOpt",
    [ssz_field("a", ssz_uint64()), ssz_field("b", ssz_byte_list(16UL))],
    8,
  )
  let v = match default_value(ty) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, v)
  inspect(bytes_to_hex(enc), content="0x00")
  assert_true(must_decode(ty, enc).equal(v))
  // Trailing bytes when all fields inactive must fail
  expect_decode_err_kind(ty, [b'\x00', b'\x01'], "TrailingBytes")
}

///|
test "conformance: EIP-7495 StableContainer max_fields=10 rejects unused padding bits in bitvector" {
  let ty = ssz_stable_container(
    "TenSlots",
    [ssz_field("a", ssz_uint8()), ssz_field("b", ssz_uint8())],
    10,
  )
  // Bit 10 (bit 2 of byte 1 -> 0x04) is unused high padding bit in Bitvector[10]
  expect_decode_err_kind(ty, [b'\x00', b'\x04'], "UnusedBitsSet")
  // Bit 2 (beyond declared 2 fields) -> InvalidActiveFields
  expect_decode_err_kind(ty, [b'\x04', b'\x00'], "InvalidActiveFields")
}

///|
test "conformance: EIP-7916 ProgressiveList basic uint64 packing across tiers" {
  let ty = ssz_progressive_list(ssz_uint64())
  // 24 uint64s = 6 chunks -> tier 0 (1 chunk), tier 1 (4 chunks), tier 2 (1 chunk)
  let items : Array[SszValue] = []
  for i = 0; i < 24; i = i + 1 {
    items.push(val_uint64((i + 1).to_uint64()))
  }
  let v = val_seq(items)
  let enc = must_encode(ty, v)
  inspect(enc.length(), content="192")
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  // Prove basic elements in chunk 0 (elem 0), chunk 2 (elem 8), chunk 5 (elem 20), and __length__
  let mp = match prove_paths(ty, v, ["[0]", "[8]", "[20]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="ProgressiveList basic multiproof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: EIP-7916 ProgressiveList empty list hash_tree_root" {
  let ty = ssz_progressive_list(ssz_uint32())
  let r = must_root(ty, val_seq([]))
  // merkleize_progressive([]) = zero32; mix_in_length(zero32, 0) = sha256(zero32 || zero32) = ZERO_HASHES[1]
  let z1 = match zero_hash(1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(r, z1),
    msg="empty ProgressiveList root == ZERO_HASHES[1]",
  )
}

///|
test "conformance: path parser rejects malformed syntax cleanly" {
  for bad in ["a.", "a[", "a[]", "a[x]", "a]b", "a..b"] {
    match parse_ssz_path(bad) {
      Ok(_) => assert_true(false, msg="malformed path '\{bad}' must fail")
      Err(_) => assert_true(true)
    }
  }
}

///|
test "conformance: JSON parser handles escapes, whitespace, and rejects malformed JSON" {
  match parse_json("  { \"a\" : [ 1 , true , null , \"hi\\n\\t\\\"\" ] }  ") {
    Ok(_) => assert_true(true)
    Err(e) => assert_true(false, msg="valid JSON failed: \{e.to_display()}")
  }
  for bad in ["", "{", "[1,]", "{\"a\":1} trailing", "\"unterminated", "tru"] {
    match parse_json(bad) {
      Ok(_) => assert_true(false, msg="invalid JSON '\{bad}' must fail")
      Err(e) => inspect(e.kind().to_string(), content="InvalidJson")
    }
  }
}

///|
test "conformance: schema DSL supports all primitive aliases and rejects unknown kinds" {
  for
    alias_name in [
      "bool", "boolean", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
      "bytes32", "root", "bytes48", "bytes96",
    ] {
    match parse_schema_json("\"\{alias_name}\"") {
      Ok(_) => assert_true(true)
      Err(e) =>
        assert_true(false, msg="alias \{alias_name} failed: \{e.to_display()}")
    }
  }
  match parse_schema_json("\"float64\"") {
    Ok(_) => assert_true(false, msg="float64 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
  match parse_schema_json("{\"kind\":\"unknown_type\"}") {
    Ok(_) => assert_true(false, msg="unknown kind must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
}

///|
test "conformance: ByteVector[48] and Bitvector[512] chunk path proofs" {
  let bv48 = ssz_byte_vector(48)
  let raw = zero_bytes(48)
  raw[0] = b'\x11'
  raw[32] = b'\x22'
  let root = must_root(bv48, val_bytes(raw))
  let mp = match prove_paths(bv48, val_bytes(raw), ["[0]", "[1]"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  inspect(mp.helpers.length(), content="0")
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
  let bits_ty = ssz_bitvector(512)
  let bits : Array[Bool] = []
  for i = 0; i < 512; i = i + 1 {
    bits.push(i == 0 || i == 300)
  }
  let broot = must_root(bits_ty, val_bits(bits))
  let bp = match prove_by_path(bits_ty, val_bits(bits), "[1]") {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_single_proof(bp, broot) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: ByteList and Bitlist chunk and length proofs" {
  let bl = ssz_byte_list(128UL)
  let data = zero_bytes(40)
  data[0] = b'\xaa'
  data[32] = b'\xbb'
  let r = must_root(bl, val_bytes(data))
  let mp = match
    prove_paths(bl, val_bytes(data), ["[0]", "[1]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, r) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
  let bitl = ssz_bitlist(512UL)
  let bits : Array[Bool] = []
  for i = 0; i < 300; i = i + 1 {
    bits.push(i % 5 == 0)
  }
  let br = must_root(bitl, val_bits(bits))
  let bmp = match
    prove_paths(bitl, val_bits(bits), ["[0]", "[1]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(bmp, br) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: AttestationData and Validator Ethereum Beacon Chain schemas" {
  let cp_ty = ssz_container("Checkpoint", [
    ssz_field("epoch", ssz_uint64()),
    ssz_field("root", ssz_byte_vector(32)),
  ])
  let att_ty = ssz_container("AttestationData", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("index", ssz_uint64()),
    ssz_field("beacon_block_root", ssz_byte_vector(32)),
    ssz_field("source", cp_ty),
    ssz_field("target", cp_ty),
  ])
  match att_ty.fixed_byte_length() {
    Some(n) => inspect(n, content="128")
    None => assert_true(false, msg="AttestationData is fixed 128 bytes")
  }
  let v = match default_value(att_ty) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(att_ty, v)
  inspect(enc.length(), content="128")
  assert_true(must_decode(att_ty, enc).equal(v))
  let root = must_root(att_ty, v)
  let mp = match
    prove_paths(att_ty, v, ["slot", "source.epoch", "target.root"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "conformance: SszValue::get_field finds existing and returns None for missing" {
  let v = val_container([("a", val_uint8(1)), ("b", val_bool(true))])
  match v.get_field("b") {
    Some(x) => assert_true(x.equal(val_bool(true)))
    None => assert_true(false, msg="expected field b")
  }
  match v.get_field("c") {
    Some(_) => assert_true(false, msg="unexpected field c")
    None => assert_true(true)
  }
}

///|
test "conformance: property 250 randomized MultiProofs across differing target subsets" {
  let rng = SszPrng::new(31415926)
  let leaf_ty = ssz_container("Leaf", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_byte_vector(32)),
  ])
  let root_ty = ssz_container("Tree", [
    ssz_field("epoch", ssz_uint64()),
    ssz_field("leaves", ssz_list(leaf_ty, 8UL)),
    ssz_field("flags", ssz_bitvector(16)),
    ssz_field("extra", ssz_byte_list(64UL)),
  ])
  let all_paths : Array[String] = [
    "epoch", "leaves.__length__", "leaves[0].a", "leaves[0].b", "leaves[1].a", "flags",
    "extra.__length__",
  ]
  for _i = 0; _i < 250; _i = _i + 1 {
    let items : Array[SszValue] = [
      val_container([
        ("a", val_uint64(rng.next_u64())),
        ("b", val_bytes(rng.next_bytes(32))),
      ]),
      val_container([
        ("a", val_uint64(rng.next_u64())),
        ("b", val_bytes(rng.next_bytes(32))),
      ]),
    ]
    let v = val_container([
      ("epoch", val_uint64(rng.next_u64())),
      ("leaves", val_seq(items)),
      ("flags", val_bits(rng.next_bits(16))),
      ("extra", val_bytes(rng.next_bytes(rng.next_range(32)))),
    ])
    let r = must_root(root_ty, v)
    let chosen : Array[String] = []
    for p in all_paths {
      if rng.next_bool() {
        chosen.push(p)
      }
    }
    if chosen.length() == 0 {
      chosen.push("epoch")
    }
    let mp = match prove_paths(root_ty, v, chosen) {
      Ok(p) => p
      Err(e) => abort(e.to_display())
    }
    match verify_multi_proof(mp, r) {
      Ok(ok) => assert_true(ok, msg="randomized multiproof failed")
      Err(e) => abort(e.to_display())
    }
  }
}

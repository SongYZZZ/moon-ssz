///|
fn must_encode(ty : SszType, val : SszValue) -> Array[Byte] {
  match ssz_encode(ty, val) {
    Ok(b) => b
    Err(e) => abort("must_encode failed: \{e.to_display()}")
  }
}

///|
fn must_decode(ty : SszType, data : Array[Byte]) -> SszValue {
  match ssz_decode(ty, data) {
    Ok(v) => v
    Err(e) => abort("must_decode failed: \{e.to_display()}")
  }
}

///|
fn expect_decode_err_kind(
  ty : SszType,
  data : Array[Byte],
  expected_kind : String,
) -> Unit {
  match ssz_decode(ty, data) {
    Ok(_) => abort("expected decode error \{expected_kind}, but succeeded")
    Err(e) =>
      if e.kind().to_string() != expected_kind {
        abort(
          "expected error kind \{expected_kind}, got \{e.kind().to_string()} (\{e.to_display()})",
        )
      }
  }
}

///|
test "basic types encode and decode canonically" {
  inspect(
    bytes_to_hex(must_encode(ssz_bool(), val_bool(false))),
    content="0x00",
  )
  inspect(bytes_to_hex(must_encode(ssz_bool(), val_bool(true))), content="0x01")
  inspect(
    bytes_to_hex(must_encode(ssz_uint8(), val_uint8(0xab))),
    content="0xab",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint16(), val_uint16(0x1234))),
    content="0x3412",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint32(), val_uint32(0x12345678U))),
    content="0x78563412",
  )
  inspect(
    bytes_to_hex(must_encode(ssz_uint64(), val_uint64(0x0102030405060708UL))),
    content="0x0807060504030201",
  )
  let u128 = match UInt128::from_hex("0x0102030405060708090a0b0c0d0e0f10") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let enc128 = must_encode(ssz_uint128(), val_uint128(u128))
  inspect(bytes_to_hex(enc128), content="0x100f0e0d0c0b0a090807060504030201")
  assert_true(must_decode(ssz_uint128(), enc128).equal(val_uint128(u128)))
  let u256 = UInt256::max_value()
  let enc256 = must_encode(ssz_uint256(), val_uint256(u256))
  assert_true(must_decode(ssz_uint256(), enc256).equal(val_uint256(u256)))
}

///|
test "strict bool rejects 0x02 and trailing bytes" {
  expect_decode_err_kind(ssz_bool(), [b'\x02'], "InvalidBool")
  expect_decode_err_kind(ssz_bool(), [b'\xff'], "InvalidBool")
  expect_decode_err_kind(ssz_bool(), [b'\x01', b'\x00'], "TrailingBytes")
  expect_decode_err_kind(ssz_bool(), [], "TruncatedInput")
}

///|
test "Bitvector encode/decode and unused high bit rejection" {
  let bv10 = ssz_bitvector(10)
  // bits 0, 2, 9 set -> byte 0 = 0b00000101 = 0x05, byte 1 = 0b00000010 = 0x02
  let bits : Array[Bool] = [
    true, false, true, false, false, false, false, false, false, true,
  ]
  let enc = must_encode(bv10, val_bits(bits))
  inspect(bytes_to_hex(enc), content="0x0502")
  assert_true(must_decode(bv10, enc).equal(val_bits(bits)))
  // Set bit 10 (unused high bit in byte 1 -> 0x04) must fail
  expect_decode_err_kind(bv10, [b'\x05', b'\x06'], "UnusedBitsSet")
  expect_decode_err_kind(bv10, [b'\x05'], "TruncatedInput")
}

///|
test "Bitlist sentinel bit encoding and strict malformed rejection" {
  let bl = ssz_bitlist(16UL)
  // Empty bitlist -> [0x01]
  let enc_empty = must_encode(bl, val_bits([]))
  inspect(bytes_to_hex(enc_empty), content="0x01")
  assert_true(must_decode(bl, enc_empty).equal(val_bits([])))
  // 3 bits [true, false, true] -> 0b1101 = 0x0d
  let b3 : Array[Bool] = [true, false, true]
  let enc3 = must_encode(bl, val_bits(b3))
  inspect(bytes_to_hex(enc3), content="0x0d")
  assert_true(must_decode(bl, enc3).equal(val_bits(b3)))
  // Exact byte boundary: 8 bits -> 2 bytes with 0x01 sentinel in second byte
  let b8 : Array[Bool] = [true, true, false, false, true, false, true, true]
  let enc8 = must_encode(bl, val_bits(b8))
  inspect(bytes_to_hex(enc8), content="0xd301")
  assert_true(must_decode(bl, enc8).equal(val_bits(b8)))
  // Malformed: empty bytes, trailing zero byte, exceeding limit
  expect_decode_err_kind(bl, [], "MissingSentinelBit")
  expect_decode_err_kind(bl, [b'\x00'], "MissingSentinelBit")
  expect_decode_err_kind(bl, [b'\xff', b'\x00'], "MissingSentinelBit")
  // Limit = 4, 5 bits (0b0010_0000 = 0x20) exceeds limit
  expect_decode_err_kind(ssz_bitlist(4UL), [b'\x20'], "LengthOutOfBounds")
}

///|
test "Container with mixed fixed and variable fields round-trips" {
  let schema = ssz_container("TxEnvelope", [
    ssz_field("nonce", ssz_uint64()),
    ssz_field("data", ssz_byte_list(256UL)),
    ssz_field("gas", ssz_uint32()),
    ssz_field("tags", ssz_list(ssz_uint16(), 16UL)),
  ])
  let val = val_container([
    ("nonce", val_uint64(7UL)),
    ("data", val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef'])),
    ("gas", val_uint32(21000U)),
    ("tags", val_seq([val_uint16(1), val_uint16(2), val_uint16(3)])),
  ])
  let enc = must_encode(schema, val)
  // Fixed part: 8 (nonce) + 4 (off data) + 4 (gas) + 4 (off tags) = 20 bytes
  // Variable part: 4 (data) + 6 (tags) = 10 bytes -> total 30 bytes
  inspect(enc.length(), content="30")
  let dec = must_decode(schema, enc)
  assert_true(dec.equal(val), msg="container roundtrip mismatch")
}

///|
test "strict container rejects non-monotonic and misaligned offsets" {
  let schema = ssz_container("TwoLists", [
    ssz_field("a", ssz_byte_list(64UL)),
    ssz_field("b", ssz_byte_list(64UL)),
  ])
  // Fixed part = 8. First offset != 8 (say 9) must fail
  let bad_first : Array[Byte] = [
    b'\x09', b'\x00', b'\x00', b'\x00', b'\x09', b'\x00', b'\x00', b'\x00', b'\xaa',
  ]
  expect_decode_err_kind(schema, bad_first, "InvalidOffset")
  // Non-monotonic: offset0 = 8, offset1 = 7 (wait: off0=8, off1=6)
  let non_mono : Array[Byte] = [
    b'\x08', b'\x00', b'\x00', b'\x00', b'\x06', b'\x00', b'\x00', b'\x00', b'\xaa',
    b'\xbb',
  ]
  expect_decode_err_kind(schema, non_mono, "NonMonotonicOffset")
  // Out-of-bounds offset: offset1 = 20 > len 10
  let oob : Array[Byte] = [
    b'\x08', b'\x00', b'\x00', b'\x00', b'\x14', b'\x00', b'\x00', b'\x00', b'\xaa',
    b'\xbb',
  ]
  expect_decode_err_kind(schema, oob, "InvalidOffset")
}

///|
test "variable-element List and Vector strict offset checks" {
  let var_list = ssz_list(ssz_byte_list(16UL), 8UL)
  // Empty list -> 0 bytes
  assert_true(must_decode(var_list, []).equal(val_seq([])))
  // Non-empty with 2 elements: ["aa", "bbcc"]
  let v = val_seq([val_bytes([b'\xaa']), val_bytes([b'\xbb', b'\xcc'])])
  let enc = must_encode(var_list, v)
  inspect(bytes_to_hex(enc), content="0x0800000009000000aabbcc")
  assert_true(must_decode(var_list, enc).equal(v))
  // First offset not multiple of 4 (5) -> InvalidOffset
  expect_decode_err_kind(
    var_list,
    [b'\x05', b'\x00', b'\x00', b'\x00', b'\xaa'],
    "InvalidOffset",
  )
  // First offset == 0 -> InvalidOffset
  expect_decode_err_kind(
    var_list,
    [b'\x00', b'\x00', b'\x00', b'\x00'],
    "InvalidOffset",
  )
  // Variable Vector[ByteList[16], 2]
  let var_vec = ssz_vector(ssz_byte_list(16UL), 2)
  assert_true(must_decode(var_vec, enc).equal(v))
  // Wrong first offset for Vector of length 2 (offset0 = 4 instead of 8)
  expect_decode_err_kind(
    var_vec,
    [b'\x04', b'\x00', b'\x00', b'\x00', b'\x08', b'\x00', b'\x00', b'\x00'],
    "InvalidOffset",
  )
}

///|
test "Union encode, decode, and strict selector/trailing checks" {
  let u = ssz_union([None, Some(ssz_uint16()), Some(ssz_byte_list(16UL))])
  let enc0 = must_encode(u, val_union(0, None))
  inspect(bytes_to_hex(enc0), content="0x00")
  assert_true(must_decode(u, enc0).equal(val_union(0, None)))
  let enc1 = must_encode(u, val_union(1, Some(val_uint16(0x0201))))
  inspect(bytes_to_hex(enc1), content="0x010102")
  assert_true(
    must_decode(u, enc1).equal(val_union(1, Some(val_uint16(0x0201)))),
  )
  let enc2 = must_encode(u, val_union(2, Some(val_bytes([b'\xde', b'\xad']))))
  inspect(bytes_to_hex(enc2), content="0x02dead")
  assert_true(
    must_decode(u, enc2).equal(
      val_union(2, Some(val_bytes([b'\xde', b'\xad']))),
    ),
  )
  // None variant with trailing byte must fail
  expect_decode_err_kind(u, [b'\x00', b'\x01'], "TrailingBytes")
  // Selector out of range
  expect_decode_err_kind(u, [b'\x03'], "InvalidUnionSelector")
  // Empty union buffer
  expect_decode_err_kind(u, [], "TruncatedInput")
}

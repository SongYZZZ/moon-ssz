///|
test "adversarial: every truncation of a complex container fails cleanly" {
  let schema = ssz_container("Block", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("active", ssz_bool()),
    ssz_field("extra", ssz_byte_list(64UL)),
    ssz_field("bits", ssz_bitlist(32UL)),
  ])
  let val = val_container([
    ("slot", val_uint64(12345UL)),
    ("active", val_bool(true)),
    ("extra", val_bytes([b'\x01', b'\x02', b'\x03', b'\x04'])),
    ("bits", val_bits([true, false, true, true, false])),
  ])
  let valid = must_encode(schema, val)
  // Every strict prefix of fixed part must fail; any prefix cutting before bits sentinel fails.
  for cut = 0; cut < 17; cut = cut + 1 {
    let prefix = slice_bytes(valid, 0, cut)
    match ssz_decode(schema, prefix) {
      Ok(_) =>
        assert_true(false, msg="truncated container at \{cut} should fail")
      Err(_) => assert_true(true)
    }
  }
}

///|
test "adversarial: all 254 non-canonical boolean bytes are rejected" {
  for b = 2; b < 256; b = b + 1 {
    expect_decode_err_kind(ssz_bool(), [b.to_byte()], "InvalidBool")
  }
}

///|
test "adversarial: Bitvector unused high bits exhaustively checked for sizes 1..15" {
  for bit_len = 1; bit_len < 16; bit_len = bit_len + 1 {
    if bit_len % 8 != 0 {
      let ty = ssz_bitvector(bit_len)
      let byte_len = (bit_len + 7) / 8
      let bad = zero_bytes(byte_len)
      let bad_bit = 1 << (bit_len % 8)
      bad[byte_len - 1] = bad_bit.to_byte()
      expect_decode_err_kind(ty, bad, "UnusedBitsSet")
    }
  }
}

///|
test "adversarial: variable List offset bombs and non-monotonic tables rejected" {
  let ty = ssz_list(ssz_byte_list(64UL), 100UL)
  // Offset pointing to 0xffffffff (4 GiB) on a 4-byte buffer
  expect_decode_err_kind(
    ty,
    [b'\xff', b'\xff', b'\xff', b'\xff'],
    "InvalidOffset",
  )
  // Offset pointing to 12 on an 8-byte buffer
  expect_decode_err_kind(
    ty,
    [b'\x0c', b'\x00', b'\x00', b'\x00', b'\x0c', b'\x00', b'\x00', b'\x00'],
    "InvalidOffset",
  )
  // 3 elements with decreasing offset: [12, 14, 13]
  expect_decode_err_kind(
    ty,
    [
      b'\x0c', b'\x00', b'\x00', b'\x00', b'\x0e', b'\x00', b'\x00', b'\x00', b'\x0d',
      b'\x00', b'\x00', b'\x00', b'\xaa', b'\xbb', b'\xcc',
    ],
    "NonMonotonicOffset",
  )
  // 3 bytes cannot be a non-empty variable list
  expect_decode_err_kind(ty, [b'\x04', b'\x00', b'\x00'], "TruncatedInput")
}

///|
test "adversarial: budget limits block oversized inputs and deep nesting" {
  let tiny = SszBudget::new(16, 4, 4, 4, 16)
  // 17-byte input exceeds max_bytes = 16
  match ssz_decode_with_budget(ssz_byte_list(100UL), zero_bytes(17), tiny) {
    Ok(_) => assert_true(false, msg="17 bytes must exceed max_bytes=16")
    Err(e) => {
      inspect(e.stage().to_string(), content="Budget")
      inspect(e.kind().to_string(), content="BudgetExceeded")
    }
  }
  // 5 uint8 elements exceeds max_list_elements = 4
  match
    ssz_decode_with_budget(ssz_list(ssz_uint8(), 100UL), zero_bytes(5), tiny) {
    Ok(_) =>
      assert_true(false, msg="5 elements must exceed max_list_elements=4")
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
  // Deeply nested List[List[List[List[List[uint8]]]]] exceeds max_depth = 4
  let deep = ssz_list(
    ssz_list(ssz_list(ssz_list(ssz_list(ssz_uint8(), 4UL), 4UL), 4UL), 4UL),
    4UL,
  )
  match validate_schema(deep, tiny) {
    Ok(_) => assert_true(false, msg="depth 5 must exceed max_depth=4")
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
  // Proof branch exceeding max_proof_nodes = 4
  let fake_branch : Array[Array[Byte]] = [
    zero_bytes(32),
    zero_bytes(32),
    zero_bytes(32),
    zero_bytes(32),
    zero_bytes(32),
  ]
  match
    calculate_merkle_root_with_budget(zero_bytes(32), fake_branch, 32UL, tiny) {
    Ok(_) =>
      assert_true(false, msg="branch len 5 must exceed max_proof_nodes=4")
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
}

///|
test "adversarial: deterministic random fuzz bytes never panic on composite decoder" {
  let rng = SszPrng::new(777777)
  let ty = ssz_container("FuzzTarget", [
    ssz_field("b", ssz_bool()),
    ssz_field("l", ssz_list(ssz_byte_list(16UL), 8UL)),
    ssz_field("bits", ssz_bitlist(16UL)),
    ssz_field("u", ssz_union([None, Some(ssz_uint16())])),
  ])
  for _i = 0; _i < 400; _i = _i + 1 {
    let n = rng.next_range(48)
    let junk = rng.next_bytes(n)
    match ssz_decode(ty, junk) {
      Ok(val) => {
        // Any accepted random input MUST re-encode byte-for-byte identically!
        let re = must_encode(ty, val)
        assert_true(
          bytes_equal(re, junk),
          msg="accepted fuzz input must be canonical",
        )
      }
      Err(_) => assert_true(true)
    }
  }
}

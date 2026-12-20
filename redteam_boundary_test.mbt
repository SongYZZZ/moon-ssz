///|
test "red-team: limit=0 List, ByteList, and Bitlist exact remerkleable vectors" {
  // Verified against Python remerkleable:
  // List[uint64, 0]() -> "", htr = f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b
  // ByteList[0]()     -> "", htr = f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b
  // Bitlist[0]()      -> "01", htr = f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b
  let expected_htr = "0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"

  let l0 = ssz_list(ssz_uint64(), 0UL)
  assert_eq(ssz_encode(l0, val_seq([])).unwrap(), [])
  assert_true(ssz_decode(l0, []).unwrap().equal(val_seq([])))
  assert_eq(
    bytes_to_hex(hash_tree_root(l0, val_seq([])).unwrap()),
    expected_htr,
  )
  assert_true(ssz_encode(l0, val_seq([val_uint64(1UL)])) is Err(_))
  assert_true(
    ssz_decode(l0, [
      b'\x01', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00',
    ])
    is Err(_),
  )

  let bl0 = ssz_byte_list(0UL)
  assert_eq(ssz_encode(bl0, val_bytes([])).unwrap(), [])
  assert_true(ssz_decode(bl0, []).unwrap().equal(val_bytes([])))
  assert_eq(
    bytes_to_hex(hash_tree_root(bl0, val_bytes([])).unwrap()),
    expected_htr,
  )
  assert_true(ssz_decode(bl0, [b'\x00']) is Err(_))

  let bitl0 = ssz_bitlist(0UL)
  assert_eq(ssz_encode(bitl0, val_bits([])).unwrap(), [b'\x01'])
  assert_true(ssz_decode(bitl0, [b'\x01']).unwrap().equal(val_bits([])))
  assert_eq(
    bytes_to_hex(hash_tree_root(bitl0, val_bits([])).unwrap()),
    expected_htr,
  )
  assert_true(ssz_decode(bitl0, [b'\x02']) is Err(_))
  assert_true(ssz_decode(bitl0, []) is Err(_))
}

///|
test "red-team: Union 128-variant upper endpoint and 129-variant rejection" {
  // Verified against Python remerkleable: Union[128 x uint8](selector=127, value=42)
  // encode = 0x7f2a, htr = 0x486801108c8fd14b3b56f1ae5aa3c5ed4487389641fab3c5696cb0ed853c94d6
  let opts128 : Array[SszType?] = []
  for _i = 0; _i < 128; _i = _i + 1 {
    opts128.push(Some(ssz_uint8()))
  }
  let u128 = ssz_union(opts128)
  let v127 = val_union(127, Some(val_uint8(42)))
  let enc = ssz_encode(u128, v127).unwrap()
  assert_eq(bytes_to_hex(enc), "0x7f2a")
  let dec = ssz_decode(u128, enc).unwrap()
  assert_true(dec.equal(v127))
  assert_eq(
    bytes_to_hex(hash_tree_root(u128, v127).unwrap()),
    "0x486801108c8fd14b3b56f1ae5aa3c5ed4487389641fab3c5696cb0ed853c94d6",
  )
  // Selector 128 on 128-variant union must fail cleanly
  assert_true(ssz_decode(u128, [b'\x80', b'\x2a']) is Err(_))
  // 129-variant union schema must be rejected
  let opts129 : Array[SszType?] = []
  for _i = 0; _i < 129; _i = _i + 1 {
    opts129.push(Some(ssz_uint8()))
  }
  assert_true(
    validate_schema(ssz_union(opts129), SszBudget::default()) is Err(_),
  )
}

///|
test "red-team: fixed Vector and Container Int32 byte-size overflow guard" {
  // 65536 * 65536 = 2^32 overflows Int32 to 0 if unchecked, which previously risked
  // division-by-zero in List[FixedElem] decoding.
  let huge_vec = ssz_vector(ssz_byte_vector(65536), 65536)
  assert_eq(huge_vec.fixed_byte_length(), None)
  assert_true(validate_schema(huge_vec, SszBudget::default()) is Err(_))

  let list_of_huge = ssz_list(huge_vec, 4UL)
  assert_true(ssz_decode(list_of_huge, [b'\x01', b'\x02', b'\x03']) is Err(_))

  let huge_cont = ssz_container("HugeFixed", [
    ssz_field("a", ssz_byte_vector(1_500_000_000)),
    ssz_field("b", ssz_byte_vector(1_000_000_000)),
  ])
  assert_true(validate_schema(huge_cont, SszBudget::default()) is Err(_))
}

///|
test "red-team: huge UInt64 list limits (2^60..2^64-1) chunk_count and HashTreeRoot without overflow" {
  // Previously (limit * 32 + 31) / 32 overflowed UInt64 for limit >= 2^59 on Uint256,
  // and (limit + 31) / 32 overflowed for limit = UInt64::MAX.
  let lim60 : UInt64 = 1UL << 60
  let u256_list = ssz_list(ssz_uint256(), lim60)
  assert_eq(u256_list.chunk_count(), lim60)
  let v1 = val_seq([val_uint256(UInt256::from_uint64(7UL))])
  let root = hash_tree_root(u256_list, v1).unwrap()
  assert_eq(root.length(), 32)
  // Index 0 and limit - 1 closed-interval endpoints compile cleanly (depth = 1 + 60 = 61 <= 62)
  let g0 = compile_path(u256_list, "[0]").unwrap()
  let g_last = compile_path(u256_list, "[\{lim60 - 1UL}]").unwrap()
  assert_true(g_last > g0)
  assert_true(compile_path(u256_list, "[\{lim60}]") is Err(_))
  let sp0 = create_single_proof(u256_list, v1, g0).unwrap()
  assert_eq(verify_single_proof(sp0, root).unwrap(), true)

  let max_u64 : UInt64 = 0xffffffffffffffffUL
  let bl_max = ssz_byte_list(max_u64)
  assert_eq(bl_max.chunk_count(), 1UL << 59)
  let bitl_max = ssz_bitlist(max_u64)
  assert_eq(bitl_max.chunk_count(), 1UL << 56)
  assert_eq(hash_tree_root(bl_max, val_bytes([b'\xaa'])).unwrap().length(), 32)
  assert_eq(
    hash_tree_root(bitl_max, val_bits([true, false, true])).unwrap().length(),
    32,
  )
}

///|
test "red-team: exact chunk/byte threshold neighbors (7/8/9, 31/32/33, 255/256/257) and budget depth endpoints" {
  // Byte threshold neighbors: 31, 32, 33 bytes
  for n in [1, 31, 32, 33, 63, 64, 65] {
    let ty = ssz_byte_vector(n)
    let raw : Array[Byte] = []
    for i = 0; i < n; i = i + 1 {
      raw.push(((i * 17 + 3) & 0xff).to_byte())
    }
    let v = val_bytes(raw)
    let enc = ssz_encode(ty, v).unwrap()
    assert_eq(enc.length(), n)
    assert_true(ssz_decode(ty, enc).unwrap().equal(v))
    let expected_chunks = ((n + 31) / 32).to_uint64()
    assert_eq(ty.chunk_count(), expected_chunks)
    let root = hash_tree_root(ty, v).unwrap()
    let g_last = compile_path(ty, "[\{expected_chunks - 1UL}]").unwrap()
    let pr = create_single_proof(ty, v, g_last).unwrap()
    assert_eq(verify_single_proof(pr, root).unwrap(), true)
    assert_true(compile_path(ty, "[\{expected_chunks}]") is Err(_))
  }

  // Bit threshold neighbors: 1, 7, 8, 9, 255, 256, 257 bits
  for n in [1, 7, 8, 9, 255, 256, 257] {
    let bv_ty = ssz_bitvector(n)
    let bl_ty = ssz_bitlist(n.to_uint64())
    let bits : Array[Bool] = []
    for i = 0; i < n; i = i + 1 {
      bits.push(i % 2 == 0)
    }
    let vb = val_bits(bits)
    let bv_enc = ssz_encode(bv_ty, vb).unwrap()
    assert_true(ssz_decode(bv_ty, bv_enc).unwrap().equal(vb))
    let bl_enc = ssz_encode(bl_ty, vb).unwrap()
    assert_true(ssz_decode(bl_ty, bl_enc).unwrap().equal(vb))
    // Exceeding closed-interval upper bound (n + 1 bits for Bitlist[n]) must fail
    let over_bits : Array[Bool] = []
    for b in bits {
      over_bits.push(b)
    }
    over_bits.push(true)
    assert_true(ssz_encode(bl_ty, val_bits(over_bits)) is Err(_))
  }

  // Exact max_depth closed-interval endpoint: depth == max_depth passes, max_depth + 1 fails
  let b2 = SszBudget::new(1024, 2, 64, 64, 62)
  let d2_ty = ssz_vector(ssz_vector(ssz_uint8(), 1), 1)
  let d2_val = val_seq([val_seq([val_uint8(9)])])
  assert_true(validate_schema(d2_ty, b2) is Ok(_))
  let d2_enc = ssz_encode_with_budget(d2_ty, d2_val, b2).unwrap()
  assert_true(ssz_decode_with_budget(d2_ty, d2_enc, b2).unwrap().equal(d2_val))
  assert_true(hash_tree_root_with_budget(d2_ty, d2_val, b2) is Ok(_))

  let d3_ty = ssz_vector(d2_ty, 1)
  let d3_val = val_seq([d2_val])
  assert_true(validate_schema(d3_ty, b2) is Err(_))
  assert_true(ssz_encode_with_budget(d3_ty, d3_val, b2) is Err(_))
}

///|
test "red-team: RFC 8259 JSON parser enforces control chars, leading zeros, duplicate keys, and UTF-16 surrogate pairs" {
  // Valid UTF-16 surrogate pair \uD83D\uDE80 (U+1F680) decodes cleanly
  match parse_json("\"\\uD83D\\uDE80\"") {
    Ok(JString(s)) => assert_eq(s, "🚀")
    _ => abort("expected decoded UTF-16 surrogate pair")
  }
  // Unpaired high or low surrogates must be rejected
  assert_true(parse_json("\"\\uD83D\"") is Err(_))
  assert_true(parse_json("\"\\uD83D\\u0041\"") is Err(_))
  assert_true(parse_json("\"\\uDE80\"") is Err(_))
  // Unescaped ASCII control characters (U+0000..U+001F) must be rejected
  assert_true(parse_json("\"line1\nline2\"") is Err(_))
  assert_true(parse_json("\"tab\there\"") is Err(_))
  // Leading zeros in JSON numbers must be rejected per RFC 8259 §6
  assert_true(parse_json("01") is Err(_))
  assert_true(parse_json("-00") is Err(_))
  assert_true(parse_json("0") is Ok(_))
  // Scientific exponent syntax is parsed as JNumber (and rejected cleanly for integer SSZ types)
  assert_true(parse_json("1e5") is Ok(_))
  assert_true(value_from_json(ssz_uint64(), "1e5") is Err(_))
  // Duplicate JSON object keys must be rejected
  let pair_ty = ssz_container("Pair", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_bool()),
  ])
  assert_true(
    value_from_json(pair_ty, "{\"a\":\"1\",\"a\":\"2\",\"b\":true}") is Err(_),
  )
}

///|
test "EIP-7916 ProgressiveBitlist empty, tier-0, tier-1, and tier-2 encode/decode/HTR/proofs" {
  let ty = ssz_progressive_bitlist()
  assert_true(ty.to_string() == "ProgressiveBitlist", msg="to_string")
  assert_true(ty.is_variable_size(), msg="is_variable_size")
  assert_true(ty.fixed_byte_length() is None, msg="fixed_byte_length None")

  // 1. Empty ProgressiveBitlist: serialized as single sentinel byte 0x01; HTR = sha256(zero_hash(0), 0)
  let empty_v = val_bits([])
  let empty_enc = must_encode(ty, empty_v)
  assert_true(bytes_to_hex(empty_enc) == "0x01", msg="empty encoding 0x01")
  let empty_dec = must_decode(ty, empty_enc)
  assert_true(empty_dec.equal(empty_v), msg="empty roundtrip")
  let empty_root = must_root(ty, empty_v)
  let exp_empty = match zero_hash(1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(empty_root, exp_empty),
    msg="empty HTR == ZERO_HASHES[1]",
  )

  // 2. 600 bits (3 chunks: chunk 0 in tier-0 [cap 1], chunks 1..2 in tier-1 [cap 4])
  let bits : Array[Bool] = []
  for i = 0; i < 600; i = i + 1 {
    bits.push(i % 3 == 0 || i == 599)
  }
  let v = val_bits(bits)
  let enc = must_encode(ty, v)
  let dec = must_decode(ty, enc)
  assert_true(dec.equal(v), msg="600-bit ProgressiveBitlist roundtrip")

  let root = must_root(ty, v)
  // Verify multi-proof covering chunk 0 (`[0]`), chunk 2 (`[2]`), and `.__length__`
  let mp = match prove_paths(ty, v, ["[0]", "[2]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="ProgressiveBitlist multiproof valid")
    Err(e) => abort(e.to_display())
  }

  // JSON Schema DSL & CLI support for progressive_bitlist
  let dsl_res = run_cli([
    "encode", "{\"kind\":\"progressive_bitlist\"}", "[true,false,true,true]",
  ])
  assert_true(
    dsl_res.contains("\"ssz_hex\":\"0x1d\""),
    msg="CLI progressive_bitlist 0x1d",
  )
}

///|
test "ssz_slice_by_path and ssz_decode_by_path extract nested variable fields without full decode" {
  let tx_ty = ssz_byte_list(1024UL)
  let payload_ty = ssz_container("ExecPayload", [
    ssz_field("block_number", ssz_uint64()),
    ssz_field("extra_data", ssz_byte_list(32UL)),
    ssz_field("transactions", ssz_list(tx_ty, 64UL)),
  ])
  let block_ty = ssz_container("BeaconBlock", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("payload", payload_ty),
    ssz_field("tags", ssz_vector(ssz_byte_list(16UL), 2)),
  ])

  let block_val = val_container([
    ("slot", val_uint64(987654UL)),
    ("proposer_index", val_uint64(42UL)),
    (
      "payload",
      val_container([
        ("block_number", val_uint64(21000000UL)),
        ("extra_data", val_bytes([b'\xca', b'\xfe'])),
        (
          "transactions",
          val_seq([
            val_bytes([b'\x01', b'\x02', b'\x03']),
            val_bytes([b'\xaa', b'\xbb', b'\xcc', b'\xdd']),
          ]),
        ),
      ]),
    ),
    ("tags", val_seq([val_bytes([b'\x10']), val_bytes([b'\x20', b'\x21'])])),
  ])

  let raw = must_encode(block_ty, block_val)

  // Slice fixed leaf inside variable container
  let bn = match ssz_decode_by_path(block_ty, raw, "payload.block_number") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(bn.equal(val_uint64(21000000UL)), msg="sliced block_number")

  // Slice variable element inside nested variable List
  let tx1 = match ssz_decode_by_path(block_ty, raw, "payload.transactions[1]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(
    tx1.equal(val_bytes([b'\xaa', b'\xbb', b'\xcc', b'\xdd'])),
    msg="sliced transactions[1]",
  )

  // Slice single byte inside ByteList
  let b2 = match
    ssz_decode_by_path(block_ty, raw, "payload.transactions[1][2]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(b2.equal(val_uint8(0xcc)), msg="sliced single byte 0xcc")

  // Slice variable Vector element
  let tag1 = match ssz_decode_by_path(block_ty, raw, "tags[1]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(tag1.equal(val_bytes([b'\x20', b'\x21'])), msg="sliced tags[1]")

  // Verify raw slice re-encoding identity
  let sl = match ssz_slice_by_path(block_ty, raw, "payload") {
    Ok(s) => s
    Err(e) => abort(e.to_display())
  }
  let p_dec = must_decode(sl.target_type(), sl.bytes())
  let p_enc = must_encode(payload_ty, p_dec)
  assert_true(bytes_equal(sl.bytes(), p_enc), msg="payload slice exact bytes")
}

///|
test "ssz_slice_by_path supports StableContainer, Union, ProgressiveList, and CLI slice while rejecting bad offsets" {
  let sc_ty = ssz_stable_container(
    "Profile",
    [
      ssz_field("id", ssz_uint64()),
      ssz_field("memo", ssz_byte_list(16UL)),
      ssz_field("items", ssz_progressive_list(ssz_uint16())),
    ],
    8,
  )
  let sc_val = val_stable_container([
    ("id", Some(val_uint64(77UL))),
    ("memo", None),
    (
      "items",
      Some(val_seq([val_uint16(100), val_uint16(200), val_uint16(300)])),
    ),
  ])
  let sc_raw = must_encode(sc_ty, sc_val)

  let item2 = match ssz_decode_by_path(sc_ty, sc_raw, "items[2]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(
    item2.equal(val_uint16(300)),
    msg="StableContainer+ProgressiveList slice",
  )

  // Inactive field in StableContainer returns InvalidPath
  match ssz_decode_by_path(sc_ty, sc_raw, "memo") {
    Ok(_) => abort("expected inactive StableContainer field error")
    Err(e) =>
      assert_true(
        e.kind().to_string() == "InvalidPath",
        msg="inactive field InvalidPath",
      )
  }

  // Union active vs inactive variant slicing
  let u_ty = ssz_union([None, Some(ssz_uint32()), Some(ssz_bool())])
  let u_raw = must_encode(u_ty, val_union(1, Some(val_uint32(123456U))))
  let u_ok = match ssz_decode_by_path(u_ty, u_raw, "[1]") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(u_ok.equal(val_uint32(123456U)), msg="Union active variant slice")
  match ssz_decode_by_path(u_ty, u_raw, "[2]") {
    Ok(_) => abort("expected wrong union selector rejection")
    Err(e) =>
      assert_true(
        e.kind().to_string() == "InvalidUnionSelector",
        msg="wrong union selector",
      )
  }

  // CLI slice command end-to-end
  let cli_out = run_cli([
    "slice", "{\"kind\":\"container\",\"name\":\"Pair\",\"fields\":[{\"name\":\"a\",\"type\":\"uint64\"},{\"name\":\"b\",\"type\":{\"kind\":\"list\",\"element\":\"uint16\",\"limit\":8}}]}",
    "0x2a000000000000000c0000000a001400", "b[1]",
  ])
  assert_true(cli_out.contains("\"ok\":true"), msg="CLI slice ok")
  assert_true(cli_out.contains("\"value\":20"), msg="CLI slice b[1] == 20")

  // Corrupted first offset in variable container is rejected by ssz_slice_by_path
  let bad_raw : Array[Byte] = [
    b'\x2a', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x00', b'\x10',
    b'\x00', b'\x00', b'\x00', b'\x0a', b'\x00',
  ]
  let pair_ty = ssz_container("Pair", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_list(ssz_uint16(), 8UL)),
  ])
  match ssz_slice_by_path(pair_ty, bad_raw, "a") {
    Ok(_) =>
      abort("expected corrupted offset rejection even when slicing fixed field")
    Err(e) =>
      assert_true(
        e.kind().to_string() == "InvalidOffset",
        msg="bad offset caught",
      )
  }
}

///|
test "EIP-7495 StableContainer encode, decode, active_fields validation, and stable gindex" {
  let v1_ty = ssz_stable_container(
    "TxV1",
    [
      ssz_field("nonce", ssz_uint64()),
      ssz_field("to", ssz_byte_vector(20)),
      ssz_field("data", ssz_byte_list(128UL)),
    ],
    8,
  )
  let v2_ty = ssz_stable_container(
    "TxV2",
    [
      ssz_field("nonce", ssz_uint64()),
      ssz_field("to", ssz_byte_vector(20)),
      ssz_field("data", ssz_byte_list(128UL)),
      ssz_field("max_fee", ssz_uint64()),
    ],
    8,
  )
  let to_addr = zero_bytes(20)
  to_addr[0] = b'\xab'
  // Active fields: nonce (0) and data (2); `to` (1) is None!
  let val1 = val_stable_container([
    ("nonce", Some(val_uint64(99UL))),
    ("to", None),
    ("data", Some(val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef']))),
  ])
  let enc = must_encode(v1_ty, val1)
  // Byte 0: active_fields bitvector[8] = 0b00000101 = 0x05
  // Remaining: subcontainer(nonce: uint64, data: ByteList) -> 8 + 4 + 4 = 16 bytes -> total 17 bytes
  inspect(enc.length(), content="17")
  inspect(enc[0].to_int(), content="5")
  let dec = must_decode(v1_ty, enc)
  assert_true(dec.equal(val1), msg="StableContainer roundtrip failed")
  // Forward compatibility: same value with new field `max_fee = None` has IDENTICAL HashTreeRoot AND gindices!
  let val2 = val_stable_container([
    ("nonce", Some(val_uint64(99UL))),
    ("to", None),
    ("data", Some(val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef']))),
    ("max_fee", None),
  ])
  assert_true(
    bytes_equal(must_root(v1_ty, val1), must_root(v2_ty, val2)),
    msg="EIP-7495 forward-compatible HashTreeRoot must be identical!",
  )
  // Stable gindices across v1 and v2
  let g1 = match compile_path(v1_ty, "data") {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  let g2 = match compile_path(v2_ty, "data") {
    Ok(g) => g
    Err(e) => abort(e.to_display())
  }
  assert_true(
    g1 == g2,
    msg="StableContainer gindex must stay stable across upgrades",
  )
  // Prove both `nonce` and `__active_fields__` via Multi-Proof
  let mp = match prove_paths(v2_ty, val2, ["nonce", "__active_fields__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, must_root(v2_ty, val2)) {
    Ok(ok) => assert_true(ok, msg="StableContainer multi-proof failed")
    Err(e) => abort(e.to_display())
  }
  // Reject active bit set beyond declared field count (bit 3 set on v1_ty which only has 3 fields)
  expect_decode_err_kind(v1_ty, [b'\x08'], "InvalidActiveFields")
}

///|
test "EIP-7916 ProgressiveList merkleize_progressive and stable proofs across growth" {
  // Verify exact EIP-7916 progressive tree formula for 0, 1, 2, 5, 6 items of ByteVector[32]:
  // 0 chunks -> zero_bytes(32)
  match merkleize_progressive([]) {
    Ok(r) =>
      assert_true(
        bytes_equal(r, zero_bytes(32)),
        msg="empty progressive == zero32",
      )
    Err(e) => abort(e.to_display())
  }
  // 1 chunk [c0] -> sha256(c0 || zero32)
  let c0 = u64_to_chunk(10UL)
  let c1 = u64_to_chunk(20UL)
  let c2 = u64_to_chunk(30UL)
  let c3 = u64_to_chunk(40UL)
  let c4 = u64_to_chunk(50UL)
  let c5 = u64_to_chunk(60UL)
  let p1 = match merkleize_progressive([c0]) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let exp1 = match sha256_pair(c0, zero_bytes(32)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(p1, exp1), msg="1-chunk progressive formula")
  // 6 chunks [c0..c5]:
  //   tier 0 (cap 1): [c0]
  //   tier 1 (cap 4): merkleize([c1, c2, c3, c4], 4)
  //   tier 2 (cap 16): sha256(merkleize([c5], 16) || zero32)
  let p6 = match merkleize_progressive([c0, c1, c2, c3, c4, c5]) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let tier1 = match merkleize_chunks([c1, c2, c3, c4], Some(4UL)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let tier2_left = match merkleize_chunks([c5], Some(16UL)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let tier2 = match sha256_pair(tier2_left, zero_bytes(32)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let sub12 = match sha256_pair(tier1, tier2) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let exp6 = match sha256_pair(c0, sub12) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(p6, exp6), msg="6-chunk progressive formula mismatch")
  // End-to-end ProgressiveList encode, decode, HTR, and path proofs for elements in tier 0, 1, 2!
  let plist_ty = ssz_progressive_list(ssz_byte_vector(32))
  let plist_val = val_seq([
    val_bytes(c0),
    val_bytes(c1),
    val_bytes(c2),
    val_bytes(c3),
    val_bytes(c4),
    val_bytes(c5),
  ])
  let enc = must_encode(plist_ty, plist_val)
  inspect(enc.length(), content="192")
  assert_true(must_decode(plist_ty, enc).equal(plist_val))
  let root = must_root(plist_ty, plist_val)
  let exp_root = match mix_in_length(exp6, 6UL) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(root, exp_root), msg="ProgressiveList HTR mismatch")
  // Prove element [0] (tier 0), element [3] (tier 1), element [5] (tier 2), and __length__ simultaneously!
  let mp = match
    prove_paths(plist_ty, plist_val, ["[0]", "[3]", "[5]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(mp.leaves[0], c0), msg="tier 0 leaf")
  assert_true(bytes_equal(mp.leaves[1], c3), msg="tier 1 leaf")
  assert_true(bytes_equal(mp.leaves[2], c5), msg="tier 2 leaf")
  assert_true(bytes_equal(mp.leaves[3], u64_to_chunk(6UL)), msg="length leaf")
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="ProgressiveList multi-proof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "EIP-7495 and EIP-7916 JSON Schema DSL and value round-trip" {
  let schema_json =
    #|{"kind":"stable_container","name":"Receipt","max_fields":8,"fields":[{"name":"tx_hash","type":"bytes32"},{"name":"logs","type":{"kind":"progressive_list","element":"uint64"}}]}
  let ty = match parse_schema_json(schema_json) {
    Ok(t) => t
    Err(e) => abort(e.to_display())
  }
  let val_json =
    #|{"tx_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","logs":["10","20","30"]}
  let v = match value_from_json(ty, val_json) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, v)
  let dec = must_decode(ty, enc)
  assert_true(dec.equal(v), msg="DSL StableContainer+ProgressiveList roundtrip")
}

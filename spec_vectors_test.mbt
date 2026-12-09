// Additional spec-level unit tests covering every error stage/kind, schema edge case,
// SHA-256 block boundaries, bit-level packing, Merkleization, and proof invariants.

///|
test "spec: SHA-256 exact 55, 56, 63, 64, 65 byte padding boundaries" {
  // 55 bytes fits in 1 block; 56 bytes requires 2 blocks; 64 bytes requires 2 blocks.
  for n in [55, 56, 63, 64, 65, 119, 120, 128] {
    let data = zero_bytes(n)
    for i = 0; i < n; i = i + 1 {
      data[i] = ((i * 7 + 3) & 0xff).to_byte()
    }
    let d1 = sha256(data)
    let d2 = sha256(clone_bytes(data))
    inspect(d1.length(), content="32")
    assert_true(bytes_equal(d1, d2))
  }
}

///|
test "spec: SHA-256 single zero byte vector" {
  inspect(
    bytes_to_hex(sha256([b'\x00'])),
    content="0x6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  )
}

///|
test "spec: SHA-256 64 zero bytes equals zero_hash(1)" {
  let d = sha256(zero_bytes(64))
  let z1 = match zero_hash(1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(d, z1))
}

///|
test "spec: zero_hash negative depth rejected" {
  match zero_hash(-1) {
    Ok(_) => assert_true(false, msg="depth -1 must fail")
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "spec: hex_to_bytes accepts empty string and 0x" {
  match hex_to_bytes("") {
    Ok(b) => inspect(b.length(), content="0")
    Err(e) => abort(e.to_display())
  }
  match hex_to_bytes("0x") {
    Ok(b) => inspect(b.length(), content="0")
    Err(e) => abort(e.to_display())
  }
  match hex_to_bytes("0X") {
    Ok(b) => inspect(b.length(), content="0")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: UInt128 rejects empty, negative, non-digit, and >128-bit hex" {
  for bad in ["", "-1", "12a", "0x", "0x100000000000000000000000000000000"] {
    match UInt128::parse(bad) {
      Ok(_) => assert_true(false, msg="bad UInt128 '\{bad}' must fail")
      Err(_) => assert_true(true)
    }
  }
}

///|
test "spec: UInt256 rejects empty, negative, non-digit, and >256-bit hex" {
  for
    bad in [
      "", "-5", "999z", "0x", "0x10000000000000000000000000000000000000000000000000000000000000000",
    ] {
    match UInt256::parse(bad) {
      Ok(_) => assert_true(false, msg="bad UInt256 '\{bad}' must fail")
      Err(_) => assert_true(true)
    }
  }
}

///|
test "spec: UInt128 and UInt256 accept leading zeros in hex" {
  match UInt128::from_hex("0x000000000000000000000000000000000000002a") {
    Ok(v) => inspect(v.to_decimal(), content="42")
    Err(e) => abort(e.to_display())
  }
  match
    UInt256::from_hex(
      "0x00000000000000000000000000000000000000000000000000000000000000000000ff",
    ) {
    Ok(v) => inspect(v.to_decimal(), content="255")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: UInt128 and UInt256 from_le_bytes rejects wrong lengths" {
  match UInt128::from_le_bytes(zero_bytes(8)) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match UInt256::from_le_bytes(zero_bytes(16)) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "spec: SszError formatting with and without path" {
  let e1 = match hex_to_bytes("0x1") {
    Ok(_) => abort("expected err")
    Err(e) => e
  }
  assert_true(e1.to_display().contains("Input/InvalidHex"))
  assert_true(e1.to_json().contains("\"stage\":\"Input\""))
  let ty = ssz_container("C", [ssz_field("f", ssz_bool())])
  let e2 = match ssz_decode(ty, [b'\x09']) {
    Ok(_) => abort("expected err")
    Err(e) => e
  }
  assert_true(e2.path() == "f")
  assert_true(e2.to_display().contains("path=f"))
}

///|
test "spec: SszBudget::to_string and invalid field checks" {
  assert_true(SszBudget::default().to_string().contains("max_bytes="))
  match SszBudget::new(100, 0, 10, 10, 10).validate() {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
  match SszBudget::new(100, 10, 0, 10, 10).validate() {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
  match SszBudget::new(100, 10, 10, 0, 10).validate() {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
}

///|
test "spec: schema validation rejects zero-length ByteVector, Bitvector, Vector, empty Container" {
  for
    bad_ty in [
      ssz_byte_vector(0),
      ssz_bitvector(0),
      ssz_vector(ssz_uint8(), 0),
      ssz_container("Empty", []),
      ssz_union([]),
      ssz_stable_container("BadMax", [ssz_field("a", ssz_uint8())], 0),
      ssz_stable_container(
        "TooMany",
        [ssz_field("a", ssz_uint8()), ssz_field("b", ssz_uint8())],
        1,
      ),
    ] {
    match validate_schema(bad_ty, SszBudget::default()) {
      Ok(_) =>
        assert_true(
          false,
          msg="invalid schema must fail: \{bad_ty.to_string()}",
        )
      Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
    }
  }
}

///|
test "spec: schema to_string covers every SszType variant" {
  assert_true(ssz_bool().to_string() == "boolean")
  assert_true(ssz_uint8().to_string() == "uint8")
  assert_true(ssz_uint16().to_string() == "uint16")
  assert_true(ssz_uint32().to_string() == "uint32")
  assert_true(ssz_uint64().to_string() == "uint64")
  assert_true(ssz_uint128().to_string() == "uint128")
  assert_true(ssz_uint256().to_string() == "uint256")
  assert_true(ssz_byte_vector(32).to_string() == "ByteVector[32]")
  assert_true(ssz_byte_list(64UL).to_string() == "ByteList[64]")
  assert_true(ssz_bitvector(8).to_string() == "Bitvector[8]")
  assert_true(ssz_bitlist(16UL).to_string() == "Bitlist[16]")
  assert_true(
    ssz_progressive_list(ssz_uint8()).to_string() == "ProgressiveList[uint8]",
  )
  assert_true(
    ssz_stable_container("S", [ssz_field("a", ssz_bool())], 4)
    .to_string()
    .contains("StableContainer(S[4]"),
  )
}

///|
test "spec: next_power_of_two_u64 boundary values" {
  inspect(next_power_of_two_u64(0UL), content="1")
  inspect(next_power_of_two_u64(1UL), content="1")
  inspect(next_power_of_two_u64(2UL), content="2")
  inspect(next_power_of_two_u64(3UL), content="4")
  inspect(next_power_of_two_u64(5UL), content="8")
  inspect(next_power_of_two_u64(16UL), content="16")
  inspect(next_power_of_two_u64(17UL), content="32")
}

///|
test "spec: pack_bytes empty, partial, exact 32, and 33 bytes" {
  inspect(pack_bytes([]).length(), content="0")
  let p1 = pack_bytes([b'\xaa'])
  inspect(p1.length(), content="1")
  inspect(p1[0][0].to_int(), content="170")
  inspect(p1[0][31].to_int(), content="0")
  inspect(pack_bytes(zero_bytes(32)).length(), content="1")
  inspect(pack_bytes(zero_bytes(33)).length(), content="2")
}

///|
test "spec: pack_bits empty, 1 bit, 256 bits, 257 bits" {
  inspect(pack_bits([]).length(), content="0")
  let p1 = pack_bits([true])
  inspect(p1.length(), content="1")
  inspect(p1[0][0].to_int(), content="1")
  let b256 : Array[Bool] = []
  for _i = 0; _i < 256; _i = _i + 1 {
    b256.push(false)
  }
  inspect(pack_bits(b256).length(), content="1")
  b256.push(true)
  let p257 = pack_bits(b256)
  inspect(p257.length(), content="2")
  inspect(p257[1][0].to_int(), content="1")
}

///|
test "spec: merkleize_chunks rejects count exceeding limit and bad chunk length" {
  match merkleize_chunks([zero_bytes(32), zero_bytes(32)], Some(1UL)) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match merkleize_chunks([zero_bytes(31)], None) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "spec: mix_in_length, mix_in_selector, mix_in_active_fields reject bad root length" {
  match mix_in_length(zero_bytes(31), 0UL) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match mix_in_selector(zero_bytes(31), 0) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match mix_in_selector(zero_bytes(32), 128) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidUnionSelector")
  }
  match mix_in_active_fields(zero_bytes(31), [true]) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "spec: List[uint8, 0] empty list root equals mix_in_length(zero32, 0)" {
  let ty = ssz_list(ssz_uint8(), 0UL)
  let r = must_root(ty, val_seq([]))
  let z1 = match zero_hash(1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(r, z1))
}

///|
test "spec: List[Container, 1] has chunk depth 0 for data subtree" {
  let c = ssz_container("C", [ssz_field("x", ssz_uint64())])
  let ty = ssz_list(c, 1UL)
  let v = val_seq([val_container([("x", val_uint64(99UL))])])
  let r = must_root(ty, v)
  let exp = match mix_in_length(u64_to_chunk(99UL), 1UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(r, exp))
  match compile_path(ty, "[0].x") {
    Ok(g) => inspect(g, content="2")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: get_merkle_node rejects gindex 0 and descending past basic leaf" {
  match get_merkle_node(ssz_uint64(), val_uint64(1UL), 0UL) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
  match get_merkle_node(ssz_uint64(), val_uint64(1UL), 2UL) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
}

///|
test "spec: get_merkle_node resolves internal node of 5-field container" {
  let ty = ssz_container("Five", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_uint64()),
    ssz_field("c", ssz_uint64()),
    ssz_field("d", ssz_uint64()),
    ssz_field("e", ssz_uint64()),
  ])
  let v = val_container([
    ("a", val_uint64(1UL)),
    ("b", val_uint64(2UL)),
    ("c", val_uint64(3UL)),
    ("d", val_uint64(4UL)),
    ("e", val_uint64(5UL)),
  ])
  // Internal node 4 = H(a, b)
  let n4 = match get_merkle_node(ty, v, 4UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  let exp4 = match sha256_pair(u64_to_chunk(1UL), u64_to_chunk(2UL)) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(n4, exp4))
  // Padding leaf 15 = zero32
  let n15 = match get_merkle_node(ty, v, 15UL) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(n15, zero_bytes(32)))
}

///|
test "spec: SingleProof::to_json and MultiProof::to_json emit valid JSON" {
  let ty = ssz_container("Pair", [
    ssz_field("a", ssz_uint64()),
    ssz_field("b", ssz_uint64()),
  ])
  let v = val_container([("a", val_uint64(1UL)), ("b", val_uint64(2UL))])
  let sp = match create_single_proof(ty, v, 2UL) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match parse_json(sp.to_json()) {
    Ok(_) => assert_true(true)
    Err(e) => abort("SingleProof JSON invalid: \{e.to_display()}")
  }
  let mp = match create_multi_proof(ty, v, [2UL, 3UL]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match parse_json(mp.to_json()) {
    Ok(_) => assert_true(true)
    Err(e) => abort("MultiProof JSON invalid: \{e.to_display()}")
  }
}

///|
test "spec: basic Vector[uint64, 8] element path maps 4 elements per 32-byte chunk" {
  let ty = ssz_vector(ssz_uint64(), 8)
  // chunk 0 holds [0..3], chunk 1 holds [4..7]
  match compile_path(ty, "[0]") {
    Ok(g) => inspect(g, content="2")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "[3]") {
    Ok(g) => inspect(g, content="2")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "[4]") {
    Ok(g) => inspect(g, content="3")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "[7]") {
    Ok(g) => inspect(g, content="3")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: basic List[uint64, 16] element path maps into data subtree" {
  let ty = ssz_list(ssz_uint64(), 16UL)
  // 16 uint64s = 4 chunks (depth 2). Data subtree = 2, chunk 0 = 8, chunk 1 = 9
  match compile_path(ty, "[0]") {
    Ok(g) => inspect(g, content="8")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "[5]") {
    Ok(g) => inspect(g, content="9")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "__length__") {
    Ok(g) => inspect(g, content="3")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: ProgressiveList path compilation across tiers 0, 1, 2, 3" {
  let ty = ssz_progressive_list(ssz_byte_vector(32))
  // root=1, data=2, tier0(cap=1): left=4 -> idx 0 = 4
  match compile_path(ty, "[0]") {
    Ok(g) => inspect(g, content="4")
    Err(e) => abort(e.to_display())
  }
  // tier1(cap=4, depth=2): data=2 -> right=5 -> left=10 -> idx 1..4 = 40..43
  match compile_path(ty, "[1]") {
    Ok(g) => inspect(g, content="40")
    Err(e) => abort(e.to_display())
  }
  match compile_path(ty, "[4]") {
    Ok(g) => inspect(g, content="43")
    Err(e) => abort(e.to_display())
  }
  // tier2(cap=16, depth=4): data=2 -> right=5 -> right=11 -> left=22 -> idx 5 = (22 << 4) + 0 = 352
  match compile_path(ty, "[5]") {
    Ok(g) => inspect(g, content="352")
    Err(e) => abort(e.to_display())
  }
  // tier3(cap=64, depth=6): idx 21 (1+4+16=21) -> data=2->5->11->23->46 -> (46 << 6) = 2944
  match compile_path(ty, "[21]") {
    Ok(g) => inspect(g, content="2944")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: ProgressiveList with 22 elements verifies proof into tier 3" {
  let ty = ssz_progressive_list(ssz_byte_vector(32))
  let items : Array[SszValue] = []
  for i = 0; i < 22; i = i + 1 {
    items.push(val_bytes(u64_to_chunk((i + 100).to_uint64())))
  }
  let v = val_seq(items)
  let root = must_root(ty, v)
  let mp = match
    prove_paths(ty, v, ["[0]", "[4]", "[20]", "[21]", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(mp.leaves[3], u64_to_chunk(121UL)))
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="tier-3 ProgressiveList proof failed")
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: StableContainer with variable fields active and inactive combinations" {
  let ty = ssz_stable_container(
    "FlexMsg",
    [
      ssz_field("a", ssz_byte_list(32UL)),
      ssz_field("b", ssz_uint64()),
      ssz_field("c", ssz_byte_list(32UL)),
    ],
    4,
  )
  // Test all 8 active-field bitmask combinations!
  for mask = 0; mask < 8; mask = mask + 1 {
    let fa : SszValue? = if (mask & 1) != 0 {
      Some(val_bytes([b'\xaa', b'\xbb']))
    } else {
      None
    }
    let fb : SszValue? = if (mask & 2) != 0 {
      Some(val_uint64(42UL))
    } else {
      None
    }
    let fc : SszValue? = if (mask & 4) != 0 {
      Some(val_bytes([b'\xcc']))
    } else {
      None
    }
    let v = val_stable_container([("a", fa), ("b", fb), ("c", fc)])
    let enc = must_encode(ty, v)
    let dec = must_decode(ty, enc)
    assert_true(
      dec.equal(v),
      msg="StableContainer mask \{mask} roundtrip failed",
    )
    let root = must_root(ty, v)
    let p = match prove_by_path(ty, v, "__active_fields__") {
      Ok(pr) => pr
      Err(e) => abort(e.to_display())
    }
    match verify_single_proof(p, root) {
      Ok(ok) => assert_true(ok, msg="active_fields proof mask \{mask}")
      Err(e) => abort(e.to_display())
    }
  }
}

///|
test "spec: StableContainer JSON omits null/missing fields identically" {
  let ty = ssz_stable_container(
    "Opt",
    [ssz_field("x", ssz_uint64()), sz_field_helper("y", ssz_bool())],
    4,
  )
  let v1 = match value_from_json(ty, "{\"x\":\"5\"}") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let v2 = match value_from_json(ty, "{\"x\":\"5\",\"y\":null}") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  assert_true(v1.equal(v2))
}

///|
fn sz_field_helper(name : String, ft : SszType) -> SszField {
  ssz_field(name, ft)
}

///|
test "spec: SszValue::equal returns false across mismatched variants" {
  assert_true(!val_bool(false).equal(val_uint8(0)))
  assert_true(!val_uint8(1).equal(val_uint16(1)))
  assert_true(!val_uint32(1U).equal(val_uint64(1UL)))
  assert_true(!val_bytes([b'\x00']).equal(val_bits([false])))
  assert_true(!val_union(0, None).equal(val_union(1, None)))
  assert_true(!val_union(0, None).equal(val_union(0, Some(val_bool(false)))))
}

///|
test "spec: validate_value catches type mismatch, wrong container field order, and bad union" {
  match validate_value(ssz_bool(), val_uint8(1), SszBudget::default()) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
  let c = ssz_container("AB", [
    ssz_field("a", ssz_uint8()),
    ssz_field("b", ssz_uint8()),
  ])
  match
    validate_value(
      c,
      val_container([("b", val_uint8(1)), ("a", val_uint8(2))]),
      SszBudget::default(),
    ) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
  let u = ssz_union([None, Some(ssz_uint8())])
  match
    validate_value(u, val_union(0, Some(val_uint8(1))), SszBudget::default()) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
  match validate_value(u, val_union(1, None), SszBudget::default()) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
}

///|
test "spec: value_from_json rejects uint32 overflow and invalid hex" {
  match value_from_json(ssz_uint32(), "4294967296") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
  match value_from_json(ssz_byte_vector(4), "\"0x1234\"") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match value_from_json(ssz_bool(), "1") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="TypeMismatch")
  }
}

///|
test "spec: deep nested Vector[Vector[Container, 2], 2] encode, HTR, and MultiProof" {
  let cell_ty = ssz_container("Cell", [
    ssz_field("v", ssz_uint64()),
    ssz_field("tag", ssz_byte_vector(32)),
  ])
  let grid_ty = ssz_vector(ssz_vector(cell_ty, 2), 2)
  let mk = fn(n : UInt64) {
    val_container([
      ("v", val_uint64(n)),
      ("tag", val_bytes(u64_to_chunk(n * 10UL))),
    ])
  }
  let grid = val_seq([val_seq([mk(1UL), mk(2UL)]), val_seq([mk(3UL), mk(4UL)])])
  let enc = must_encode(grid_ty, grid)
  inspect(enc.length(), content="160")
  assert_true(must_decode(grid_ty, enc).equal(grid))
  let root = must_root(grid_ty, grid)
  let mp = match prove_paths(grid_ty, grid, ["[0][0].v", "[1][1].tag"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: Container with 16 fields MerkleCache stress update" {
  let fields : Array[SszField] = []
  let entries : Array[(String, SszValue)] = []
  for i = 0; i < 16; i = i + 1 {
    fields.push(ssz_field("k\{i}", ssz_uint64()))
    entries.push(("k\{i}", val_uint64(i.to_uint64())))
  }
  let ty = ssz_container("Sixteen", fields)
  let cache = match MerkleCache::new(ty, val_container(entries)) {
    Ok(c) => c
    Err(e) => abort(e.to_display())
  }
  for i = 0; i < 16; i = i + 1 {
    let nv = val_uint64((i * 100 + 7).to_uint64())
    entries[i] = ("k\{i}", nv)
    let r = match cache.update_field("k\{i}", nv) {
      Ok(x) => x
      Err(e) => abort(e.to_display())
    }
    assert_true(bytes_equal(r, must_root(ty, val_container(entries))))
  }
  inspect(cache.update_count(), content="16")
}

///|
test "spec: get_helper_indices rejects empty input and gindex 0" {
  match get_helper_indices([]) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
  match get_helper_indices([0UL, 4UL]) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
}

///|
test "spec: verify_single_proof and verify_multi_proof reject non-32-byte expected_root" {
  let sp = SingleProof::new(1UL, zero_bytes(32), [])
  match verify_single_proof(sp, zero_bytes(16)) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
  let mp = MultiProof::new([1UL], [zero_bytes(32)], [])
  match verify_multi_proof(mp, zero_bytes(16)) {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
}

///|
test "spec: variable Container with empty trailing variable fields" {
  let ty = ssz_container("TrailingEmpties", [
    ssz_field("a", ssz_byte_list(16UL)),
    ssz_field("b", ssz_byte_list(16UL)),
    ssz_field("c", ssz_byte_list(16UL)),
  ])
  let v = val_container([
    ("a", val_bytes([b'\x01'])),
    ("b", val_bytes([])),
    ("c", val_bytes([])),
  ])
  let enc = must_encode(ty, v)
  // offsets: [12, 13, 13], body: [0x01]
  inspect(bytes_to_hex(enc), content="0x0c0000000d0000000d00000001")
  assert_true(must_decode(ty, enc).equal(v))
}

///|
test "spec: List[Bitlist[8], 4] nested variable bitlists round-trip and HTR" {
  let ty = ssz_list(ssz_bitlist(8UL), 4UL)
  let v = val_seq([
    val_bits([]),
    val_bits([true]),
    val_bits([false, true, true, false, true, false, false, true]),
  ])
  let enc = must_encode(ty, v)
  assert_true(must_decode(ty, enc).equal(v))
  let root = must_root(ty, v)
  let mp = match
    prove_paths(ty, v, ["[0].__length__", "[2].__length__", "__length__"]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok)
    Err(e) => abort(e.to_display())
  }
}

///|
test "spec: compile_path rejects metadata on incompatible types" {
  match compile_path(ssz_uint64(), "__length__") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
  match compile_path(ssz_uint64(), "__selector__") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
  match compile_path(ssz_uint64(), "__active_fields__") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
}

///|
test "spec: compile_path rejects navigating past terminal leaf" {
  let ty = ssz_list(ssz_uint64(), 16UL)
  match compile_path(ty, "__length__.extra") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
  match compile_path(ty, "[0].extra") {
    Ok(_) => assert_true(false)
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
}

///|
test "spec: schema DSL parses nested vector, list, bitvector, bitlist, union, container" {
  let dsl =
    #|{"kind":"container","name":"Complex","fields":[{"name":"v","type":{"kind":"vector","element":"uint16","length":3}},{"name":"l","type":{"kind":"list","element":"bytes32","limit":"1099511627776"}},{"name":"bv","type":{"kind":"bitvector","length":12}},{"name":"bl","type":{"kind":"bitlist","limit":64}},{"name":"u","type":{"kind":"union","variants":[null,"uint8",{"kind":"byte_list","limit":32}]}}]}
  let ty = match parse_schema_json(dsl) {
    Ok(t) => t
    Err(e) => abort(e.to_display())
  }
  let dv = match default_value(ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let enc = must_encode(ty, dv)
  assert_true(must_decode(ty, enc).equal(dv))
  let r = must_root(ty, dv)
  inspect(r.length(), content="32")
}

///|
test "spec: parse_uint64_str boundary values 0 and 2^64-1" {
  match parse_uint64_str("0") {
    Ok(v) => inspect(v, content="0")
    Err(e) => abort(e.to_display())
  }
  match parse_uint64_str("18446744073709551615") {
    Ok(v) => inspect(v, content="18446744073709551615")
    Err(e) => abort(e.to_display())
  }
  match parse_uint64_str("18446744073709551616") {
    Ok(_) => assert_true(false, msg="2^64 must overflow uint64")
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
}

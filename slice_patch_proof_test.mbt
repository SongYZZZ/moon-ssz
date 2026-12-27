///|
test "ssz_patch_by_path matches full decode-mutate-encode across fixed, variable, nested, union, bitfield, and EIP-7495/7916 types" {
  let inner_ty = ssz_container("ValidatorLite", [
    ssz_field("balance", ssz_uint64()),
    ssz_field("tag", ssz_byte_list(32UL)),
  ])
  let state_ty = ssz_container("MiniState", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("graffiti", ssz_byte_vector(4)),
    ssz_field("extra", ssz_byte_list(64UL)),
    ssz_field("bits", ssz_bitvector(10)),
    ssz_field("bitlist", ssz_bitlist(32UL)),
    ssz_field("pbits", ssz_progressive_bitlist()),
    ssz_field("validators", ssz_list(inner_ty, 16UL)),
    ssz_field("pitems", ssz_progressive_list(ssz_byte_list(32UL))),
    ssz_field(
      "opt_union",
      ssz_union([None, Some(ssz_uint64()), Some(ssz_byte_list(16UL))]),
    ),
  ])
  let v0 = val_container([
    ("slot", val_uint64(12UL)),
    ("graffiti", val_bytes([b'\x01', b'\x02', b'\x03', b'\x04'])),
    ("extra", val_bytes([b'\xaa', b'\xbb'])),
    (
      "bits",
      val_bits([
        true, false, false, true, false, false, false, false, true, false,
      ]),
    ),
    ("bitlist", val_bits([false, true, false, true, true])),
    ("pbits", val_bits([true, false, true])),
    (
      "validators",
      val_seq([
        val_container([
          ("balance", val_uint64(32000UL)),
          ("tag", val_bytes([b'\x11'])),
        ]),
        val_container([
          ("balance", val_uint64(64000UL)),
          ("tag", val_bytes([b'\x22', b'\x33', b'\x44'])),
        ]),
      ]),
    ),
    ("pitems", val_seq([val_bytes([b'\x99', b'\x88']), val_bytes([b'\x77'])])),
    ("opt_union", val_union(2, Some(val_bytes([b'\xca', b'\xfe'])))),
  ])

  let raw0 = ssz_encode(state_ty, v0).unwrap()

  // Direct bit-index decode on Bitvector, Bitlist, and ProgressiveBitlist
  assert_true(
    ssz_decode_by_path(state_ty, raw0, "bits[0]").unwrap().equal(val_bool(true)),
  )
  assert_true(
    ssz_decode_by_path(state_ty, raw0, "bits[1]")
    .unwrap()
    .equal(val_bool(false)),
  )
  assert_true(
    ssz_decode_by_path(state_ty, raw0, "bits[8]").unwrap().equal(val_bool(true)),
  )
  assert_true(ssz_decode_by_path(state_ty, raw0, "bits[10]") is Err(_))
  assert_true(
    ssz_decode_by_path(state_ty, raw0, "bitlist[1]")
    .unwrap()
    .equal(val_bool(true)),
  )
  assert_true(ssz_decode_by_path(state_ty, raw0, "bitlist[5]") is Err(_))
  assert_true(
    ssz_decode_by_path(state_ty, raw0, "pbits[2]")
    .unwrap()
    .equal(val_bool(true)),
  )

  // Sequence of surgical raw SSZ patches (growing and shrinking variable fields!)
  let raw1 = ssz_patch_by_path(state_ty, raw0, "slot", val_uint64(99UL)).unwrap()
  let raw2 = ssz_patch_by_path(state_ty, raw1, "graffiti[2]", val_uint8(0xff)).unwrap()
  let raw3 = ssz_patch_by_path(
    state_ty,
    raw2,
    "extra",
    val_bytes([b'\x10', b'\x20', b'\x30', b'\x40', b'\x50', b'\x60']),
  ).unwrap()
  let raw4 = ssz_patch_by_path(state_ty, raw3, "bits[1]", val_bool(true)).unwrap()
  let raw5 = ssz_patch_by_path(state_ty, raw4, "bitlist[0]", val_bool(true)).unwrap()
  let raw6 = ssz_patch_by_path(state_ty, raw5, "pbits[1]", val_bool(true)).unwrap()
  let raw7 = ssz_patch_by_path(
    state_ty,
    raw6,
    "validators[0].tag",
    val_bytes([b'\xa1', b'\xa2', b'\xa3', b'\xa4']),
  ).unwrap()
  let raw8 = ssz_patch_by_path(
    state_ty,
    raw7,
    "validators[1].tag",
    val_bytes([]),
  ).unwrap()
  let raw9 = ssz_patch_by_path(
    state_ty,
    raw8,
    "pitems[0]",
    val_bytes([b'\x05']),
  ).unwrap()
  let raw10 = ssz_patch_by_path(
    state_ty,
    raw9,
    "opt_union[2]",
    val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef']),
  ).unwrap()

  let expected_val = val_container([
    ("slot", val_uint64(99UL)),
    ("graffiti", val_bytes([b'\x01', b'\x02', b'\xff', b'\x04'])),
    ("extra", val_bytes([b'\x10', b'\x20', b'\x30', b'\x40', b'\x50', b'\x60'])),
    (
      "bits",
      val_bits([
        true, true, false, true, false, false, false, false, true, false,
      ]),
    ),
    ("bitlist", val_bits([true, true, false, true, true])),
    ("pbits", val_bits([true, true, true])),
    (
      "validators",
      val_seq([
        val_container([
          ("balance", val_uint64(32000UL)),
          ("tag", val_bytes([b'\xa1', b'\xa2', b'\xa3', b'\xa4'])),
        ]),
        val_container([("balance", val_uint64(64000UL)), ("tag", val_bytes([]))]),
      ]),
    ),
    ("pitems", val_seq([val_bytes([b'\x05']), val_bytes([b'\x77'])])),
    (
      "opt_union",
      val_union(2, Some(val_bytes([b'\xde', b'\xad', b'\xbe', b'\xef']))),
    ),
  ])
  let expected_bytes = ssz_encode(state_ty, expected_val).unwrap()
  assert_eq(raw10, expected_bytes)

  // StableContainer active-field variable patching & inactive-field rejection
  let st_ty = ssz_stable_container(
    "StableOrder",
    [
      ssz_field("id", ssz_uint64()),
      ssz_field("note", ssz_byte_list(32UL)),
      ssz_field("hidden", ssz_uint32()),
    ],
    8,
  )
  let st_val = val_stable_container([
    ("id", Some(val_uint64(7UL))),
    ("note", Some(val_bytes([b'\x01']))),
    ("hidden", None),
  ])
  let st_raw = ssz_encode(st_ty, st_val).unwrap()
  let st_patched = ssz_patch_by_path(
    st_ty,
    st_raw,
    "note",
    val_bytes([b'\x11', b'\x22', b'\x33']),
  ).unwrap()
  let st_expected = ssz_encode(
    st_ty,
    val_stable_container([
      ("id", Some(val_uint64(7UL))),
      ("note", Some(val_bytes([b'\x11', b'\x22', b'\x33']))),
      ("hidden", None),
    ]),
  ).unwrap()
  assert_eq(st_patched, st_expected)
  assert_true(
    ssz_patch_by_path(st_ty, st_raw, "hidden", val_uint32(1U)) is Err(_),
  )
}

///|
test "verify_single_proof_by_path and verify_multi_proof_by_paths reject forged leaf claims and closed-interval limit=0 lists" {
  // Closed-interval lower endpoint `limit = 0` for List, ByteList, and Bitlist
  let zero_container = ssz_container("ZeroLimits", [
    ssz_field("empty_list", ssz_list(ssz_uint64(), 0UL)),
    ssz_field("empty_bytes", ssz_byte_list(0UL)),
    ssz_field("empty_bits", ssz_bitlist(0UL)),
  ])
  let zero_val = val_container([
    ("empty_list", val_seq([])),
    ("empty_bytes", val_bytes([])),
    ("empty_bits", val_bits([])),
  ])
  let z_raw = ssz_encode(zero_container, zero_val).unwrap()
  let z_dec = ssz_decode(zero_container, z_raw).unwrap()
  assert_true(z_dec.equal(zero_val))
  let z_root = hash_tree_root(zero_container, zero_val).unwrap()
  assert_eq(z_root.length(), 32)

  // Variable Vector Int32 offset-table overflow guard (`600_000_000 * 4 > Int32::max_value`)
  let huge_var_vec = ssz_vector(ssz_byte_list(16UL), 600_000_000)
  assert_true(ssz_decode(huge_var_vec, []) is Err(_))
  assert_true(ssz_slice_by_path(huge_var_vec, [], "[0]") is Err(_))

  // Typed path single-proof & multi-proof verification + forged claimed value rejection
  let hdr_ty = ssz_container("Header", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer", ssz_uint64()),
    ssz_field("notes", ssz_list(ssz_byte_vector(32), 8UL)),
  ])
  let note0 = zero_bytes(32)
  note0[0] = b'\x42'
  let hdr_val = val_container([
    ("slot", val_uint64(555UL)),
    ("proposer", val_uint64(77UL)),
    ("notes", val_seq([val_bytes(note0)])),
  ])
  let root = hash_tree_root(hdr_ty, hdr_val).unwrap()
  let sp = prove_by_path(hdr_ty, hdr_val, "slot").unwrap()
  assert_eq(
    verify_single_proof_by_path(hdr_ty, "slot", val_uint64(555UL), sp, root).unwrap(),
    true,
  )
  // Valid proof for `slot`, but verifier checks wrong path `"proposer"` or forged value `556UL` -> must return false!
  assert_eq(
    verify_single_proof_by_path(hdr_ty, "proposer", val_uint64(555UL), sp, root).unwrap(),
    false,
  )
  assert_eq(
    verify_single_proof_by_path(hdr_ty, "slot", val_uint64(556UL), sp, root).unwrap(),
    false,
  )

  let paths = ["slot", "notes[0]", "notes.__length__"]
  let mp = prove_paths(hdr_ty, hdr_val, paths).unwrap()
  assert_eq(
    verify_multi_proof_by_paths(
      hdr_ty,
      paths,
      [val_uint64(555UL), val_bytes(note0), val_uint64(1UL)],
      mp,
      root,
    ).unwrap(),
    true,
  )
  // Forged length claim `2UL` on valid proof -> must return false!
  assert_eq(
    verify_multi_proof_by_paths(
      hdr_ty,
      paths,
      [val_uint64(555UL), val_bytes(note0), val_uint64(2UL)],
      mp,
      root,
    ).unwrap(),
    false,
  )
}

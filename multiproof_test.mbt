///|
test "get_helper_indices computes minimal descending set for sibling pairs and mixed depths" {
  // Sibling pair [8, 9] -> helpers are [5, 3] (8 and 9 prove 4 without needing each other as helpers)
  match get_helper_indices([8UL, 9UL]) {
    Ok(h) => assert_true(same_u64s(h, [5UL, 3UL]), msg="helpers([8,9])")
    Err(e) => abort(e.to_display())
  }
  // Mixed depths [8, 5, 3]: 8 needs 9 -> forms 4; 4+5=2; 2+3=1 -> ONLY helper is [9]!
  match get_helper_indices([8UL, 5UL, 3UL]) {
    Ok(h) => assert_true(same_u64s(h, [9UL]), msg="helpers([8,5,3]) == [9]")
    Err(e) => abort(e.to_display())
  }
  // Root [1] needs 0 helpers
  match get_helper_indices([1UL]) {
    Ok(h) => assert_true(same_u64s(h, []), msg="helpers([1]) == []")
    Err(e) => abort(e.to_display())
  }
  // Unsorted / differing depths [13, 8, 25]
  match get_helper_indices([13UL, 8UL, 25UL]) {
    Ok(h) =>
      assert_true(same_u64s(h, [24UL, 9UL, 7UL, 5UL]), msg="helpers([13,8,25])")
    Err(e) => abort(e.to_display())
  }
}

///|
test "MultiProof proves 3 fields at differing depths simultaneously with minimal helpers" {
  let validator_ty = ssz_container("Validator", [
    ssz_field("pubkey", ssz_byte_vector(48)),
    ssz_field("effective_balance", ssz_uint64()),
    ssz_field("slashed", ssz_bool()),
  ])
  let state_ty = ssz_container("MiniBeaconState", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("genesis_time", ssz_uint64()),
    ssz_field("validators", ssz_list(validator_ty, 16UL)),
    ssz_field("finalized_root", ssz_byte_vector(32)),
  ])
  let pk0 = zero_bytes(48)
  pk0[0] = b'\xaa'
  let pk1 = zero_bytes(48)
  pk1[0] = b'\xbb'
  let fin = zero_bytes(32)
  fin[31] = b'\x99'
  let st = val_container([
    ("slot", val_uint64(5000UL)),
    ("genesis_time", val_uint64(1606824023UL)),
    (
      "validators",
      val_seq([
        val_container([
          ("pubkey", val_bytes(pk0)),
          ("effective_balance", val_uint64(32_000_000_000UL)),
          ("slashed", val_bool(false)),
        ]),
        val_container([
          ("pubkey", val_bytes(pk1)),
          ("effective_balance", val_uint64(16_000_000_000UL)),
          ("slashed", val_bool(true)),
        ]),
      ]),
    ),
    ("finalized_root", val_bytes(fin)),
  ])
  let root = must_root(state_ty, st)
  // Top container has 4 fields -> depth 2 -> gindices:
  //   slot = 4, genesis_time = 5, validators = 6, finalized_root = 7
  // validators (List[Validator, 16]):
  //   data = 12, __length__ = 13
  //   validators[1] = (12 << 4) + 1 = 193
  //   validators[1].effective_balance (field 1 of 3 -> depth 2 -> rel gindex 5):
  //     concat(193, 5) = (193 << 2) + 1 = 773!
  let targets : Array[UInt64] = [4UL, 13UL, 773UL, 7UL]
  let mp = match create_multi_proof(state_ty, st, targets) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  // Verify exact leaf values
  assert_true(bytes_equal(mp.leaves[0], u64_to_chunk(5000UL)), msg="slot leaf")
  assert_true(bytes_equal(mp.leaves[1], u64_to_chunk(2UL)), msg="len leaf")
  assert_true(
    bytes_equal(mp.leaves[2], u64_to_chunk(16_000_000_000UL)),
    msg="balance leaf",
  )
  assert_true(bytes_equal(mp.leaves[3], fin), msg="finalized_root leaf")
  // Verify multi-proof!
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="multi-proof must verify")
    Err(e) => abort(e.to_display())
  }
  // Tamper one leaf -> must fail
  let bad_leaves : Array[Array[Byte]] = []
  for l in mp.leaves {
    bad_leaves.push(clone_bytes(l))
  }
  bad_leaves[2][0] = ((bad_leaves[2][0].to_int() ^ 1) & 0xff).to_byte()
  let bad_mp = MultiProof::new(mp.gindices, bad_leaves, mp.helpers)
  match verify_multi_proof(bad_mp, root) {
    Ok(ok) => assert_true(!ok, msg="tampered multi-proof leaf must fail")
    Err(e) => abort(e.to_display())
  }
  // Tamper one helper -> must fail
  let bad_helpers : Array[Array[Byte]] = []
  for h in mp.helpers {
    bad_helpers.push(clone_bytes(h))
  }
  bad_helpers[0][0] = ((bad_helpers[0][0].to_int() ^ 1) & 0xff).to_byte()
  let bad_mp2 = MultiProof::new(mp.gindices, mp.leaves, bad_helpers)
  match verify_multi_proof(bad_mp2, root) {
    Ok(ok) => assert_true(!ok, msg="tampered multi-proof helper must fail")
    Err(e) => abort(e.to_display())
  }
}

///|
test "MultiProof detects inconsistent ancestor/descendant overlap" {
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
  // Prove both internal node 2 and its child 5 -> valid when consistent
  let mp = match create_multi_proof(ty, v, [2UL, 5UL]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="consistent ancestor+descendant must pass")
    Err(e) => abort(e.to_display())
  }
  // Corrupt child 5 while leaving ancestor 2 intact -> MUST fail with InvalidProof!
  let bad_leaves : Array[Array[Byte]] = [
    clone_bytes(mp.leaves[0]),
    u64_to_chunk(999UL),
  ]
  let bad_mp = MultiProof::new(mp.gindices, bad_leaves, mp.helpers)
  match verify_multi_proof(bad_mp, root) {
    Ok(_) =>
      assert_true(false, msg="inconsistent ancestor/descendant must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidProof")
  }
}

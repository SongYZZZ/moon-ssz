///|
test "compile_path resolves nested container, list, element, and metadata gindices" {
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
  match compile_path(state_ty, "") {
    Ok(g) => inspect(g, content="1")
    Err(e) => abort(e.to_display())
  }
  match compile_path(state_ty, "slot") {
    Ok(g) => inspect(g, content="4")
    Err(e) => abort(e.to_display())
  }
  match compile_path(state_ty, "validators.__length__") {
    Ok(g) => inspect(g, content="13")
    Err(e) => abort(e.to_display())
  }
  match compile_path(state_ty, "validators[1].effective_balance") {
    Ok(g) => inspect(g, content="773")
    Err(e) => abort(e.to_display())
  }
  // pubkey is ByteVector[48] -> 2 chunks (depth 1): chunk 0 = (772 << 1) = 1544, chunk 1 = 1545
  match compile_path(state_ty, "validators[1].pubkey[1]") {
    Ok(g) => inspect(g, content="1545")
    Err(e) => abort(e.to_display())
  }
  // Out-of-bounds list index -> LengthOutOfBounds
  match compile_path(state_ty, "validators[16].slashed") {
    Ok(_) => assert_true(false, msg="index 16 >= limit 16 must fail")
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  // Unknown field -> InvalidPath
  match compile_path(state_ty, "validators[0].nonexistent") {
    Ok(_) => assert_true(false, msg="unknown field must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidPath")
  }
}

///|
test "prove_by_path and prove_paths verify end-to-end" {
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
  pk0[0] = b'\x11'
  let pk1 = zero_bytes(48)
  pk1[0] = b'\x22'
  let st = val_container([
    ("slot", val_uint64(9001UL)),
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
          ("effective_balance", val_uint64(28_000_000_000UL)),
          ("slashed", val_bool(true)),
        ]),
      ]),
    ),
    ("finalized_root", val_bytes(zero_bytes(32))),
  ])
  let root = must_root(state_ty, st)
  let sp = match
    prove_by_path(state_ty, st, "validators[1].effective_balance") {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(sp.leaf, u64_to_chunk(28_000_000_000UL)))
  match verify_single_proof(sp, root) {
    Ok(ok) => assert_true(ok, msg="prove_by_path failed verification")
    Err(e) => abort(e.to_display())
  }
  let mp = match
    prove_paths(state_ty, st, [
      "slot", "validators.__length__", "validators[1].effective_balance", "validators[0].slashed",
    ]) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_multi_proof(mp, root) {
    Ok(ok) => assert_true(ok, msg="prove_paths failed verification")
    Err(e) => abort(e.to_display())
  }
}

///|
test "MerkleCache incremental updates and cached proofs match full hash_tree_root" {
  let ty = ssz_container("AccountState", [
    ssz_field("nonce", ssz_uint64()),
    ssz_field("balance", ssz_uint256()),
    ssz_field("code_hash", ssz_byte_vector(32)),
    ssz_field("storage_root", ssz_byte_vector(32)),
    ssz_field("active", ssz_bool()),
  ])
  let v0 = val_container([
    ("nonce", val_uint64(1UL)),
    ("balance", val_uint256(UInt256::from_uint64(1000UL))),
    ("code_hash", val_bytes(zero_bytes(32))),
    ("storage_root", val_bytes(zero_bytes(32))),
    ("active", val_bool(true)),
  ])
  let cache = match MerkleCache::new(ty, v0) {
    Ok(c) => c
    Err(e) => abort(e.to_display())
  }
  assert_true(
    bytes_equal(cache.root(), must_root(ty, v0)),
    msg="initial cache root",
  )
  inspect(cache.field_count(), content="5")
  inspect(cache.update_count(), content="0")
  // Update nonce -> 42 and balance -> 99999
  let r1 = match cache.update_field("nonce", val_uint64(42UL)) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let r2 = match
    cache.update_field("balance", val_uint256(UInt256::from_uint64(99999UL))) {
    Ok(r) => r
    Err(e) => abort(e.to_display())
  }
  let _ = r1
  inspect(cache.update_count(), content="2")
  let v2 = val_container([
    ("nonce", val_uint64(42UL)),
    ("balance", val_uint256(UInt256::from_uint64(99999UL))),
    ("code_hash", val_bytes(zero_bytes(32))),
    ("storage_root", val_bytes(zero_bytes(32))),
    ("active", val_bool(true)),
  ])
  let expected = must_root(ty, v2)
  assert_true(
    bytes_equal(r2, expected),
    msg="incremental root must equal full root",
  )
  assert_true(
    bytes_equal(cache.root(), expected),
    msg="cache.root() must equal full root",
  )
  // Cached proof for "balance" must verify against expected root
  let proof = match cache.prove_field("balance") {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  match verify_single_proof(proof, expected) {
    Ok(ok) => assert_true(ok, msg="cached field proof failed")
    Err(e) => abort(e.to_display())
  }
}

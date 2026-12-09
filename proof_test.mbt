///|
fn same_u64s(a : Array[UInt64], b : Array[UInt64]) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i = 0; i < a.length(); i = i + 1 {
    if a[i] != b[i] {
      return false
    }
  }
  true
}

///|
test "gindex basic operations and overflow protection" {
  match get_generalized_index_length(1UL) {
    Ok(d) => inspect(d, content="0")
    Err(e) => abort(e.to_display())
  }
  match get_generalized_index_length(8UL) {
    Ok(d) => inspect(d, content="3")
    Err(e) => abort(e.to_display())
  }
  match get_generalized_index_length(0UL) {
    Ok(_) => assert_true(false, msg="gindex 0 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidGindex")
  }
  match get_generalized_index_sibling(5UL) {
    Ok(s) => inspect(s, content="4")
    Err(e) => abort(e.to_display())
  }
  match get_generalized_index_parent(5UL) {
    Ok(p) => inspect(p, content="2")
    Err(e) => abort(e.to_display())
  }
  match get_generalized_index_child(5UL, true) {
    Ok(c) => inspect(c, content="11")
    Err(e) => abort(e.to_display())
  }
  // concat([3, 5]) -> 3 = 11_2, 5 = 101_2 -> 1101_2 = 13
  match concat_generalized_indices([3UL, 5UL]) {
    Ok(c) => inspect(c, content="13")
    Err(e) => abort(e.to_display())
  }
  // Overflow protection: concat 2 indices of depth 40 -> 80 > 62
  let big = 1UL << 40
  match concat_generalized_indices([big, big]) {
    Ok(_) => assert_true(false, msg="depth 80 concat must overflow")
    Err(e) => inspect(e.kind().to_string(), content="GindexOverflow")
  }
}

///|
test "get_branch_indices and get_path_indices match Ethereum spec" {
  match get_branch_indices(1UL) {
    Ok(b) => assert_true(same_u64s(b, []), msg="root branch is empty")
    Err(e) => abort(e.to_display())
  }
  match get_path_indices(1UL) {
    Ok(p) => assert_true(same_u64s(p, []), msg="root path is empty")
    Err(e) => abort(e.to_display())
  }
  // For gindex 13 (1101_2): branch = [12, 7, 2], path = [13, 6, 3]
  match get_branch_indices(13UL) {
    Ok(b) => assert_true(same_u64s(b, [12UL, 7UL, 2UL]), msg="branch(13)")
    Err(e) => abort(e.to_display())
  }
  match get_path_indices(13UL) {
    Ok(p) => assert_true(same_u64s(p, [13UL, 6UL, 3UL]), msg="path(13)")
    Err(e) => abort(e.to_display())
  }
}

///|
test "SingleProof creation, verification, and tamper detection on BeaconBlockHeader" {
  let header_ty = ssz_container("BeaconBlockHeader", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
  ])
  let sr = zero_bytes(32)
  sr[0] = b'\xaa'
  sr[31] = b'\x55'
  let hdr = val_container([
    ("slot", val_uint64(1024UL)),
    ("proposer_index", val_uint64(77UL)),
    ("parent_root", val_bytes(zero_bytes(32))),
    ("state_root", val_bytes(sr)),
    ("body_root", val_bytes(zero_bytes(32))),
  ])
  let root = must_root(header_ty, hdr)
  // 5 fields -> depth 3 -> state_root is field 3 -> gindex = 8 + 3 = 11
  let proof = match create_single_proof(header_ty, hdr, 11UL) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  inspect(proof.branch.length(), content="3")
  assert_true(bytes_equal(proof.leaf, sr), msg="leaf equals state_root")
  match verify_single_proof(proof, root) {
    Ok(ok) => assert_true(ok, msg="valid single proof must verify")
    Err(e) => abort(e.to_display())
  }
  // Tamper 1 bit in leaf -> verification MUST return Ok(false)
  let bad_leaf = clone_bytes(proof.leaf)
  bad_leaf[0] = b'\xab'
  let tampered = SingleProof::new(proof.gindex, bad_leaf, proof.branch)
  match verify_single_proof(tampered, root) {
    Ok(ok) => assert_true(!ok, msg="tampered leaf must fail verification")
    Err(e) => abort(e.to_display())
  }
  // Tamper 1 byte in branch -> verification MUST return Ok(false)
  let bad_branch : Array[Array[Byte]] = []
  for b in proof.branch {
    bad_branch.push(clone_bytes(b))
  }
  bad_branch[1][0] = ((bad_branch[1][0].to_int() ^ 1) & 0xff).to_byte()
  let tampered_branch = SingleProof::new(proof.gindex, proof.leaf, bad_branch)
  match verify_single_proof(tampered_branch, root) {
    Ok(ok) => assert_true(!ok, msg="tampered branch must fail verification")
    Err(e) => abort(e.to_display())
  }
}

///|
test "SingleProof on sparse List[uint64, 2^40] verifies cleanly" {
  let huge_limit : UInt64 = 1_099_511_627_776UL
  let ty = ssz_list(ssz_uint64(), huge_limit)
  let val = val_seq([val_uint64(111UL), val_uint64(222UL), val_uint64(333UL)])
  let root = must_root(ty, val)
  // List has root -> left child (gindex 2) is data tree of depth 38 -> chunk 0 is gindex 2 << 38 = 2^39
  let chunk0_gindex = 1UL << 39
  let proof = match create_single_proof(ty, val, chunk0_gindex) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  inspect(proof.branch.length(), content="39")
  match verify_single_proof(proof, root) {
    Ok(ok) => assert_true(ok, msg="sparse 2^40 list single proof failed")
    Err(e) => abort(e.to_display())
  }
  // Also prove length leaf at gindex 3!
  let len_proof = match create_single_proof(ty, val, 3UL) {
    Ok(p) => p
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(len_proof.leaf, u64_to_chunk(3UL)))
  match verify_single_proof(len_proof, root) {
    Ok(ok) => assert_true(ok, msg="length leaf proof failed")
    Err(e) => abort(e.to_display())
  }
}

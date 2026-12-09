///|
/// Deterministic Park-Miller PRNG (Schrage method, identical across native/js/wasm-gc).
struct SszPrng {
  mut state : Int32
}

///|
fn SszPrng::new(seed : Int32) -> SszPrng {
  let s = if seed <= 0 { 123456789 } else { seed % 2147483647 }
  { state: if s == 0 { 1 } else { s }, }
}

///|
fn SszPrng::next_int(self : SszPrng) -> Int32 {
  let a = 48271
  let m = 2147483647
  let q = 44488
  let r = 3399
  let hi = self.state / q
  let lo = self.state % q
  let test_v = a * lo - r * hi
  self.state = if test_v > 0 { test_v } else { test_v + m }
  self.state
}

///|
fn SszPrng::next_range(self : SszPrng, bound : Int32) -> Int32 {
  if bound <= 1 {
    0
  } else {
    self.next_int() % bound
  }
}

///|
fn SszPrng::next_byte(self : SszPrng) -> Byte {
  (self.next_int() & 0xff).to_byte()
}

///|
fn SszPrng::next_bool(self : SszPrng) -> Bool {
  (self.next_int() & 1) == 1
}

///|
fn SszPrng::next_u64(self : SszPrng) -> UInt64 {
  let a = self.next_int().to_uint64()
  let b = self.next_int().to_uint64()
  let c = (self.next_int() & 3).to_uint64()
  (c << 62) | (a << 31) | b
}

///|
fn SszPrng::next_bytes(self : SszPrng, len : Int32) -> Array[Byte] {
  let out : Array[Byte] = []
  for _i = 0; _i < len; _i = _i + 1 {
    out.push(self.next_byte())
  }
  out
}

///|
fn SszPrng::next_bits(self : SszPrng, len : Int32) -> Array[Bool] {
  let out : Array[Bool] = []
  for _i = 0; _i < len; _i = _i + 1 {
    out.push(self.next_bool())
  }
  out
}

///|
test "property: 300 randomized basic and integer round-trips (encode/decode/JSON/HTR)" {
  let rng = SszPrng::new(20261209)
  for _i = 0; _i < 300; _i = _i + 1 {
    let kind = rng.next_range(7)
    let (ty, val) = if kind == 0 {
      (ssz_bool(), val_bool(rng.next_bool()))
    } else if kind == 1 {
      (ssz_uint8(), val_uint8(rng.next_range(256)))
    } else if kind == 2 {
      (ssz_uint16(), val_uint16(rng.next_range(65536)))
    } else if kind == 3 {
      (ssz_uint32(), val_uint32(rng.next_u64().to_uint()))
    } else if kind == 4 {
      (ssz_uint64(), val_uint64(rng.next_u64()))
    } else if kind == 5 {
      (
        ssz_uint128(),
        val_uint128(UInt128::from_limbs(rng.next_u64(), rng.next_u64())),
      )
    } else {
      (
        ssz_uint256(),
        val_uint256(
          UInt256::from_limbs(
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
          ),
        ),
      )
    }
    let enc = must_encode(ty, val)
    let dec = must_decode(ty, enc)
    assert_true(dec.equal(val), msg="basic roundtrip failed")
    let enc2 = must_encode(ty, dec)
    assert_true(bytes_equal(enc, enc2), msg="canonical re-encode failed")
    let j = value_to_json(val)
    let from_j = match value_from_json(ty, j) {
      Ok(v) => v
      Err(e) => abort("JSON roundtrip failed: \{e.to_display()}")
    }
    assert_true(from_j.equal(val), msg="JSON roundtrip value mismatch")
    let r1 = must_root(ty, val)
    let r2 = must_root(ty, dec)
    assert_true(bytes_equal(r1, r2), msg="HTR determinism failed")
  }
}

///|
test "property: 250 randomized Bitvector and Bitlist round-trips and sentinel invariants" {
  let rng = SszPrng::new(133742)
  for _i = 0; _i < 250; _i = _i + 1 {
    let bv_len = rng.next_range(64) + 1
    let bv_ty = ssz_bitvector(bv_len)
    let bv_val = val_bits(rng.next_bits(bv_len))
    let enc_bv = must_encode(bv_ty, bv_val)
    inspect(enc_bv.length() == (bv_len + 7) / 8, content="true")
    assert_true(must_decode(bv_ty, enc_bv).equal(bv_val))
    let bl_limit = (rng.next_range(64) + 1).to_uint64()
    let bl_len = rng.next_range(bl_limit.to_int() + 1)
    let bl_ty = ssz_bitlist(bl_limit)
    let bl_val = val_bits(rng.next_bits(bl_len))
    let enc_bl = must_encode(bl_ty, bl_val)
    assert_true(enc_bl.length() == bl_len / 8 + 1, msg="bitlist byte length")
    assert_true(enc_bl[enc_bl.length() - 1] != b'\x00', msg="sentinel non-zero")
    assert_true(must_decode(bl_ty, enc_bl).equal(bl_val))
  }
}

///|
test "property: 250 randomized nested mixed Containers round-trip and re-encode canonically" {
  let rng = SszPrng::new(9876543)
  let inner_ty = ssz_container("LeafItem", [
    ssz_field("tag", ssz_uint16()),
    ssz_field("blob", ssz_byte_list(32UL)),
    ssz_field("flag", ssz_bool()),
  ])
  let outer_ty = ssz_container("Batch", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("items", ssz_list(inner_ty, 16UL)),
    ssz_field("mask", ssz_bitlist(32UL)),
    ssz_field("hash", ssz_byte_vector(32)),
    ssz_field(
      "opt",
      ssz_union([None, Some(ssz_uint32()), Some(ssz_byte_list(16UL))]),
    ),
  ])
  for _i = 0; _i < 250; _i = _i + 1 {
    let count = rng.next_range(6)
    let items : Array[SszValue] = []
    for _j = 0; _j < count; _j = _j + 1 {
      let blen = rng.next_range(16)
      items.push(
        val_container([
          ("tag", val_uint16(rng.next_range(65536))),
          ("blob", val_bytes(rng.next_bytes(blen))),
          ("flag", val_bool(rng.next_bool())),
        ]),
      )
    }
    let sel = rng.next_range(3)
    let uval = if sel == 0 {
      val_union(0, None)
    } else if sel == 1 {
      val_union(1, Some(val_uint32(rng.next_u64().to_uint())))
    } else {
      val_union(2, Some(val_bytes(rng.next_bytes(rng.next_range(10)))))
    }
    let val = val_container([
      ("slot", val_uint64(rng.next_u64())),
      ("items", val_seq(items)),
      ("mask", val_bits(rng.next_bits(rng.next_range(24)))),
      ("hash", val_bytes(rng.next_bytes(32))),
      ("opt", uval),
    ])
    let enc = must_encode(outer_ty, val)
    let dec = must_decode(outer_ty, enc)
    assert_true(dec.equal(val), msg="nested container decode mismatch")
    assert_true(
      bytes_equal(must_encode(outer_ty, dec), enc),
      msg="canonical re-encode",
    )
    let r1 = must_root(outer_ty, val)
    let r2 = must_root(outer_ty, dec)
    assert_true(bytes_equal(r1, r2), msg="nested HTR mismatch")
  }
}

///|
test "property: 250 randomized SingleProof verifications and single-bit tamper rejection" {
  let rng = SszPrng::new(424242)
  let header_ty = ssz_container("Header", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
    ssz_field("txs", ssz_list(ssz_byte_vector(32), 64UL)),
  ])
  for _i = 0; _i < 250; _i = _i + 1 {
    let tx_count = rng.next_range(5) + 1
    let txs : Array[SszValue] = []
    for _j = 0; _j < tx_count; _j = _j + 1 {
      txs.push(val_bytes(rng.next_bytes(32)))
    }
    let val = val_container([
      ("slot", val_uint64(rng.next_u64())),
      ("proposer", val_uint64(rng.next_u64())),
      ("parent_root", val_bytes(rng.next_bytes(32))),
      ("state_root", val_bytes(rng.next_bytes(32))),
      ("body_root", val_bytes(rng.next_bytes(32))),
      ("txs", val_seq(txs)),
    ])
    let root = must_root(header_ty, val)
    // Pick a target gindex: either one of the 6 top fields (8..13) or txs.__length__ (27)
    let target : UInt64 = match rng.next_range(7) {
      0 => 8UL
      1 => 9UL
      2 => 10UL
      3 => 11UL
      4 => 12UL
      5 => 13UL
      _ => 27UL
    }
    let proof = match create_single_proof(header_ty, val, target) {
      Ok(p) => p
      Err(e) => abort(e.to_display())
    }
    match verify_single_proof(proof, root) {
      Ok(ok) => assert_true(ok, msg="property single proof failed")
      Err(e) => abort(e.to_display())
    }
    // Flip a random bit in leaf -> must fail verification
    let bad_leaf = clone_bytes(proof.leaf)
    let bidx = rng.next_range(32)
    let bit = 1 << rng.next_range(8)
    bad_leaf[bidx] = ((bad_leaf[bidx].to_int() ^ bit) & 0xff).to_byte()
    let tampered = SingleProof::new(proof.gindex, bad_leaf, proof.branch)
    match verify_single_proof(tampered, root) {
      Ok(ok) => assert_true(!ok, msg="tampered proof must not verify")
      Err(e) => abort(e.to_display())
    }
  }
}

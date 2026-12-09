///|
fn ascii_bytes(s : String) -> Array[Byte] {
  let out : Array[Byte] = []
  for ch in s {
    out.push((ch.to_int() & 0xff).to_byte())
  }
  out
}

///|
test "sha256 NIST FIPS 180-4 empty vector" {
  let digest = sha256([])
  inspect(
    bytes_to_hex(digest),
    content="0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}

///|
test "sha256 NIST FIPS 180-4 abc vector" {
  let digest = sha256(ascii_bytes("abc"))
  inspect(
    bytes_to_hex(digest),
    content="0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
}

///|
test "sha256 NIST FIPS 180-4 two-block 448-bit vector" {
  let digest = sha256(
    ascii_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
  )
  inspect(
    bytes_to_hex(digest),
    content="0x248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
}

///|
test "sha256 NIST FIPS 180-4 896-bit multi-block vector" {
  let digest = sha256(
    ascii_bytes(
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
    ),
  )
  inspect(
    bytes_to_hex(digest),
    content="0xcf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
  )
}

///|
test "zero_hash chain matches Ethereum canonical zero hashes" {
  let z0 = match zero_hash(0) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  inspect(
    bytes_to_hex(z0),
    content="0x0000000000000000000000000000000000000000000000000000000000000000",
  )
  let z1 = match zero_hash(1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  // sha256(0x00 * 64)
  inspect(
    bytes_to_hex(z1),
    content="0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b",
  )
  let z2 = match zero_hash(2) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  let manual_z2 = match sha256_pair(z1, z1) {
    Ok(h) => h
    Err(e) => abort(e.to_display())
  }
  assert_true(bytes_equal(z2, manual_z2), msg="z2 must equal sha256(z1 || z1)")
  // Depth 64 must be accessible and depth 65 rejected.
  match zero_hash(64) {
    Ok(h) => inspect(h.length(), content="32")
    Err(e) => assert_true(false, msg="depth 64 failed: \{e.to_display()}")
  }
  match zero_hash(65) {
    Ok(_) => assert_true(false, msg="depth 65 should fail")
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "sha256_pair rejects non-32-byte inputs" {
  match sha256_pair(zero_bytes(31), zero_bytes(32)) {
    Ok(_) => assert_true(false, msg="31-byte left should fail")
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
  match sha256_pair(zero_bytes(32), zero_bytes(33)) {
    Ok(_) => assert_true(false, msg="33-byte right should fail")
    Err(e) => inspect(e.kind().to_string(), content="LengthOutOfBounds")
  }
}

///|
test "UInt128 decimal, hex, and little-endian round-trip" {
  let max128 = UInt128::max_value()
  inspect(
    max128.to_decimal(),
    content="340282366920938463463374607431768211455",
  )
  inspect(max128.to_hex(), content="0xffffffffffffffffffffffffffffffff")
  match UInt128::from_decimal("340282366920938463463374607431768211455") {
    Ok(parsed) => assert_true(parsed.equal(max128), msg="max128 mismatch")
    Err(e) => assert_true(false, msg=e.to_display())
  }
  // 2^128 overflows UInt128
  match UInt128::from_decimal("340282366920938463463374607431768211456") {
    Ok(_) => assert_true(false, msg="2^128 must overflow UInt128")
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
  // Little-endian check for 0x01020304
  let v = match UInt128::from_hex("0x01020304") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let le = v.to_le_bytes()
  inspect(bytes_to_hex(le), content="0x04030201000000000000000000000000")
  match UInt128::from_le_bytes(le) {
    Ok(rt) => assert_true(rt.equal(v), msg="le roundtrip failed")
    Err(e) => assert_true(false, msg=e.to_display())
  }
  // Ordering
  let small = UInt128::from_uint64(42UL)
  assert_true(small.compare(max128) < 0, msg="42 < max128")
  assert_true(UInt128::zero().is_zero(), msg="zero check")
}

///|
test "UInt256 decimal, hex, overflow, and little-endian round-trip" {
  let max256 = UInt256::max_value()
  inspect(
    max256.to_decimal(),
    content="115792089237316195423570985008687907853269984665640564039457584007913129639935",
  )
  match
    UInt256::from_decimal(
      "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    ) {
    Ok(parsed) => assert_true(parsed.equal(max256), msg="max256 mismatch")
    Err(e) => assert_true(false, msg=e.to_display())
  }
  // 2^256 overflows UInt256
  match
    UInt256::from_decimal(
      "115792089237316195423570985008687907853269984665640564039457584007913129639936",
    ) {
    Ok(_) => assert_true(false, msg="2^256 must overflow UInt256")
    Err(e) => inspect(e.kind().to_string(), content="InvalidInteger")
  }
  // 2^128 exact check
  let two128 = match
    UInt256::from_decimal("340282366920938463463374607431768211456") {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  inspect(
    two128.to_hex(),
    content="0x0000000000000000000000000000000100000000000000000000000000000000",
  )
  let le = two128.to_le_bytes()
  inspect(le[16].to_int(), content="1")
  inspect(le[0].to_int(), content="0")
  match UInt256::from_le_bytes(le) {
    Ok(rt) => assert_true(rt.equal(two128), msg="uint256 le roundtrip")
    Err(e) => assert_true(false, msg=e.to_display())
  }
  assert_true(UInt256::zero().compare(two128) < 0, msg="0 < 2^128")
  assert_true(two128.compare(max256) < 0, msg="2^128 < max256")
}

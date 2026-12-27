///|
test "CLI version and help commands" {
  let v = run_cli(["version"])
  assert_true(v.contains("\"ok\":true"), msg="version ok")
  assert_true(
    v.contains(library_version()),
    msg="version matches library_version",
  )
  let h = run_cli(["help"])
  assert_true(h.contains("\"multiproof\""), msg="help lists multiproof")
  assert_true(h.contains("\"bench\""), msg="help lists bench")
  let empty = run_cli([])
  assert_true(
    empty.contains("\"command\":\"help\""),
    msg="empty args returns help",
  )
}

///|
test "CLI encode, decode, hash-tree-root, inspect round-trip" {
  let schema = "{\"kind\":\"container\",\"name\":\"Pair\",\"fields\":[{\"name\":\"a\",\"type\":\"uint64\"},{\"name\":\"b\",\"type\":\"bool\"}]}"
  let val = "{\"a\":\"42\",\"b\":true}"
  let enc = run_cli(["encode", schema, val])
  assert_true(
    enc.contains("\"ssz_hex\":\"0x2a0000000000000001\""),
    msg="encode hex",
  )
  let dec = run_cli(["decode", schema, "0x2a0000000000000001"])
  assert_true(dec.contains("\"a\":\"42\""), msg="decode a")
  assert_true(dec.contains("\"b\":true"), msg="decode b")
  let htr = run_cli(["hash-tree-root", schema, val])
  assert_true(htr.contains("\"ok\":true"), msg="htr ok")
  let insp = run_cli(["inspect", schema, "0x2a0000000000000001"])
  assert_true(insp.contains("\"bytes\":9"), msg="inspect bytes")
  assert_true(insp.contains("\"variable_size\":false"), msg="inspect fixed")
}

///|
test "CLI gindex, prove, verify-proof, multiproof, verify-multiproof, bench" {
  let schema = "{\"kind\":\"container\",\"name\":\"Quad\",\"fields\":[{\"name\":\"a\",\"type\":\"uint64\"},{\"name\":\"b\",\"type\":\"uint64\"},{\"name\":\"c\",\"type\":\"uint64\"},{\"name\":\"d\",\"type\":\"uint64\"}]}"
  let val = "{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\",\"d\":\"4\"}"
  let gi = run_cli(["gindex", schema, "c"])
  assert_true(gi.contains("\"gindex\":\"6\""), msg="gindex c == 6")
  let pr = run_cli(["prove", schema, val, "c"])
  assert_true(pr.contains("\"ok\":true"), msg="prove ok")
  let mp = run_cli(["multiproof", schema, val, "[4,6]"])
  assert_true(mp.contains("\"ok\":true"), msg="multiproof ok")
  let b = run_cli(["bench", "10"])
  assert_true(
    b.contains("\"verified_multiproofs\":10"),
    msg="bench verified 10",
  )
}

///|
test "CLI verify-proof and verify-multiproof end-to-end" {
  let ty = ssz_container("Pair", [
    ssz_field("x", ssz_uint64()),
    ssz_field("y", ssz_uint64()),
  ])
  let v = val_container([("x", val_uint64(10UL)), ("y", val_uint64(20UL))])
  let root_hex = bytes_to_hex(must_root(ty, v))
  let lx = bytes_to_hex(u64_to_chunk(10UL))
  let ly = bytes_to_hex(u64_to_chunk(20UL))
  let vp = run_cli(["verify-proof", root_hex, "2", lx, "[\"" + ly + "\"]"])
  assert_true(vp.contains("\"valid\":true"), msg="CLI verify-proof true")
  let vp_bad = run_cli(["verify-proof", root_hex, "2", ly, "[\"" + ly + "\"]"])
  assert_true(vp_bad.contains("\"valid\":false"), msg="CLI verify-proof false")
  let vmp = run_cli([
    "verify-multiproof",
    root_hex,
    "[2,3]",
    "[\"" + lx + "\",\"" + ly + "\"]",
    "[]",
  ])
  assert_true(vmp.contains("\"valid\":true"), msg="CLI verify-multiproof true")
}

///|
test "CLI rejects invalid commands, wrong arity, and malformed SSZ cleanly" {
  let unk = run_cli(["does-not-exist"])
  assert_true(unk.has_prefix("{\"ok\":false"), msg="unknown command error")
  let bad_bool = run_cli(["decode", "\"bool\"", "0x02"])
  assert_true(
    bad_bool.contains("\"kind\":\"InvalidBool\""),
    msg="bad bool error",
  )
  let bad_arity = run_cli(["encode", "\"bool\""])
  assert_true(bad_arity.has_prefix("{\"ok\":false"), msg="bad arity")
  let bad_gindex = run_cli(["gindex", "\"uint64\"", "missing"])
  assert_true(bad_gindex.contains("\"kind\":\"InvalidPath\""), msg="bad path")
}

///|
test "CLI slice and patch subcommands handle fixed, variable-delta, and bit-index targets" {
  let schema = "{\"kind\":\"container\",\"name\":\"Msg\",\"fields\":[{\"name\":\"id\",\"type\":\"uint64\"},{\"name\":\"body\",\"type\":{\"kind\":\"byte_list\",\"limit\":\"32\"}},{\"name\":\"flags\",\"type\":{\"kind\":\"bitvector\",\"length\":8}}]}"
  let val = "{\"id\":\"7\",\"body\":\"0xaabb\",\"flags\":[true,false,false,false,false,false,false,false]}"
  let enc = run_cli(["encode", schema, val])
  assert_true(enc.contains("\"ok\":true"))
  let raw_hex = "0x07000000000000000d00000001aabb"
  assert_true(enc.contains(raw_hex))

  let sl_bit = run_cli(["slice", schema, raw_hex, "flags[0]"])
  // Byte-level slice rejects non-byte-aligned single bit, while patch supports bit-index updates
  assert_true(sl_bit.contains("\"ok\":false"))
  let sl_body = run_cli(["slice", schema, raw_hex, "body"])
  assert_true(sl_body.contains("\"value\":\"0xaabb\""))

  let p1 = run_cli(["patch", schema, raw_hex, "body", "\"0x10203040\""])
  assert_true(p1.contains("\"ok\":true"))
  assert_true(p1.contains("\"old_bytes\":15"))
  assert_true(p1.contains("\"new_bytes\":17"))
  assert_true(
    p1.contains("\"ssz_hex\":\"0x07000000000000000d0000000110203040\""),
  )

  let p2 = run_cli([
    "patch", schema, "0x07000000000000000d0000000110203040", "flags[3]", "true",
  ])
  assert_true(
    p2.contains("\"ssz_hex\":\"0x07000000000000000d0000000910203040\""),
  )

  let p_bad = run_cli(["patch", schema, raw_hex, "missing_field", "\"1\""])
  assert_true(p_bad.contains("\"ok\":false"))
}

///|
test "library_version is non-empty" {
  let v = library_version()
  assert_true(v.length() > 0, msg="version should be non-empty")
}

///|
test "default and strict budgets validate cleanly" {
  let d = SszBudget::default()
  let s = SszBudget::strict()
  match d.validate() {
    Ok(_) => assert_true(true)
    Err(e) =>
      assert_true(false, msg="default budget invalid: \{e.to_display()}")
  }
  match s.validate() {
    Ok(_) => assert_true(true)
    Err(e) => assert_true(false, msg="strict budget invalid: \{e.to_display()}")
  }
  assert_true(s.max_bytes < d.max_bytes, msg="strict should be tighter")
}

///|
test "invalid budget rejected" {
  let bad = SszBudget::new(0, 10, 10, 10, 32)
  match bad.validate() {
    Ok(_) => assert_true(false, msg="expected budget validation error")
    Err(e) => {
      inspect(e.stage().to_string(), content="Budget")
      inspect(e.kind().to_string(), content="BudgetExceeded")
    }
  }
  let bad_depth = SszBudget::new(1024, 10, 10, 10, 63)
  match bad_depth.validate() {
    Ok(_) => assert_true(false, msg="expected gindex depth > 62 to fail")
    Err(e) => inspect(e.kind().to_string(), content="BudgetExceeded")
  }
}

///|
test "hex round-trip and error diagnostics" {
  let sample : Array[Byte] = [
    b'\x00', b'\x0a', b'\xde', b'\xad', b'\xbe', b'\xef',
  ]
  let encoded = bytes_to_hex(sample)
  inspect(encoded, content="0x000adeadbeef")
  inspect(bytes_to_hex_raw(sample), content="000adeadbeef")
  match hex_to_bytes("0x000ADEADBEEF") {
    Ok(decoded) =>
      assert_true(bytes_equal(decoded, sample), msg="decoded bytes mismatch")
    Err(e) => assert_true(false, msg="unexpected hex error: \{e.to_display()}")
  }
  match hex_to_bytes("0x123") {
    Ok(_) => assert_true(false, msg="odd hex length should fail")
    Err(e) => {
      inspect(e.stage().to_string(), content="Input")
      inspect(e.kind().to_string(), content="InvalidHex")
      assert_true(
        e.to_json().contains("\"kind\":\"InvalidHex\""),
        msg="json format",
      )
    }
  }
  match hex_to_bytes("0x12zz") {
    Ok(_) => assert_true(false, msg="invalid hex char should fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidHex")
  }
}

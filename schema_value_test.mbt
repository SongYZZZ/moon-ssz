///|
test "schema fixed vs variable size detection" {
  let fixed_header = ssz_container("BeaconBlockHeader", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
  ])
  assert_true(!fixed_header.is_variable_size(), msg="header is fixed size")
  match fixed_header.fixed_byte_length() {
    Some(n) => inspect(n, content="112")
    None => assert_true(false, msg="expected fixed length 112")
  }
  let var_container = ssz_container("Mixed", [
    ssz_field("id", ssz_uint32()),
    ssz_field("payload", ssz_byte_list(1024UL)),
  ])
  assert_true(
    var_container.is_variable_size(),
    msg="mixed container is variable",
  )
  match var_container.fixed_byte_length() {
    Some(_) =>
      assert_true(false, msg="variable container has no fixed total length")
    None => assert_true(true)
  }
}

///|
test "schema validation rejects invalid container and union" {
  let dup = ssz_container("Bad", [
    ssz_field("x", ssz_uint8()),
    ssz_field("x", ssz_uint16()),
  ])
  match validate_schema(dup, SszBudget::default()) {
    Ok(_) => assert_true(false, msg="duplicate field must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
  let bad_union = ssz_union([Some(ssz_uint8()), None])
  match validate_schema(bad_union, SszBudget::default()) {
    Ok(_) => assert_true(false, msg="None at selector 1 must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
  let single_none = ssz_union([None])
  match validate_schema(single_none, SszBudget::default()) {
    Ok(_) => assert_true(false, msg="Union[None] must fail")
    Err(e) => inspect(e.kind().to_string(), content="InvalidSchema")
  }
}

///|
test "schema DSL and JSON value round-trip" {
  let schema_json =
    #|{"kind":"container","name":"Checkpoint","fields":[{"name":"epoch","type":"uint64"},{"name":"root","type":"bytes32"},{"name":"flags","type":{"kind":"bitlist","limit":16}}]}
  let ty = match parse_schema_json(schema_json) {
    Ok(t) => t
    Err(e) => abort(e.to_display())
  }
  let val_json =
    #|{"epoch":"42","root":"0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","flags":[true,false,true]}
  let v = match value_from_json(ty, val_json) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  let rendered = value_to_json(v)
  let v2 = match value_from_json(ty, rendered) {
    Ok(x) => x
    Err(e) => abort(e.to_display())
  }
  assert_true(v.equal(v2), msg="JSON round-trip value mismatch")
}

///|
test "default_value produces valid zero value for composite schema" {
  let ty = ssz_container("Demo", [
    ssz_field("b", ssz_bool()),
    ssz_field("u", ssz_uint256()),
    ssz_field("bits", ssz_bitvector(10)),
    ssz_field("list", ssz_list(ssz_uint32(), 1099511627776UL)),
    ssz_field("uopt", ssz_union([None, Some(ssz_uint64())])),
  ])
  let dv = match default_value(ty) {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  match validate_value(ty, dv, SszBudget::default()) {
    Ok(_) => assert_true(true)
    Err(e) =>
      assert_true(
        false,
        msg="default_value failed validation: \{e.to_display()}",
      )
  }
}

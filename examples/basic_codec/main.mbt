///|
fn main {
  println(
    "=== Example 1: Basic SSZ Codec (moon-ssz v\{@ssz.library_version()}) ===",
  )
  let schema = @ssz.ssz_container("TransferRecord", [
    @ssz.ssz_field("id", @ssz.ssz_uint64()),
    @ssz.ssz_field("confirmed", @ssz.ssz_bool()),
    @ssz.ssz_field("amount", @ssz.ssz_uint128()),
    @ssz.ssz_field("memo", @ssz.ssz_byte_list(128UL)),
  ])
  let amount = match @ssz.UInt128::from_decimal("1000000000000000000") {
    Ok(v) => v
    Err(e) => abort(e.to_display())
  }
  let record = @ssz.val_container([
    ("id", @ssz.val_uint64(42UL)),
    ("confirmed", @ssz.val_bool(true)),
    ("amount", @ssz.val_uint128(amount)),
    ("memo", @ssz.val_bytes([b'\x6d', b'\x6f', b'\x6f', b'\x6e'])),
  ])
  match @ssz.ssz_encode(schema, record) {
    Ok(encoded) => {
      println(
        "Encoded bytes (\{encoded.length()} B): \{@ssz.bytes_to_hex(encoded)}",
      )
      match @ssz.ssz_decode(schema, encoded) {
        Ok(decoded) => {
          let eq = decoded.equal(record)
          println("Round-trip equal: \{eq}")
          println("Decoded JSON: \{@ssz.value_to_json(decoded)}")
        }
        Err(e) => println("Decode error: \{e.to_display()}")
      }
    }
    Err(e) => println("Encode error: \{e.to_display()}")
  }
}

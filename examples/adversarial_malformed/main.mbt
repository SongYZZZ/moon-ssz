///|
fn report_rejection(
  label : String,
  res : Result[@ssz.SszValue, @ssz.SszError],
) -> Unit {
  match res {
    Ok(_) => println("  [UNEXPECTED OK] \{label}")
    Err(e) => println("  [REJECTED] \{label} -> \{e.to_display()}")
  }
}

///|
fn main {
  println("=== Example 10: Adversarial Malformed SSZ & Budget Rejection ===")
  // 1. Non-canonical boolean 0x02
  report_rejection(
    "Invalid bool 0x02",
    @ssz.ssz_decode(@ssz.ssz_bool(), [b'\x02']),
  )
  // 2. Non-monotonic container offsets
  let two_lists = @ssz.ssz_container("TwoLists", [
    @ssz.ssz_field("a", @ssz.ssz_byte_list(64UL)),
    @ssz.ssz_field("b", @ssz.ssz_byte_list(64UL)),
  ])
  report_rejection(
    "Non-monotonic offsets [8, 6]",
    @ssz.ssz_decode(two_lists, [
      b'\x08', b'\x00', b'\x00', b'\x00', b'\x06', b'\x00', b'\x00', b'\x00', b'\xaa',
      b'\xbb',
    ]),
  )
  // 3. Trailing garbage bytes on fixed uint32
  report_rejection(
    "Trailing garbage on uint32",
    @ssz.ssz_decode(@ssz.ssz_uint32(), [
      b'\x01', b'\x00', b'\x00', b'\x00', b'\xff',
    ]),
  )
  // 4. Bitlist missing sentinel bit
  report_rejection(
    "Bitlist trailing zero byte",
    @ssz.ssz_decode(@ssz.ssz_bitlist(16UL), [b'\x0f', b'\x00']),
  )
  // 5. Strict budget max_bytes bomb
  let strict = @ssz.SszBudget::new(8, 8, 8, 8, 16)
  report_rejection(
    "Budget max_bytes=8 exceeded by 16-byte input",
    @ssz.ssz_decode_with_budget(
      @ssz.ssz_byte_list(100UL),
      @ssz.zero_bytes(16),
      strict,
    ),
  )
}

///|
/// Convert a 4-bit nibble (0..15) to lowercase hexadecimal character.
fn nibble_to_hex(n : Int32) -> Char {
  if n < 10 {
    (48 + n).to_char().unwrap()
  } else {
    (87 + n).to_char().unwrap()
  }
}

///|
/// Parse a single ASCII hex character into 0..15, or return -1 if invalid.
fn hex_char_to_nibble(ch : Char) -> Int32 {
  let c = ch.to_int()
  if c >= 48 && c <= 57 {
    c - 48
  } else if c >= 97 && c <= 102 {
    c - 87
  } else if c >= 65 && c <= 70 {
    c - 55
  } else {
    -1
  }
}

///|
/// Encode bytes as lowercase hex string without `0x` prefix.
pub fn bytes_to_hex_raw(data : Array[Byte]) -> String {
  let sb = StringBuilder()
  for b in data {
    let v = b.to_int() & 0xff
    sb.write_char(nibble_to_hex((v >> 4) & 0x0f))
    sb.write_char(nibble_to_hex(v & 0x0f))
  }
  sb.to_string()
}

///|
/// Encode bytes as lowercase `0x`-prefixed hex string.
pub fn bytes_to_hex(data : Array[Byte]) -> String {
  "0x\{bytes_to_hex_raw(data)}"
}

///|
fn hex_to_bytes_inner(input : String) -> Array[Byte] raise {
  let chars : Array[Char] = []
  for ch in input {
    chars.push(ch)
  }
  let mut start = 0
  if chars.length() >= 2 &&
    chars[0] == '0' &&
    (chars[1] == 'x' || chars[1] == 'X') {
    start = 2
  }
  let hex_len = chars.length() - start
  if hex_len % 2 != 0 {
    raise make_error(
      Input,
      InvalidHex,
      start,
      "",
      "hex string must have even number of digits, got \{hex_len}",
    )
  }
  let out : Array[Byte] = []
  let mut i = start
  while i < chars.length() {
    let hi = hex_char_to_nibble(chars[i])
    let lo = hex_char_to_nibble(chars[i + 1])
    if hi < 0 || lo < 0 {
      raise make_error(
        Input,
        InvalidHex,
        i,
        "",
        "invalid hex character at index \{i}",
      )
    }
    out.push(((hi << 4) | lo).to_byte())
    i = i + 2
  }
  out
}

///|
/// Decode an optional `0x`-prefixed hexadecimal string into bytes.
pub fn hex_to_bytes(input : String) -> Result[Array[Byte], SszError] {
  Ok(hex_to_bytes_inner(input)) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Compare two byte arrays for exact structural equality.
pub fn bytes_equal(a : Array[Byte], b : Array[Byte]) -> Bool {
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
/// Clone a byte array.
pub fn clone_bytes(data : Array[Byte]) -> Array[Byte] {
  let out : Array[Byte] = []
  for b in data {
    out.push(b)
  }
  out
}

///|
/// Extract a slice [start, end) from a byte array.
pub fn slice_bytes(
  data : Array[Byte],
  start : Int32,
  end : Int32,
) -> Array[Byte] {
  let out : Array[Byte] = []
  for i = start; i < end; i = i + 1 {
    out.push(data[i])
  }
  out
}

///|
/// Create a zero-filled byte array of exact length `n`.
pub fn zero_bytes(n : Int32) -> Array[Byte] {
  let out : Array[Byte] = []
  for _i = 0; _i < n; _i = _i + 1 {
    out.push(b'\x00')
  }
  out
}

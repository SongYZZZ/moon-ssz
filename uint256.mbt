///|
/// Fixed-width 128-bit unsigned integer stored as two little-endian 64-bit limbs.
pub struct UInt128 {
  lo : UInt64
  hi : UInt64
}

///|
/// Fixed-width 256-bit unsigned integer stored as four little-endian 64-bit limbs.
pub struct UInt256 {
  w0 : UInt64
  w1 : UInt64
  w2 : UInt64
  w3 : UInt64
}

///|
pub fn UInt128::zero() -> UInt128 {
  { lo: 0UL, hi: 0UL, }
}

///|
pub fn UInt128::max_value() -> UInt128 {
  { lo: 0xffffffffffffffffUL, hi: 0xffffffffffffffffUL, }
}

///|
pub fn UInt128::from_uint64(v : UInt64) -> UInt128 {
  { lo: v, hi: 0UL, }
}

///|
pub fn UInt128::from_limbs(lo : UInt64, hi : UInt64) -> UInt128 {
  { lo, hi, }
}

///|
pub fn UInt128::is_zero(self : UInt128) -> Bool {
  self.lo == 0UL && self.hi == 0UL
}

///|
pub fn UInt128::equal(self : UInt128, other : UInt128) -> Bool {
  self.lo == other.lo && self.hi == other.hi
}

///|
pub fn UInt128::compare(self : UInt128, other : UInt128) -> Int32 {
  if self.hi < other.hi {
    -1
  } else if self.hi > other.hi {
    1
  } else if self.lo < other.lo {
    -1
  } else if self.lo > other.lo {
    1
  } else {
    0
  }
}

///|
fn read_le_u64(data : Array[Byte], offset : Int32) -> UInt64 {
  let mut acc : UInt64 = 0UL
  for i = 0; i < 8; i = i + 1 {
    let b = (data[offset + i].to_int() & 0xff).to_uint64()
    acc = acc | (b << (i * 8))
  }
  acc
}

///|
fn write_le_u64(out : Array[Byte], v : UInt64) -> Unit {
  for i = 0; i < 8; i = i + 1 {
    out.push(((v >> (i * 8)) & 0xffUL).to_int().to_byte())
  }
}

///|
pub fn UInt128::to_le_bytes(self : UInt128) -> Array[Byte] {
  let out : Array[Byte] = []
  write_le_u64(out, self.lo)
  write_le_u64(out, self.hi)
  out
}

///|
pub fn UInt128::from_le_bytes(data : Array[Byte]) -> Result[UInt128, SszError] {
  if data.length() != 16 {
    return Err(
      make_error(
        Decode,
        LengthOutOfBounds,
        0,
        "",
        "UInt128 requires exactly 16 bytes, got \{data.length()}",
      ),
    )
  }
  Ok({ lo: read_le_u64(data, 0), hi: read_le_u64(data, 8), })
}

///|
pub fn UInt256::zero() -> UInt256 {
  { w0: 0UL, w1: 0UL, w2: 0UL, w3: 0UL, }
}

///|
pub fn UInt256::max_value() -> UInt256 {
  {
    w0: 0xffffffffffffffffUL,
    w1: 0xffffffffffffffffUL,
    w2: 0xffffffffffffffffUL,
    w3: 0xffffffffffffffffUL,
  }
}

///|
pub fn UInt256::from_uint64(v : UInt64) -> UInt256 {
  { w0: v, w1: 0UL, w2: 0UL, w3: 0UL, }
}

///|
pub fn UInt256::from_limbs(
  w0 : UInt64,
  w1 : UInt64,
  w2 : UInt64,
  w3 : UInt64,
) -> UInt256 {
  { w0, w1, w2, w3, }
}

///|
pub fn UInt256::is_zero(self : UInt256) -> Bool {
  self.w0 == 0UL && self.w1 == 0UL && self.w2 == 0UL && self.w3 == 0UL
}

///|
pub fn UInt256::equal(self : UInt256, other : UInt256) -> Bool {
  self.w0 == other.w0 &&
  self.w1 == other.w1 &&
  self.w2 == other.w2 &&
  self.w3 == other.w3
}

///|
pub fn UInt256::compare(self : UInt256, other : UInt256) -> Int32 {
  if self.w3 != other.w3 {
    if self.w3 < other.w3 {
      -1
    } else {
      1
    }
  } else if self.w2 != other.w2 {
    if self.w2 < other.w2 {
      -1
    } else {
      1
    }
  } else if self.w1 != other.w1 {
    if self.w1 < other.w1 {
      -1
    } else {
      1
    }
  } else if self.w0 != other.w0 {
    if self.w0 < other.w0 {
      -1
    } else {
      1
    }
  } else {
    0
  }
}

///|
pub fn UInt256::to_le_bytes(self : UInt256) -> Array[Byte] {
  let out : Array[Byte] = []
  write_le_u64(out, self.w0)
  write_le_u64(out, self.w1)
  write_le_u64(out, self.w2)
  write_le_u64(out, self.w3)
  out
}

///|
pub fn UInt256::from_le_bytes(data : Array[Byte]) -> Result[UInt256, SszError] {
  if data.length() != 32 {
    return Err(
      make_error(
        Decode,
        LengthOutOfBounds,
        0,
        "",
        "UInt256 requires exactly 32 bytes, got \{data.length()}",
      ),
    )
  }
  Ok({
    w0: read_le_u64(data, 0),
    w1: read_le_u64(data, 8),
    w2: read_le_u64(data, 16),
    w3: read_le_u64(data, 24),
  })
}

///|
/// Multiply a little-endian byte buffer by 10 and add `digit` (0..9).
/// Returns `true` if overflow beyond `bytes.length()` occurred.
fn le_bytes_mul10_add(bytes : Array[Byte], digit : Int32) -> Bool {
  let mut carry = digit
  for i = 0; i < bytes.length(); i = i + 1 {
    let cur = (bytes[i].to_int() & 0xff) * 10 + carry
    bytes[i] = (cur & 0xff).to_byte()
    carry = cur >> 8
  }
  carry != 0
}

///|
/// Divide a little-endian byte buffer by 10 in place and return the remainder (0..9).
fn le_bytes_divmod10(bytes : Array[Byte]) -> Int32 {
  let mut rem = 0
  let mut i = bytes.length() - 1
  while i >= 0 {
    let cur = (rem << 8) | (bytes[i].to_int() & 0xff)
    bytes[i] = (cur / 10).to_byte()
    rem = cur % 10
    i = i - 1
  }
  rem
}

///|
fn le_bytes_is_zero(bytes : Array[Byte]) -> Bool {
  for b in bytes {
    if b != b'\x00' {
      return false
    }
  }
  true
}

///|
fn parse_decimal_le_bytes(
  input : String,
  byte_width : Int32,
) -> Array[Byte] raise {
  let chars : Array[Char] = []
  for ch in input {
    chars.push(ch)
  }
  if chars.length() == 0 {
    raise make_error(Input, InvalidInteger, 0, "", "empty decimal integer")
  }
  let buf = zero_bytes(byte_width)
  for i = 0; i < chars.length(); i = i + 1 {
    let c = chars[i].to_int()
    if c < 48 || c > 57 {
      raise make_error(
        Input,
        InvalidInteger,
        i,
        "",
        "invalid decimal digit at index \{i}",
      )
    }
    let digit = c - 48
    if le_bytes_mul10_add(buf, digit) {
      raise make_error(
        Input,
        InvalidInteger,
        i,
        "",
        "integer overflow for \{byte_width * 8}-bit unsigned type",
      )
    }
  }
  buf
}

///|
fn parse_hex_le_bytes(input : String, byte_width : Int32) -> Array[Byte] raise {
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
  if start >= chars.length() {
    raise make_error(Input, InvalidHex, start, "", "empty hex integer")
  }
  let digits : Array[Int32] = []
  for i = start; i < chars.length(); i = i + 1 {
    let n = hex_char_to_nibble(chars[i])
    if n < 0 {
      raise make_error(
        Input,
        InvalidHex,
        i,
        "",
        "invalid hex digit at index \{i}",
      )
    }
    digits.push(n)
  }
  // Strip leading zeros to check true bit-width.
  let mut first_nz = 0
  while first_nz < digits.length() && digits[first_nz] == 0 {
    first_nz = first_nz + 1
  }
  let sig_nibbles = digits.length() - first_nz
  if sig_nibbles > byte_width * 2 {
    raise make_error(
      Input,
      InvalidInteger,
      start,
      "",
      "hex integer exceeds \{byte_width * 8} bits",
    )
  }
  let buf = zero_bytes(byte_width)
  let mut byte_idx = 0
  let mut idx = digits.length() - 1
  while idx >= first_nz {
    let lo = digits[idx]
    let hi = if idx - 1 >= first_nz { digits[idx - 1] } else { 0 }
    buf[byte_idx] = ((hi << 4) | lo).to_byte()
    byte_idx = byte_idx + 1
    idx = idx - 2
  }
  buf
}

///|
fn le_bytes_to_decimal(bytes : Array[Byte]) -> String {
  let work = clone_bytes(bytes)
  if le_bytes_is_zero(work) {
    return "0"
  }
  let rev_digits : Array[Char] = []
  while !le_bytes_is_zero(work) {
    let rem = le_bytes_divmod10(work)
    rev_digits.push((48 + rem).to_char().unwrap())
  }
  let sb = StringBuilder()
  let mut i = rev_digits.length() - 1
  while i >= 0 {
    sb.write_char(rev_digits[i])
    i = i - 1
  }
  sb.to_string()
}

///|
fn le_bytes_to_be_hex(bytes : Array[Byte]) -> String {
  let sb = StringBuilder()
  sb.write_string("0x")
  let mut i = bytes.length() - 1
  while i >= 0 {
    let v = bytes[i].to_int() & 0xff
    sb.write_char(nibble_to_hex((v >> 4) & 0x0f))
    sb.write_char(nibble_to_hex(v & 0x0f))
    i = i - 1
  }
  sb.to_string()
}

///|
/// Parse `UInt128` from base-10 string.
pub fn UInt128::from_decimal(input : String) -> Result[UInt128, SszError] {
  try {
    let le = parse_decimal_le_bytes(input, 16)
    Ok({ lo: read_le_u64(le, 0), hi: read_le_u64(le, 8), })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Parse `UInt128` from big-endian hex string (optional `0x` prefix).
pub fn UInt128::from_hex(input : String) -> Result[UInt128, SszError] {
  try {
    let le = parse_hex_le_bytes(input, 16)
    Ok({ lo: read_le_u64(le, 0), hi: read_le_u64(le, 8), })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Parse `UInt128` from either `0x`-prefixed hex or base-10 string.
pub fn UInt128::parse(input : String) -> Result[UInt128, SszError] {
  if input.has_prefix("0x") || input.has_prefix("0X") {
    UInt128::from_hex(input)
  } else {
    UInt128::from_decimal(input)
  }
}

///|
/// Format `UInt128` as canonical base-10 string.
pub fn UInt128::to_decimal(self : UInt128) -> String {
  le_bytes_to_decimal(self.to_le_bytes())
}

///|
/// Format `UInt128` as 32-nibble big-endian `0x` hex string.
pub fn UInt128::to_hex(self : UInt128) -> String {
  le_bytes_to_be_hex(self.to_le_bytes())
}

///|
/// Parse `UInt256` from base-10 string.
pub fn UInt256::from_decimal(input : String) -> Result[UInt256, SszError] {
  try {
    let le = parse_decimal_le_bytes(input, 32)
    Ok({
      w0: read_le_u64(le, 0),
      w1: read_le_u64(le, 8),
      w2: read_le_u64(le, 16),
      w3: read_le_u64(le, 24),
    })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Parse `UInt256` from big-endian hex string (optional `0x` prefix).
pub fn UInt256::from_hex(input : String) -> Result[UInt256, SszError] {
  try {
    let le = parse_hex_le_bytes(input, 32)
    Ok({
      w0: read_le_u64(le, 0),
      w1: read_le_u64(le, 8),
      w2: read_le_u64(le, 16),
      w3: read_le_u64(le, 24),
    })
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Parse `UInt256` from either `0x`-prefixed hex or base-10 string.
pub fn UInt256::parse(input : String) -> Result[UInt256, SszError] {
  if input.has_prefix("0x") || input.has_prefix("0X") {
    UInt256::from_hex(input)
  } else {
    UInt256::from_decimal(input)
  }
}

///|
/// Format `UInt256` as canonical base-10 string.
pub fn UInt256::to_decimal(self : UInt256) -> String {
  le_bytes_to_decimal(self.to_le_bytes())
}

///|
/// Format `UInt256` as 64-nibble big-endian `0x` hex string.
pub fn UInt256::to_hex(self : UInt256) -> String {
  le_bytes_to_be_hex(self.to_le_bytes())
}

///|
/// FIPS 180-4 SHA-256 round constants K[0..63].
let sha256_k : FixedArray[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
fn read_be_u32(buf : Array[Byte], offset : Int32) -> UInt32 {
  let b0 = (buf[offset].to_int() & 0xff).reinterpret_as_uint()
  let b1 = (buf[offset + 1].to_int() & 0xff).reinterpret_as_uint()
  let b2 = (buf[offset + 2].to_int() & 0xff).reinterpret_as_uint()
  let b3 = (buf[offset + 3].to_int() & 0xff).reinterpret_as_uint()
  (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

///|
fn write_be_u32(out : Array[Byte], v : UInt32) -> Unit {
  out.push(((v >> 24) & 0xffU).reinterpret_as_int().to_byte())
  out.push(((v >> 16) & 0xffU).reinterpret_as_int().to_byte())
  out.push(((v >> 8) & 0xffU).reinterpret_as_int().to_byte())
  out.push((v & 0xffU).reinterpret_as_int().to_byte())
}

///|
/// Compute pure MoonBit FIPS 180-4 SHA-256 digest (32 bytes).
pub fn sha256(data : Array[Byte]) -> Array[Byte] {
  let msg_len = data.length()
  let padded : Array[Byte] = []
  for b in data {
    padded.push(b)
  }
  padded.push(b'\x80')
  while (padded.length() + 8) % 64 != 0 {
    padded.push(b'\x00')
  }
  let bit_len : UInt64 = msg_len.to_uint64() * 8UL
  for shift_idx = 7; shift_idx >= 0; shift_idx = shift_idx - 1 {
    let shift = shift_idx * 8
    let byte_val = ((bit_len >> shift) & 0xffUL).to_int().to_byte()
    padded.push(byte_val)
  }
  let mut h0 : UInt32 = 0x6a09e667U
  let mut h1 : UInt32 = 0xbb67ae85U
  let mut h2 : UInt32 = 0x3c6ef372U
  let mut h3 : UInt32 = 0xa54ff53aU
  let mut h4 : UInt32 = 0x510e527fU
  let mut h5 : UInt32 = 0x9b05688cU
  let mut h6 : UInt32 = 0x1f83d9abU
  let mut h7 : UInt32 = 0x5be0cd19U
  let w : FixedArray[UInt32] = FixedArray::make(64, 0U)
  let mut block_off = 0
  while block_off < padded.length() {
    for i = 0; i < 16; i = i + 1 {
      w[i] = read_be_u32(padded, block_off + i * 4)
    }
    for i = 16; i < 64; i = i + 1 {
      let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
      let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
      w[i] = w[i - 16] + s0 + w[i - 7] + s1
    }
    let mut a = h0
    let mut b = h1
    let mut c = h2
    let mut d = h3
    let mut e = h4
    let mut f = h5
    let mut g = h6
    let mut h = h7
    for i = 0; i < 64; i = i + 1 {
      let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
      let ch = (e & f) ^ (e.lnot() & g)
      let temp1 = h + s1 + ch + sha256_k[i] + w[i]
      let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
      let maj = (a & b) ^ (a & c) ^ (b & c)
      let temp2 = s0 + maj
      h = g
      g = f
      f = e
      e = d + temp1
      d = c
      c = b
      b = a
      a = temp1 + temp2
    }
    h0 = h0 + a
    h1 = h1 + b
    h2 = h2 + c
    h3 = h3 + d
    h4 = h4 + e
    h5 = h5 + f
    h6 = h6 + g
    h7 = h7 + h
    block_off = block_off + 64
  }
  let digest : Array[Byte] = []
  write_be_u32(digest, h0)
  write_be_u32(digest, h1)
  write_be_u32(digest, h2)
  write_be_u32(digest, h3)
  write_be_u32(digest, h4)
  write_be_u32(digest, h5)
  write_be_u32(digest, h6)
  write_be_u32(digest, h7)
  digest
}

///|
/// Fast internal 64-byte Merkle node hashing for two 32-byte chunks.
fn sha256_pair_unchecked(
  left : Array[Byte],
  right : Array[Byte],
) -> Array[Byte] {
  let buf : Array[Byte] = []
  for i = 0; i < 32; i = i + 1 {
    buf.push(left[i])
  }
  for i = 0; i < 32; i = i + 1 {
    buf.push(right[i])
  }
  sha256(buf)
}

///|
/// Hash two 32-byte Merkle nodes `sha256(left || right)`.
pub fn sha256_pair(
  left : Array[Byte],
  right : Array[Byte],
) -> Result[Array[Byte], SszError] {
  if left.length() != 32 {
    return Err(
      make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        "left",
        "sha256_pair left chunk must be 32 bytes, got \{left.length()}",
      ),
    )
  }
  if right.length() != 32 {
    return Err(
      make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        "right",
        "sha256_pair right chunk must be 32 bytes, got \{right.length()}",
      ),
    )
  }
  Ok(sha256_pair_unchecked(left, right))
}

///|
/// Maximum precomputed zero-hash depth (inclusive: 0..64).
pub const MAX_ZERO_HASH_DEPTH : Int32 = 64

///|
/// Lazily populated cache of `ZERO_HASHES[0..64]`.
let zero_hash_cache : Array[Array[Byte]] = []

///|
fn ensure_zero_hashes() -> Unit {
  if zero_hash_cache.length() > 0 {
    return
  }
  let mut cur = zero_bytes(32)
  zero_hash_cache.push(cur)
  for _d = 1; _d <= MAX_ZERO_HASH_DEPTH; _d = _d + 1 {
    cur = sha256_pair_unchecked(cur, cur)
    zero_hash_cache.push(cur)
  }
}

///|
/// Internal zero-hash lookup (returns shared immutable slice copy).
fn zero_hash_inner(depth : Int32) -> Array[Byte] raise {
  if depth < 0 || depth > MAX_ZERO_HASH_DEPTH {
    raise make_error(
      Merkle,
      LengthOutOfBounds,
      0,
      "",
      "zero_hash depth must be in 0..\{MAX_ZERO_HASH_DEPTH}, got \{depth}",
    )
  }
  ensure_zero_hashes()
  zero_hash_cache[depth]
}

///|
/// Return the canonical SSZ zero hash at `depth` (`0 <= depth <= 64`).
/// `zero_hash(0)` is 32 zero bytes; `zero_hash(d) = sha256(zero_hash(d-1) || zero_hash(d-1))`.
pub fn zero_hash(depth : Int32) -> Result[Array[Byte], SszError] {
  Ok(clone_bytes(zero_hash_inner(depth))) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// SSZ Merkleization chunk size in bytes.
pub const BYTES_PER_CHUNK : Int32 = 32

///|
/// Number of bits required to represent `n` (0 for n == 0).
pub fn u64_bit_length(n : UInt64) -> Int32 {
  let mut x = n
  let mut bits = 0
  while x > 0UL {
    bits = bits + 1
    x = x >> 1
  }
  bits
}

///|
/// Compute binary Merkle tree depth for a given chunk count (ceiling log2).
/// Returns 0 for `chunk_count <= 1`.
pub fn merkle_tree_depth(chunk_count : UInt64) -> Int32 {
  if chunk_count <= 1UL {
    0
  } else {
    u64_bit_length(chunk_count - 1UL)
  }
}

///|
/// Compute the next power of two >= `n` (returns 1 for n == 0).
pub fn next_power_of_two_u64(n : UInt64) -> UInt64 {
  if n <= 1UL {
    1UL
  } else {
    let d = u64_bit_length(n - 1UL)
    if d >= 63 {
      1UL << 63
    } else {
      1UL << d
    }
  }
}

///|
/// Construct a 32-byte little-endian chunk encoding a `UInt64` value (used for length/selector mix-in).
pub fn u64_to_chunk(v : UInt64) -> Array[Byte] {
  let chunk = zero_bytes(32)
  for i = 0; i < 8; i = i + 1 {
    chunk[i] = ((v >> (i * 8)) & 0xffUL).to_int().to_byte()
  }
  chunk
}

///|
/// Split raw bytes into 32-byte SSZ chunks, right-padding the final chunk with zeros.
/// Returns an empty array when `data` is empty.
pub fn pack_bytes(data : Array[Byte]) -> Array[Array[Byte]] {
  let chunks : Array[Array[Byte]] = []
  let len = data.length()
  let mut i = 0
  while i < len {
    let chunk = zero_bytes(32)
    let rem = len - i
    let take = if rem < 32 { rem } else { 32 }
    for j = 0; j < take; j = j + 1 {
      chunk[j] = data[i + j]
    }
    chunks.push(chunk)
    i = i + 32
  }
  chunks
}

///|
/// Pack a sequence of bits into 32-byte SSZ chunks (LSB-first, WITHOUT sentinel bit).
pub fn pack_bits(bits : Array[Bool]) -> Array[Array[Byte]] {
  let n = bits.length()
  if n == 0 {
    return []
  }
  let byte_len = (n + 7) / 8
  let raw = zero_bytes(byte_len)
  for i = 0; i < n; i = i + 1 {
    if bits[i] {
      let bi = i / 8
      raw[bi] = ((raw[bi].to_int() & 0xff) | (1 << (i % 8))).to_byte()
    }
  }
  pack_bytes(raw)
}

///|
/// Overflow-free unsigned ceiling division `ceil(n / d)` for positive `d` (`0` when `n == 0`).
fn ceil_div_u64(n : UInt64, d : UInt64) -> UInt64 {
  if n == 0UL {
    0UL
  } else {
    (n - 1UL) / d + 1UL
  }
}

///|
/// Overflow-free SSZ chunk count for a sequence of `count` basic elements (`elem_byte_size` divides 32).
fn basic_seq_chunk_count(count : UInt64, elem_byte_size : Int32) -> UInt64 {
  let elems_per_chunk = (32 / elem_byte_size).to_uint64()
  ceil_div_u64(count, elems_per_chunk)
}

///|
/// Return the SSZ chunk count (or chunk limit for variable-length lists) of a type.
pub fn SszType::chunk_count(self : SszType) -> UInt64 {
  match self {
    Bool | Uint8 | Uint16 | Uint32 | Uint64 | Uint128 | Uint256 => 1UL
    ByteVector(n) =>
      if n <= 0 {
        0UL
      } else {
        ceil_div_u64(n.to_uint64(), 32UL)
      }
    ByteList(limit) => ceil_div_u64(limit, 32UL)
    Bitvector(n) =>
      if n <= 0 {
        0UL
      } else {
        ceil_div_u64(n.to_uint64(), 256UL)
      }
    Bitlist(limit) => ceil_div_u64(limit, 256UL)
    Vector(elem, n) =>
      if n <= 0 {
        0UL
      } else if elem.is_basic() {
        basic_seq_chunk_count(n.to_uint64(), elem.basic_byte_size())
      } else {
        n.to_uint64()
      }
    List(elem, limit) =>
      if elem.is_basic() {
        basic_seq_chunk_count(limit, elem.basic_byte_size())
      } else {
        limit
      }
    Container(_, fields) => fields.length().to_uint64()
    Union(_) => 1UL
    StableContainer(_, _, max_fields) => max_fields.to_uint64()
    ProgressiveList(_) | ProgressiveBitlist => 0UL
  }
}

///|
/// Sparse O(len(chunks) + depth) Merkleization using precomputed `ZERO_HASHES`.
/// Never allocates empty zero subtrees, handling limits such as `2^40` in microseconds.
fn merkleize_sparse_inner(
  chunks : Array[Array[Byte]],
  limit : UInt64?,
  path : String,
) -> Array[Byte] raise {
  let n = chunks.length().to_uint64()
  let depth = match limit {
    Some(lim) => {
      if n > lim {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "chunk count \{n} exceeds merkleize limit \{lim}",
        )
      }
      merkle_tree_depth(lim)
    }
    None => merkle_tree_depth(n)
  }
  if depth > MAX_ZERO_HASH_DEPTH {
    raise make_error(
      Merkle,
      LengthOutOfBounds,
      0,
      path,
      "merkle tree depth \{depth} exceeds max \{MAX_ZERO_HASH_DEPTH}",
    )
  }
  for i = 0; i < chunks.length(); i = i + 1 {
    if chunks[i].length() != 32 {
      raise make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        path,
        "chunk \{i} must be 32 bytes, got \{chunks[i].length()}",
      )
    }
  }
  if chunks.length() == 0 {
    return clone_bytes(zero_hash_inner(depth))
  }
  let mut level = chunks
  for layer = 0; layer < depth; layer = layer + 1 {
    let next : Array[Array[Byte]] = []
    let mut i = 0
    while i < level.length() {
      let left = level[i]
      let right = if i + 1 < level.length() {
        level[i + 1]
      } else {
        zero_hash_inner(layer)
      }
      next.push(sha256_pair_unchecked(left, right))
      i = i + 2
    }
    level = next
  }
  clone_bytes(level[0])
}

///|
/// Merkleize a list of 32-byte chunks with an optional chunk count limit.
pub fn merkleize_chunks(
  chunks : Array[Array[Byte]],
  limit : UInt64?,
) -> Result[Array[Byte], SszError] {
  Ok(merkleize_sparse_inner(chunks, limit, "")) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Mix an SSZ collection length into its Merkle root (`sha256(root || u64_le_chunk(length))`).
pub fn mix_in_length(
  root : Array[Byte],
  length : UInt64,
) -> Result[Array[Byte], SszError] {
  if root.length() != 32 {
    return Err(
      make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        "",
        "mix_in_length root must be 32 bytes, got \{root.length()}",
      ),
    )
  }
  Ok(sha256_pair_unchecked(root, u64_to_chunk(length)))
}

///|
/// Mix an SSZ Union selector into its value root (`sha256(root || u64_le_chunk(selector))`).
pub fn mix_in_selector(
  root : Array[Byte],
  selector : Int32,
) -> Result[Array[Byte], SszError] {
  if root.length() != 32 {
    return Err(
      make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        "",
        "mix_in_selector root must be 32 bytes, got \{root.length()}",
      ),
    )
  }
  if selector < 0 || selector > 127 {
    return Err(
      make_error(
        Merkle,
        InvalidUnionSelector,
        0,
        "",
        "union selector must be in 0..127, got \{selector}",
      ),
    )
  }
  Ok(sha256_pair_unchecked(root, u64_to_chunk(selector.to_uint64())))
}

///|
/// Mix EIP-7495 `active_fields` bitvector root into a `StableContainer` Merkle root.
pub fn mix_in_active_fields(
  root : Array[Byte],
  active_fields : Array[Bool],
) -> Result[Array[Byte], SszError] {
  try {
    if root.length() != 32 {
      raise make_error(
        Merkle,
        LengthOutOfBounds,
        0,
        "",
        "mix_in_active_fields root must be 32 bytes, got \{root.length()}",
      )
    }
    let chunk_lim = ((active_fields.length() + 255) / 256).to_uint64()
    let active_root = merkleize_sparse_inner(
      pack_bits(active_fields),
      Some(chunk_lim),
      "__active_fields__",
    )
    Ok(sha256_pair_unchecked(root, active_root))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// EIP-7916 progressive Merkleization: subtree capacities grow as 1, 4, 16, 64, 256, ...
/// Base case (no remaining chunks) returns `zero_bytes(32)`.
/// Recursive step returns `sha256(merkleize(chunks[0..num_leaves], num_leaves) || merkleize_progressive(chunks[num_leaves..], num_leaves * 4))`.
fn merkleize_progressive_inner(
  chunks : Array[Array[Byte]],
  start : Int32,
  num_leaves : UInt64,
  path : String,
) -> Array[Byte] raise {
  if start >= chunks.length() {
    return zero_bytes(32)
  }
  let rem = (chunks.length() - start).to_uint64()
  let take_u64 = if rem < num_leaves { rem } else { num_leaves }
  let take = take_u64.to_int()
  let left_chunks : Array[Array[Byte]] = []
  for i = 0; i < take; i = i + 1 {
    left_chunks.push(chunks[start + i])
  }
  let left_root = merkleize_sparse_inner(left_chunks, Some(num_leaves), path)
  let next_leaves = if num_leaves > 1UL << 60 {
    raise make_error(
      Merkle,
      LengthOutOfBounds,
      0,
      path,
      "progressive subtree capacity overflow",
    )
  } else {
    num_leaves << 2
  }
  let right_root = merkleize_progressive_inner(
    chunks,
    start + take,
    next_leaves,
    path,
  )
  sha256_pair_unchecked(left_root, right_root)
}

///|
/// Public EIP-7916 progressive Merkleization over 32-byte chunks.
pub fn merkleize_progressive(
  chunks : Array[Array[Byte]],
) -> Result[Array[Byte], SszError] {
  try {
    for i = 0; i < chunks.length(); i = i + 1 {
      if chunks[i].length() != 32 {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          "",
          "chunk \{i} must be 32 bytes, got \{chunks[i].length()}",
        )
      }
    }
    Ok(merkleize_progressive_inner(chunks, 0, 1UL, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Compute a sparse subtree root at `(prefix_bits, sub_depth)` over a chunk array of tree depth `total_depth`.
/// `prefix_index` is the 0-based index of the subtree at level `prefix_len = total_depth - sub_depth`.
fn sparse_chunk_node(
  chunks : Array[Array[Byte]],
  total_depth : Int32,
  prefix_index : UInt64,
  sub_depth : Int32,
  path : String,
) -> Array[Byte] raise {
  if sub_depth < 0 || sub_depth > MAX_ZERO_HASH_DEPTH {
    raise make_error(
      Merkle,
      InvalidGindex,
      0,
      path,
      "invalid subtree depth \{sub_depth}",
    )
  }
  // Subtree covers leaf indices [start_leaf, start_leaf + 2^sub_depth).
  // If sub_depth >= 63 or start_leaf >= chunks.length(), check overflow safely.
  let n_u64 = chunks.length().to_uint64()
  if n_u64 == 0UL {
    return clone_bytes(zero_hash_inner(sub_depth))
  }
  let mut start_leaf = prefix_index
  for _s = 0; _s < sub_depth; _s = _s + 1 {
    if start_leaf >= n_u64 {
      return clone_bytes(zero_hash_inner(sub_depth))
    }
    start_leaf = start_leaf << 1
  }
  if start_leaf >= n_u64 {
    return clone_bytes(zero_hash_inner(sub_depth))
  }
  let start_int = start_leaf.to_int()
  // End leaf is min(n_u64, start_leaf + 2^sub_depth)
  let span_limit = if sub_depth >= 30 {
    chunks.length()
  } else {
    let span = 1 << sub_depth
    if start_int + span > chunks.length() {
      chunks.length()
    } else {
      start_int + span
    }
  }
  let sub_chunks : Array[Array[Byte]] = []
  for i = start_int; i < span_limit; i = i + 1 {
    sub_chunks.push(chunks[i])
  }
  let limit_opt : UInt64? = if sub_depth == 0 {
    Some(1UL)
  } else if sub_depth <= 63 {
    Some(1UL << sub_depth)
  } else {
    None
  }
  let _ = total_depth
  merkleize_sparse_inner(sub_chunks, limit_opt, path)
}

///|
fn hash_tree_root_inner(
  ty : SszType,
  val : SszValue,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> Array[Byte] raise {
  if depth > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "Merkleization nesting depth exceeded \{budget.max_depth}",
    )
  }
  match (ty, val) {
    (Bool, VBool(_))
    | (Uint8, VUint8(_))
    | (Uint16, VUint16(_))
    | (Uint32, VUint32(_))
    | (Uint64, VUint64(_))
    | (Uint128, VUint128(_))
    | (Uint256, VUint256(_)) => {
      let raw = encode_inner(ty, val, depth, budget, path)
      let chunks = pack_bytes(raw)
      chunks[0]
    }
    (ByteVector(n), VBytes(bs)) => {
      if bs.length() != n {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "ByteVector[\{n}] expected \{n} bytes, got \{bs.length()}",
        )
      }
      let lim = ceil_div_u64(n.to_uint64(), 32UL)
      merkleize_sparse_inner(pack_bytes(bs), Some(lim), path)
    }
    (ByteList(limit), VBytes(bs)) => {
      if bs.length().to_uint64() > limit {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "ByteList length \{bs.length()} exceeds limit \{limit}",
        )
      }
      let chunk_lim = ceil_div_u64(limit, 32UL)
      let data_root = merkleize_sparse_inner(
        pack_bytes(bs),
        Some(chunk_lim),
        path,
      )
      sha256_pair_unchecked(data_root, u64_to_chunk(bs.length().to_uint64()))
    }
    (Bitvector(n), VBits(bits)) => {
      if bits.length() != n {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "Bitvector[\{n}] expected \{n} bits, got \{bits.length()}",
        )
      }
      let chunk_lim = ceil_div_u64(n.to_uint64(), 256UL)
      merkleize_sparse_inner(pack_bits(bits), Some(chunk_lim), path)
    }
    (Bitlist(limit), VBits(bits)) => {
      if bits.length().to_uint64() > limit {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "Bitlist length \{bits.length()} exceeds limit \{limit}",
        )
      }
      let chunk_lim = ceil_div_u64(limit, 256UL)
      let data_root = merkleize_sparse_inner(
        pack_bits(bits),
        Some(chunk_lim),
        path,
      )
      sha256_pair_unchecked(data_root, u64_to_chunk(bits.length().to_uint64()))
    }
    (Vector(elem_ty, n), VSeq(items)) => {
      if items.length() != n {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "Vector expected \{n} elements, got \{items.length()}",
        )
      }
      if elem_ty.is_basic() {
        let raw = encode_sequence(elem_ty, items, depth, budget, path)
        let chunk_lim = basic_seq_chunk_count(
          n.to_uint64(),
          elem_ty.basic_byte_size(),
        )
        merkleize_sparse_inner(pack_bytes(raw), Some(chunk_lim), path)
      } else {
        let roots : Array[Array[Byte]] = []
        for i = 0; i < items.length(); i = i + 1 {
          roots.push(
            hash_tree_root_inner(
              elem_ty,
              items[i],
              depth + 1,
              budget,
              join_path(path, "[\{i}]"),
            ),
          )
        }
        merkleize_sparse_inner(roots, Some(n.to_uint64()), path)
      }
    }
    (List(elem_ty, limit), VSeq(items)) => {
      if items.length().to_uint64() > limit {
        raise make_error(
          Merkle,
          LengthOutOfBounds,
          0,
          path,
          "List length \{items.length()} exceeds limit \{limit}",
        )
      }
      if items.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "List length exceeds budget max_list_elements",
        )
      }
      let data_root = if elem_ty.is_basic() {
        let raw = encode_sequence(elem_ty, items, depth, budget, path)
        let chunk_lim = basic_seq_chunk_count(limit, elem_ty.basic_byte_size())
        merkleize_sparse_inner(pack_bytes(raw), Some(chunk_lim), path)
      } else {
        let roots : Array[Array[Byte]] = []
        for i = 0; i < items.length(); i = i + 1 {
          roots.push(
            hash_tree_root_inner(
              elem_ty,
              items[i],
              depth + 1,
              budget,
              join_path(path, "[\{i}]"),
            ),
          )
        }
        merkleize_sparse_inner(roots, Some(limit), path)
      }
      sha256_pair_unchecked(data_root, u64_to_chunk(items.length().to_uint64()))
    }
    (Container(name, fields), VContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Merkle,
          TypeMismatch,
          0,
          path,
          "Container '\{name}' field count mismatch",
        )
      }
      let roots : Array[Array[Byte]] = []
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eval) = entries[i]
        if ename != f.name {
          raise make_error(
            Merkle,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "Container '\{name}' expected field '\{f.name}', got '\{ename}'",
          )
        }
        roots.push(
          hash_tree_root_inner(
            f.field_type,
            eval,
            depth + 1,
            budget,
            join_path(path, f.name),
          ),
        )
      }
      merkleize_sparse_inner(roots, Some(fields.length().to_uint64()), path)
    }
    (Union(variants), VUnion(sel, inner_opt)) => {
      if sel < 0 || sel >= variants.length() {
        raise make_error(
          Merkle,
          InvalidUnionSelector,
          0,
          path,
          "Union selector \{sel} out of range",
        )
      }
      let val_root = match (variants[sel], inner_opt) {
        (None, None) => zero_bytes(32)
        (Some(vty), Some(vval)) =>
          hash_tree_root_inner(
            vty,
            vval,
            depth + 1,
            budget,
            join_path(path, "union[\{sel}]"),
          )
        _ =>
          raise make_error(
            Merkle,
            TypeMismatch,
            0,
            path,
            "Union value does not match variant \{sel}",
          )
      }
      sha256_pair_unchecked(val_root, u64_to_chunk(sel.to_uint64()))
    }
    (StableContainer(name, fields, max_fields), VStableContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Merkle,
          TypeMismatch,
          0,
          path,
          "StableContainer '\{name}' field count mismatch",
        )
      }
      let roots : Array[Array[Byte]] = []
      let active_bits : Array[Bool] = []
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eopt) = entries[i]
        if ename != f.name {
          raise make_error(
            Merkle,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "StableContainer '\{name}' expected field '\{f.name}', got '\{ename}'",
          )
        }
        match eopt {
          None => {
            roots.push(zero_bytes(32))
            active_bits.push(false)
          }
          Some(eval) => {
            roots.push(
              hash_tree_root_inner(
                f.field_type,
                eval,
                depth + 1,
                budget,
                join_path(path, f.name),
              ),
            )
            active_bits.push(true)
          }
        }
      }
      while active_bits.length() < max_fields {
        active_bits.push(false)
      }
      let data_root = merkleize_sparse_inner(
        roots,
        Some(max_fields.to_uint64()),
        path,
      )
      let active_chunk_lim = ((max_fields + 255) / 256).to_uint64()
      let active_root = merkleize_sparse_inner(
        pack_bits(active_bits),
        Some(active_chunk_lim),
        join_path(path, "__active_fields__"),
      )
      sha256_pair_unchecked(data_root, active_root)
    }
    (ProgressiveList(elem_ty), VSeq(items)) => {
      if items.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveList length exceeds budget max_list_elements",
        )
      }
      let chunks = if elem_ty.is_basic() {
        let raw = encode_sequence(elem_ty, items, depth, budget, path)
        pack_bytes(raw)
      } else {
        let roots : Array[Array[Byte]] = []
        for i = 0; i < items.length(); i = i + 1 {
          roots.push(
            hash_tree_root_inner(
              elem_ty,
              items[i],
              depth + 1,
              budget,
              join_path(path, "[\{i}]"),
            ),
          )
        }
        roots
      }
      let data_root = merkleize_progressive_inner(chunks, 0, 1UL, path)
      sha256_pair_unchecked(data_root, u64_to_chunk(items.length().to_uint64()))
    }
    (ProgressiveBitlist, VBits(bits)) => {
      if bits.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveBitlist length exceeds budget max_list_elements",
        )
      }
      let chunks = pack_bits(bits)
      let data_root = merkleize_progressive_inner(chunks, 0, 1UL, path)
      sha256_pair_unchecked(data_root, u64_to_chunk(bits.length().to_uint64()))
    }
    _ =>
      raise make_error(
        Merkle,
        TypeMismatch,
        0,
        path,
        "value does not match schema \{ty.to_string()}",
      )
  }
}

///|
/// Compute the 32-byte SSZ `HashTreeRoot` of `val` under `ty` using default budget.
pub fn hash_tree_root(
  ty : SszType,
  val : SszValue,
) -> Result[Array[Byte], SszError] {
  hash_tree_root_with_budget(ty, val, SszBudget::default())
}

///|
/// Compute the 32-byte SSZ `HashTreeRoot` of `val` under `ty` with explicit `SszBudget`.
pub fn hash_tree_root_with_budget(
  ty : SszType,
  val : SszValue,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    Ok(hash_tree_root_inner(ty, val, 0, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Resolve the 32-byte Merkle tree node at a bit-path (array of `Bool`: false=left, true=right)
/// inside `(ty, val)` without expanding sparse zero subtrees.
fn resolve_node_by_bits(
  ty : SszType,
  val : SszValue,
  bits : Array[Bool],
  bit_pos : Int32,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> Array[Byte] raise {
  if depth > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "tree traversal depth exceeded \{budget.max_depth}",
    )
  }
  let rem = bits.length() - bit_pos
  if rem == 0 {
    return hash_tree_root_inner(ty, val, depth, budget, path)
  }
  match (ty, val) {
    (Bool, _)
    | (Uint8, _)
    | (Uint16, _)
    | (Uint32, _)
    | (Uint64, _)
    | (Uint128, _)
    | (Uint256, _) =>
      raise make_error(
        Proof,
        InvalidGindex,
        0,
        path,
        "cannot descend below 32-byte basic leaf chunk",
      )
    (ByteVector(n), VBytes(bs)) => {
      let chunk_lim = ceil_div_u64(n.to_uint64(), 32UL)
      let tree_d = merkle_tree_depth(chunk_lim)
      if rem > tree_d {
        raise make_error(
          Proof,
          InvalidGindex,
          0,
          path,
          "gindex descends beyond ByteVector[\{n}] chunk depth \{tree_d}",
        )
      }
      let prefix = bits_to_u64(bits, bit_pos, rem)
      sparse_chunk_node(pack_bytes(bs), tree_d, prefix, tree_d - rem, path)
    }
    (Bitvector(n), VBits(vbits)) => {
      let chunk_lim = ceil_div_u64(n.to_uint64(), 256UL)
      let tree_d = merkle_tree_depth(chunk_lim)
      if rem > tree_d {
        raise make_error(
          Proof,
          InvalidGindex,
          0,
          path,
          "gindex descends beyond Bitvector[\{n}] chunk depth \{tree_d}",
        )
      }
      let prefix = bits_to_u64(bits, bit_pos, rem)
      sparse_chunk_node(pack_bits(vbits), tree_d, prefix, tree_d - rem, path)
    }
    (ByteList(limit), VBytes(bs)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below ByteList length leaf",
          )
        }
        u64_to_chunk(bs.length().to_uint64())
      } else {
        let chunk_lim = ceil_div_u64(limit, 32UL)
        let tree_d = merkle_tree_depth(chunk_lim)
        let sub_rem = rem - 1
        if sub_rem > tree_d {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "gindex descends beyond ByteList chunk depth \{tree_d}",
          )
        }
        let prefix = bits_to_u64(bits, bit_pos + 1, sub_rem)
        sparse_chunk_node(
          pack_bytes(bs),
          tree_d,
          prefix,
          tree_d - sub_rem,
          path,
        )
      }
    }
    (Bitlist(limit), VBits(vbits)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below Bitlist length leaf",
          )
        }
        u64_to_chunk(vbits.length().to_uint64())
      } else {
        let chunk_lim = ceil_div_u64(limit, 256UL)
        let tree_d = merkle_tree_depth(chunk_lim)
        let sub_rem = rem - 1
        if sub_rem > tree_d {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "gindex descends beyond Bitlist chunk depth \{tree_d}",
          )
        }
        let prefix = bits_to_u64(bits, bit_pos + 1, sub_rem)
        sparse_chunk_node(
          pack_bits(vbits),
          tree_d,
          prefix,
          tree_d - sub_rem,
          path,
        )
      }
    }
    (Vector(elem_ty, n), VSeq(items)) =>
      if elem_ty.is_basic() {
        let chunk_lim = basic_seq_chunk_count(
          n.to_uint64(),
          elem_ty.basic_byte_size(),
        )
        let tree_d = merkle_tree_depth(chunk_lim)
        if rem > tree_d {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "gindex descends beyond basic Vector chunk depth \{tree_d}",
          )
        }
        let raw = encode_sequence(elem_ty, items, depth, budget, path)
        let prefix = bits_to_u64(bits, bit_pos, rem)
        sparse_chunk_node(pack_bytes(raw), tree_d, prefix, tree_d - rem, path)
      } else {
        let tree_d = merkle_tree_depth(n.to_uint64())
        if rem < tree_d {
          let roots : Array[Array[Byte]] = []
          for i = 0; i < items.length(); i = i + 1 {
            roots.push(
              hash_tree_root_inner(
                elem_ty,
                items[i],
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          let prefix = bits_to_u64(bits, bit_pos, rem)
          sparse_chunk_node(roots, tree_d, prefix, tree_d - rem, path)
        } else {
          let idx = bits_to_u64(bits, bit_pos, tree_d)
          if idx >= n.to_uint64() {
            if rem > tree_d {
              raise make_error(
                Proof,
                InvalidGindex,
                0,
                path,
                "cannot descend into zero padding leaf of Vector",
              )
            }
            clone_bytes(zero_hash_inner(0))
          } else {
            let idx_i = idx.to_int()
            resolve_node_by_bits(
              elem_ty,
              items[idx_i],
              bits,
              bit_pos + tree_d,
              depth + 1,
              budget,
              join_path(path, "[\{idx_i}]"),
            )
          }
        }
      }
    (List(elem_ty, limit), VSeq(items)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below List length leaf",
          )
        }
        u64_to_chunk(items.length().to_uint64())
      } else {
        let sub_pos = bit_pos + 1
        let sub_rem = rem - 1
        if elem_ty.is_basic() {
          let chunk_lim = basic_seq_chunk_count(
            limit,
            elem_ty.basic_byte_size(),
          )
          let tree_d = merkle_tree_depth(chunk_lim)
          if sub_rem > tree_d {
            raise make_error(
              Proof,
              InvalidGindex,
              0,
              path,
              "gindex descends beyond basic List chunk depth \{tree_d}",
            )
          }
          let raw = encode_sequence(elem_ty, items, depth, budget, path)
          let prefix = bits_to_u64(bits, sub_pos, sub_rem)
          sparse_chunk_node(
            pack_bytes(raw),
            tree_d,
            prefix,
            tree_d - sub_rem,
            path,
          )
        } else {
          let tree_d = merkle_tree_depth(limit)
          if sub_rem < tree_d {
            let prefix = bits_to_u64(bits, sub_pos, sub_rem)
            let sub_d = tree_d - sub_rem
            // Check sparse short-circuit before hashing any items!
            let n_u64 = items.length().to_uint64()
            let mut start_leaf = prefix
            let mut oob = n_u64 == 0UL
            if !oob {
              for _s = 0; _s < sub_d; _s = _s + 1 {
                if start_leaf >= n_u64 {
                  oob = true
                  break
                }
                start_leaf = start_leaf << 1
              }
              if start_leaf >= n_u64 {
                oob = true
              }
            }
            if oob {
              clone_bytes(zero_hash_inner(sub_d))
            } else {
              let start_i = start_leaf.to_int()
              let end_i = if sub_d >= 30 {
                items.length()
              } else {
                let span = 1 << sub_d
                if start_i + span > items.length() {
                  items.length()
                } else {
                  start_i + span
                }
              }
              let sub_roots : Array[Array[Byte]] = []
              for i = start_i; i < end_i; i = i + 1 {
                sub_roots.push(
                  hash_tree_root_inner(
                    elem_ty,
                    items[i],
                    depth + 1,
                    budget,
                    join_path(path, "[\{i}]"),
                  ),
                )
              }
              let lim_opt : UInt64? = if sub_d == 0 {
                Some(1UL)
              } else if sub_d <= 63 {
                Some(1UL << sub_d)
              } else {
                None
              }
              merkleize_sparse_inner(sub_roots, lim_opt, path)
            }
          } else {
            let idx = bits_to_u64(bits, sub_pos, tree_d)
            if idx >= items.length().to_uint64() {
              if sub_rem > tree_d {
                raise make_error(
                  Proof,
                  InvalidGindex,
                  0,
                  path,
                  "cannot descend into empty List element at index \{idx}",
                )
              }
              clone_bytes(zero_hash_inner(0))
            } else {
              let idx_i = idx.to_int()
              resolve_node_by_bits(
                elem_ty,
                items[idx_i],
                bits,
                sub_pos + tree_d,
                depth + 1,
                budget,
                join_path(path, "[\{idx_i}]"),
              )
            }
          }
        }
      }
    }
    (Container(_, fields), VContainer(entries)) => {
      let tree_d = merkle_tree_depth(fields.length().to_uint64())
      if rem < tree_d {
        let roots : Array[Array[Byte]] = []
        for i = 0; i < fields.length(); i = i + 1 {
          let (_, fv) = entries[i]
          roots.push(
            hash_tree_root_inner(
              fields[i].field_type,
              fv,
              depth + 1,
              budget,
              join_path(path, fields[i].name),
            ),
          )
        }
        let prefix = bits_to_u64(bits, bit_pos, rem)
        sparse_chunk_node(roots, tree_d, prefix, tree_d - rem, path)
      } else {
        let idx = bits_to_u64(bits, bit_pos, tree_d)
        if idx >= fields.length().to_uint64() {
          if rem > tree_d {
            raise make_error(
              Proof,
              InvalidGindex,
              0,
              path,
              "cannot descend into zero padding leaf of Container",
            )
          }
          clone_bytes(zero_hash_inner(0))
        } else {
          let idx_i = idx.to_int()
          let (_, fv) = entries[idx_i]
          resolve_node_by_bits(
            fields[idx_i].field_type,
            fv,
            bits,
            bit_pos + tree_d,
            depth + 1,
            budget,
            join_path(path, fields[idx_i].name),
          )
        }
      }
    }
    (Union(variants), VUnion(sel, inner_opt)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below Union selector leaf",
          )
        }
        u64_to_chunk(sel.to_uint64())
      } else {
        match (variants[sel], inner_opt) {
          (None, None) => {
            if rem > 1 {
              raise make_error(
                Proof,
                InvalidGindex,
                0,
                path,
                "cannot descend below Union None value leaf",
              )
            }
            zero_bytes(32)
          }
          (Some(vty), Some(vval)) =>
            resolve_node_by_bits(
              vty,
              vval,
              bits,
              bit_pos + 1,
              depth + 1,
              budget,
              join_path(path, "union[\{sel}]"),
            )
          _ =>
            raise make_error(
              Proof,
              TypeMismatch,
              0,
              path,
              "Union value mismatch",
            )
        }
      }
    }
    (StableContainer(name, fields, max_fields), VStableContainer(entries)) => {
      let dir = bits[bit_pos]
      if dir {
        let active_bits : Array[Bool] = []
        for i = 0; i < fields.length(); i = i + 1 {
          let (_, eopt) = entries[i]
          match eopt {
            None => active_bits.push(false)
            Some(_) => active_bits.push(true)
          }
        }
        while active_bits.length() < max_fields {
          active_bits.push(false)
        }
        resolve_node_by_bits(
          Bitvector(max_fields),
          VBits(active_bits),
          bits,
          bit_pos + 1,
          depth + 1,
          budget,
          join_path(path, "__active_fields__"),
        )
      } else {
        let sub_pos = bit_pos + 1
        let sub_rem = rem - 1
        let tree_d = merkle_tree_depth(max_fields.to_uint64())
        if sub_rem < tree_d {
          let roots : Array[Array[Byte]] = []
          for i = 0; i < fields.length(); i = i + 1 {
            let (_, eopt) = entries[i]
            match eopt {
              None => roots.push(zero_bytes(32))
              Some(fv) =>
                roots.push(
                  hash_tree_root_inner(
                    fields[i].field_type,
                    fv,
                    depth + 1,
                    budget,
                    join_path(path, fields[i].name),
                  ),
                )
            }
          }
          let prefix = bits_to_u64(bits, sub_pos, sub_rem)
          sparse_chunk_node(roots, tree_d, prefix, tree_d - sub_rem, path)
        } else {
          let idx = bits_to_u64(bits, sub_pos, tree_d)
          if idx >= fields.length().to_uint64() {
            if sub_rem > tree_d {
              raise make_error(
                Proof,
                InvalidGindex,
                0,
                path,
                "cannot descend into padding slot of StableContainer '\{name}'",
              )
            }
            zero_bytes(32)
          } else {
            let idx_i = idx.to_int()
            let (_, eopt) = entries[idx_i]
            match eopt {
              None => {
                if sub_rem > tree_d {
                  raise make_error(
                    Proof,
                    InvalidGindex,
                    0,
                    join_path(path, fields[idx_i].name),
                    "cannot descend into inactive field of StableContainer",
                  )
                }
                zero_bytes(32)
              }
              Some(fv) =>
                resolve_node_by_bits(
                  fields[idx_i].field_type,
                  fv,
                  bits,
                  sub_pos + tree_d,
                  depth + 1,
                  budget,
                  join_path(path, fields[idx_i].name),
                )
            }
          }
        }
      }
    }
    (ProgressiveList(elem_ty), VSeq(items)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below ProgressiveList length leaf",
          )
        }
        u64_to_chunk(items.length().to_uint64())
      } else {
        resolve_progressive_bits(
          elem_ty,
          items,
          bits,
          bit_pos + 1,
          0,
          1UL,
          depth + 1,
          budget,
          path,
        )
      }
    }
    (ProgressiveBitlist, VBits(vbits)) => {
      let dir = bits[bit_pos]
      if dir {
        if rem > 1 {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend below ProgressiveBitlist length leaf",
          )
        }
        u64_to_chunk(vbits.length().to_uint64())
      } else {
        resolve_progressive_chunks_bits(
          pack_bits(vbits),
          bits,
          bit_pos + 1,
          0,
          1UL,
          path,
        )
      }
    }
    _ =>
      raise make_error(
        Proof,
        TypeMismatch,
        0,
        path,
        "value does not match schema during node resolution",
      )
  }
}

///|
fn bits_to_u64(bits : Array[Bool], start : Int32, count : Int32) -> UInt64 {
  let mut acc : UInt64 = 0UL
  for i = 0; i < count; i = i + 1 {
    acc = (acc << 1) | (if bits[start + i] { 1UL } else { 0UL })
  }
  acc
}

///|
/// Convert a positive generalized index (`>= 1`) into its root-to-node bit path.
fn gindex_to_bits(gindex : UInt64) -> Array[Bool] raise {
  if gindex == 0UL {
    raise make_error(
      Gindex,
      InvalidGindex,
      0,
      "",
      "generalized index must be >= 1, got 0",
    )
  }
  let depth = u64_bit_length(gindex) - 1
  let bits : Array[Bool] = []
  let mut shift = depth - 1
  while shift >= 0 {
    bits.push(((gindex >> shift) & 1UL) == 1UL)
    shift = shift - 1
  }
  bits
}

///|
/// Inspect any 32-byte Merkle tree node at `gindex` inside `(ty, val)` without
/// expanding sparse zero subtrees.
pub fn get_merkle_node(
  ty : SszType,
  val : SszValue,
  gindex : UInt64,
) -> Result[Array[Byte], SszError] {
  get_merkle_node_with_budget(ty, val, gindex, SszBudget::default())
}

///|
/// Inspect a 32-byte Merkle tree node at `gindex` under an explicit `SszBudget`.
pub fn get_merkle_node_with_budget(
  ty : SszType,
  val : SszValue,
  gindex : UInt64,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    let bits = gindex_to_bits(gindex)
    if bits.length() > budget.max_gindex_depth {
      raise make_error(
        Budget,
        BudgetExceeded,
        0,
        "",
        "gindex depth \{bits.length()} exceeds budget max_gindex_depth \{budget.max_gindex_depth}",
      )
    }
    Ok(resolve_node_by_bits(ty, val, bits, 0, 0, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Resolve a bit-path inside an EIP-7916 `ProgressiveBitlist` packed-chunk subtree.
fn resolve_progressive_chunks_bits(
  all_chunks : Array[Array[Byte]],
  bits : Array[Bool],
  bit_pos : Int32,
  start_chunk : Int32,
  num_leaves : UInt64,
  path : String,
) -> Array[Byte] raise {
  let rem = bits.length() - bit_pos
  if rem == 0 {
    return merkleize_progressive_inner(
      all_chunks, start_chunk, num_leaves, path,
    )
  }
  if start_chunk >= all_chunks.length() {
    raise make_error(
      Proof,
      InvalidGindex,
      0,
      path,
      "cannot descend into empty ProgressiveBitlist subtree tail",
    )
  }
  let dir = bits[bit_pos]
  if !dir {
    let tree_d = merkle_tree_depth(num_leaves)
    let sub_pos = bit_pos + 1
    let sub_rem = rem - 1
    if sub_rem > tree_d {
      raise make_error(
        Proof,
        InvalidGindex,
        0,
        path,
        "gindex descends beyond ProgressiveBitlist chunk subtree depth \{tree_d}",
      )
    }
    let available = all_chunks.length() - start_chunk
    let take = if available.to_uint64() < num_leaves {
      available
    } else {
      num_leaves.to_int()
    }
    let slice_chunks : Array[Array[Byte]] = []
    for i = 0; i < take; i = i + 1 {
      slice_chunks.push(all_chunks[start_chunk + i])
    }
    let prefix = bits_to_u64(bits, sub_pos, sub_rem)
    sparse_chunk_node(slice_chunks, tree_d, prefix, tree_d - sub_rem, path)
  } else {
    resolve_progressive_chunks_bits(
      all_chunks,
      bits,
      bit_pos + 1,
      start_chunk + num_leaves.to_int(),
      num_leaves << 2,
      path,
    )
  }
}

///|
/// Resolve a bit-path inside an EIP-7916 `ProgressiveList` data subtree starting at
/// chunk offset `start_chunk` with current progressive capacity `num_leaves` (1, 4, 16, ...).
fn resolve_progressive_bits(
  elem_ty : SszType,
  items : Array[SszValue],
  bits : Array[Bool],
  bit_pos : Int32,
  start_chunk : Int32,
  num_leaves : UInt64,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> Array[Byte] raise {
  let rem = bits.length() - bit_pos
  let all_chunks = if elem_ty.is_basic() {
    let raw = encode_sequence(elem_ty, items, depth, budget, path)
    pack_bytes(raw)
  } else {
    let roots : Array[Array[Byte]] = []
    for i = 0; i < items.length(); i = i + 1 {
      roots.push(
        hash_tree_root_inner(
          elem_ty,
          items[i],
          depth + 1,
          budget,
          join_path(path, "[\{i}]"),
        ),
      )
    }
    roots
  }
  if rem == 0 {
    return merkleize_progressive_inner(
      all_chunks, start_chunk, num_leaves, path,
    )
  }
  if start_chunk >= all_chunks.length() {
    raise make_error(
      Proof,
      InvalidGindex,
      0,
      path,
      "cannot descend into empty progressive subtree tail",
    )
  }
  let dir = bits[bit_pos]
  if !dir {
    // Left branch: balanced binary tree of `num_leaves` chunks covering [start_chunk, start_chunk + num_leaves)
    let tree_d = merkle_tree_depth(num_leaves)
    let sub_pos = bit_pos + 1
    let sub_rem = rem - 1
    let available = all_chunks.length() - start_chunk
    let take_u64 = if available.to_uint64() < num_leaves {
      available.to_uint64()
    } else {
      num_leaves
    }
    let take = take_u64.to_int()
    if sub_rem < tree_d || elem_ty.is_basic() {
      if sub_rem > tree_d {
        raise make_error(
          Proof,
          InvalidGindex,
          0,
          path,
          "gindex descends beyond progressive chunk subtree depth \{tree_d}",
        )
      }
      let slice_chunks : Array[Array[Byte]] = []
      for i = 0; i < take; i = i + 1 {
        slice_chunks.push(all_chunks[start_chunk + i])
      }
      let prefix = bits_to_u64(bits, sub_pos, sub_rem)
      sparse_chunk_node(slice_chunks, tree_d, prefix, tree_d - sub_rem, path)
    } else {
      let local_idx = bits_to_u64(bits, sub_pos, tree_d)
      let global_idx = start_chunk.to_uint64() + local_idx
      if global_idx >= items.length().to_uint64() {
        if sub_rem > tree_d {
          raise make_error(
            Proof,
            InvalidGindex,
            0,
            path,
            "cannot descend into padding leaf of ProgressiveList",
          )
        }
        zero_bytes(32)
      } else {
        let gi = global_idx.to_int()
        resolve_node_by_bits(
          elem_ty,
          items[gi],
          bits,
          sub_pos + tree_d,
          depth + 1,
          budget,
          join_path(path, "[\{gi}]"),
        )
      }
    }
  } else {
    // Right branch: next progressive tier with capacity `num_leaves * 4`
    let next_start = start_chunk + num_leaves.to_int()
    resolve_progressive_bits(
      elem_ty,
      items,
      bits,
      bit_pos + 1,
      next_start,
      num_leaves << 2,
      depth + 1,
      budget,
      path,
    )
  }
}

///|
/// Parsed segment of an SSZ path expression (e.g. `validators[42].effective_balance`).
pub(all) enum PathSegment {
  Field(String)
  Index(UInt64)
  MetaLength
  MetaSelector
  MetaActiveFields
}

///|
/// Parse a human-readable SSZ path string into structured segments.
/// Examples: `"slot"`, `"body.execution_payload.block_hash"`, `"validators[42].pubkey"`,
/// `"validators.__length__"`, `"payload.__selector__"`, `"record.__active_fields__"`.
pub fn parse_ssz_path(
  path_str : String,
) -> Result[Array[PathSegment], SszError] {
  Ok(parse_ssz_path_inner(path_str)) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn parse_ssz_path_inner(path_str : String) -> Array[PathSegment] raise {
  let chars : Array[Char] = []
  for ch in path_str {
    chars.push(ch)
  }
  let n = chars.length()
  if n == 0 || (n == 1 && chars[0] == '.') {
    return []
  }
  let segs : Array[PathSegment] = []
  let mut i = 0
  if chars[0] == '.' {
    i = 1
  }
  while i < n {
    let ch = chars[i]
    if ch == '.' {
      i = i + 1
      if i >= n {
        raise make_error(
          Path,
          InvalidPath,
          i,
          path_str,
          "trailing '.' in SSZ path",
        )
      }
      if chars[i] == '.' {
        raise make_error(
          Path,
          InvalidPath,
          i,
          path_str,
          "consecutive '.' in SSZ path",
        )
      }
    } else if ch == '[' {
      i = i + 1
      let start = i
      let sb = StringBuilder()
      while i < n && chars[i] != ']' {
        sb.write_char(chars[i])
        i = i + 1
      }
      if i >= n || chars[i] != ']' {
        raise make_error(
          Path,
          InvalidPath,
          start,
          path_str,
          "unclosed '[' in SSZ path",
        )
      }
      i = i + 1
      let num_str = sb.to_string()
      if num_str.length() == 0 {
        raise make_error(
          Path,
          InvalidPath,
          start,
          path_str,
          "empty index brackets '[]' in SSZ path",
        )
      }
      let idx = parse_uint64_inner(num_str, path_str)
      segs.push(Index(idx))
    } else {
      let start = i
      let sb = StringBuilder()
      while i < n && chars[i] != '.' && chars[i] != '[' {
        if chars[i] == ']' {
          raise make_error(
            Path,
            InvalidPath,
            i,
            path_str,
            "unexpected ']' in SSZ path",
          )
        }
        sb.write_char(chars[i])
        i = i + 1
      }
      let name = sb.to_string()
      if name.length() == 0 {
        raise make_error(
          Path,
          InvalidPath,
          start,
          path_str,
          "empty path segment at offset \{start}",
        )
      }
      if name == "__length__" {
        segs.push(MetaLength)
      } else if name == "__selector__" {
        segs.push(MetaSelector)
      } else if name == "__active_fields__" {
        segs.push(MetaActiveFields)
      } else {
        segs.push(Field(name))
      }
    }
  }
  segs
}

///|
fn append_gindex(acc : UInt64, rel : UInt64, path_str : String) -> UInt64 raise {
  match concat_generalized_indices([acc, rel]) {
    Ok(v) => v
    Err(e) => raise make_error(Path, e.kind(), 0, path_str, e.message())
  }
}

///|
/// Compile a human-readable SSZ path against `schema` into a checked `UInt64` generalized index.
pub fn compile_path(
  schema : SszType,
  path_str : String,
) -> Result[UInt64, SszError] {
  compile_path_with_budget(schema, path_str, SszBudget::default())
}

///|
/// Compile an SSZ path into a generalized index under an explicit `SszBudget`.
pub fn compile_path_with_budget(
  schema : SszType,
  path_str : String,
  budget : SszBudget,
) -> Result[UInt64, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(schema, 0, budget.max_depth, "")
    let segs = parse_ssz_path_inner(path_str)
    let mut cur_ty = schema
    let mut gindex : UInt64 = 1UL
    let mut terminal = false
    for seg in segs {
      if terminal {
        raise make_error(
          Path,
          InvalidPath,
          0,
          path_str,
          "cannot navigate past a terminal leaf chunk",
        )
      }
      match seg {
        MetaLength =>
          match cur_ty {
            List(_, _)
            | ByteList(_)
            | Bitlist(_)
            | ProgressiveList(_)
            | ProgressiveBitlist => {
              gindex = append_gindex(gindex, 3UL, path_str)
              terminal = true
            }
            _ =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                path_str,
                "__length__ is only valid on List, ByteList, Bitlist, ProgressiveList, or ProgressiveBitlist",
              )
          }
        MetaSelector =>
          match cur_ty {
            Union(_) => {
              gindex = append_gindex(gindex, 3UL, path_str)
              terminal = true
            }
            _ =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                path_str,
                "__selector__ is only valid on Union types",
              )
          }
        MetaActiveFields =>
          match cur_ty {
            StableContainer(_, _, max_fields) => {
              gindex = append_gindex(gindex, 3UL, path_str)
              cur_ty = Bitvector(max_fields)
            }
            _ =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                path_str,
                "__active_fields__ is only valid on StableContainer types",
              )
          }
        Field(fname) =>
          match cur_ty {
            Container(cname, fields) => {
              let mut found = -1
              for i = 0; i < fields.length(); i = i + 1 {
                if fields[i].name == fname {
                  found = i
                  break
                }
              }
              if found < 0 {
                raise make_error(
                  Path,
                  InvalidPath,
                  0,
                  path_str,
                  "Container '\{cname}' has no field '\{fname}'",
                )
              }
              let depth = merkle_tree_depth(fields.length().to_uint64())
              let rel = match
                get_generalized_index_from_chunk(depth, found.to_uint64()) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              cur_ty = fields[found].field_type
            }
            StableContainer(cname, fields, max_fields) => {
              let mut found = -1
              for i = 0; i < fields.length(); i = i + 1 {
                if fields[i].name == fname {
                  found = i
                  break
                }
              }
              if found < 0 {
                raise make_error(
                  Path,
                  InvalidPath,
                  0,
                  path_str,
                  "StableContainer '\{cname}' has no field '\{fname}'",
                )
              }
              gindex = append_gindex(gindex, 2UL, path_str)
              let depth = merkle_tree_depth(max_fields.to_uint64())
              let rel = match
                get_generalized_index_from_chunk(depth, found.to_uint64()) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              cur_ty = fields[found].field_type
            }
            _ =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                path_str,
                "field '\{fname}' cannot be accessed on non-Container type \{cur_ty.to_string()}",
              )
          }
        Index(idx) =>
          match cur_ty {
            Vector(elem_ty, n) => {
              if idx >= n.to_uint64() {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "Vector index \{idx} out of range 0..\{n - 1}",
                )
              }
              if elem_ty.is_basic() {
                let elems_per_chunk = (32 / elem_ty.basic_byte_size()).to_uint64()
                let chunk_idx = idx / elems_per_chunk
                let chunk_lim = basic_seq_chunk_count(
                  n.to_uint64(),
                  elem_ty.basic_byte_size(),
                )
                let depth = merkle_tree_depth(chunk_lim)
                let rel = match
                  get_generalized_index_from_chunk(depth, chunk_idx) {
                  Ok(r) => r
                  Err(e) => raise e
                }
                gindex = append_gindex(gindex, rel, path_str)
                terminal = true
              } else {
                let depth = merkle_tree_depth(n.to_uint64())
                let rel = match get_generalized_index_from_chunk(depth, idx) {
                  Ok(r) => r
                  Err(e) => raise e
                }
                gindex = append_gindex(gindex, rel, path_str)
                cur_ty = elem_ty
              }
            }
            List(elem_ty, limit) => {
              if idx >= limit {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "List index \{idx} exceeds limit \{limit}",
                )
              }
              // Descend to data subtree (left child = 2).
              gindex = append_gindex(gindex, 2UL, path_str)
              if elem_ty.is_basic() {
                let elems_per_chunk = (32 / elem_ty.basic_byte_size()).to_uint64()
                let chunk_idx = idx / elems_per_chunk
                let chunk_lim = basic_seq_chunk_count(
                  limit,
                  elem_ty.basic_byte_size(),
                )
                let depth = merkle_tree_depth(chunk_lim)
                let rel = match
                  get_generalized_index_from_chunk(depth, chunk_idx) {
                  Ok(r) => r
                  Err(e) => raise e
                }
                gindex = append_gindex(gindex, rel, path_str)
                terminal = true
              } else {
                let depth = merkle_tree_depth(limit)
                let rel = match get_generalized_index_from_chunk(depth, idx) {
                  Ok(r) => r
                  Err(e) => raise e
                }
                gindex = append_gindex(gindex, rel, path_str)
                cur_ty = elem_ty
              }
            }
            ByteVector(n) => {
              let chunk_lim = ceil_div_u64(n.to_uint64(), 32UL)
              if idx >= chunk_lim {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "ByteVector chunk index \{idx} out of range 0..\{chunk_lim - 1UL}",
                )
              }
              let depth = merkle_tree_depth(chunk_lim)
              let rel = match get_generalized_index_from_chunk(depth, idx) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              terminal = true
            }
            ByteList(limit) => {
              let chunk_lim = ceil_div_u64(limit, 32UL)
              if idx >= chunk_lim {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "ByteList chunk index \{idx} out of range",
                )
              }
              gindex = append_gindex(gindex, 2UL, path_str)
              let depth = merkle_tree_depth(chunk_lim)
              let rel = match get_generalized_index_from_chunk(depth, idx) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              terminal = true
            }
            Bitvector(n) => {
              let chunk_lim = ceil_div_u64(n.to_uint64(), 256UL)
              if idx >= chunk_lim {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "Bitvector chunk index \{idx} out of range",
                )
              }
              let depth = merkle_tree_depth(chunk_lim)
              let rel = match get_generalized_index_from_chunk(depth, idx) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              terminal = true
            }
            Bitlist(limit) => {
              let chunk_lim = ceil_div_u64(limit, 256UL)
              if idx >= chunk_lim {
                raise make_error(
                  Path,
                  LengthOutOfBounds,
                  0,
                  path_str,
                  "Bitlist chunk index \{idx} out of range",
                )
              }
              gindex = append_gindex(gindex, 2UL, path_str)
              let depth = merkle_tree_depth(chunk_lim)
              let rel = match get_generalized_index_from_chunk(depth, idx) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              terminal = true
            }
            Union(variants) => {
              if idx >= variants.length().to_uint64() {
                raise make_error(
                  Path,
                  InvalidUnionSelector,
                  0,
                  path_str,
                  "Union variant index \{idx} out of range",
                )
              }
              gindex = append_gindex(gindex, 2UL, path_str)
              match variants[idx.to_int()] {
                None => terminal = true
                Some(vty) => cur_ty = vty
              }
            }
            ProgressiveList(elem_ty) => {
              // Descend into progressive data root (left child = 2).
              gindex = append_gindex(gindex, 2UL, path_str)
              let target_chunk = if elem_ty.is_basic() {
                let elems_per_chunk = (32 / elem_ty.basic_byte_size()).to_uint64()
                idx / elems_per_chunk
              } else {
                idx
              }
              // Walk progressive tiers: capacities 1, 4, 16, 64, ...
              let mut remaining = target_chunk
              let mut cap : UInt64 = 1UL
              while remaining >= cap {
                remaining = remaining - cap
                gindex = append_gindex(gindex, 3UL, path_str)
                cap = cap << 2
              }
              // Take left subtree of capacity `cap`, then chunk index `remaining`.
              gindex = append_gindex(gindex, 2UL, path_str)
              let tier_depth = merkle_tree_depth(cap)
              let rel = match
                get_generalized_index_from_chunk(tier_depth, remaining) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              if elem_ty.is_basic() {
                terminal = true
              } else {
                cur_ty = elem_ty
              }
            }
            ProgressiveBitlist => {
              // `[idx]` addresses 256-bit chunk `idx` inside ProgressiveBitlist
              gindex = append_gindex(gindex, 2UL, path_str)
              let mut remaining = idx
              let mut cap : UInt64 = 1UL
              while remaining >= cap {
                remaining = remaining - cap
                gindex = append_gindex(gindex, 3UL, path_str)
                cap = cap << 2
              }
              gindex = append_gindex(gindex, 2UL, path_str)
              let tier_depth = merkle_tree_depth(cap)
              let rel = match
                get_generalized_index_from_chunk(tier_depth, remaining) {
                Ok(r) => r
                Err(e) => raise e
              }
              gindex = append_gindex(gindex, rel, path_str)
              terminal = true
            }
            _ =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                path_str,
                "cannot index into type \{cur_ty.to_string()}",
              )
          }
      }
    }
    let _ = check_gindex(gindex, budget.max_gindex_depth)
    Ok(gindex)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Compile multiple path strings into their corresponding generalized indices.
pub fn compile_paths(
  schema : SszType,
  paths : Array[String],
) -> Result[Array[UInt64], SszError] {
  let out : Array[UInt64] = []
  for p in paths {
    match compile_path(schema, p) {
      Ok(g) => out.push(g)
      Err(e) => return Err(e)
    }
  }
  Ok(out)
}

///|
/// Compile `path_str` and generate a `SingleProof` against `(schema, val)`.
pub fn prove_by_path(
  schema : SszType,
  val : SszValue,
  path_str : String,
) -> Result[SingleProof, SszError] {
  match compile_path(schema, path_str) {
    Ok(g) => create_single_proof(schema, val, g)
    Err(e) => Err(e)
  }
}

///|
/// Compile multiple paths and generate a minimal `MultiProof` against `(schema, val)`.
pub fn prove_paths(
  schema : SszType,
  val : SszValue,
  paths : Array[String],
) -> Result[MultiProof, SszError] {
  match compile_paths(schema, paths) {
    Ok(gs) => create_multi_proof(schema, val, gs)
    Err(e) => Err(e)
  }
}

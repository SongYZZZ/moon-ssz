///|
/// Zero-full-decode byte-range slice extracted from an SSZ buffer along a compiled path.
pub struct SszSlice {
  start : Int32
  end : Int32
  target_type : SszType
  bytes : Array[Byte]
}

///|
pub fn SszSlice::start(self : SszSlice) -> Int32 {
  self.start
}

///|
pub fn SszSlice::end(self : SszSlice) -> Int32 {
  self.end
}

///|
pub fn SszSlice::byte_length(self : SszSlice) -> Int32 {
  self.end - self.start
}

///|
pub fn SszSlice::target_type(self : SszSlice) -> SszType {
  self.target_type
}

///|
pub fn SszSlice::bytes(self : SszSlice) -> Array[Byte] {
  self.bytes
}

///|
fn read_checked_offset(
  data : Array[Byte],
  pos : Int32,
  max_rel : Int32,
  cur_path : String,
) -> Int32 raise {
  let u = read_le_u32(data, pos)
  if u > 0x7fffffffU {
    raise make_error(
      Decode,
      InvalidOffset,
      pos,
      cur_path,
      "SSZ 4-byte offset \{u} overflows Int32",
    )
  }
  let off = u.reinterpret_as_int()
  if off < 0 || off > max_rel {
    raise make_error(
      Decode,
      InvalidOffset,
      pos,
      cur_path,
      "SSZ offset \{off} exceeds enclosing slice length \{max_rel}",
    )
  }
  off
}

///|
fn slice_by_segments_inner(
  schema : SszType,
  data : Array[Byte],
  segs : Array[PathSegment],
  budget : SszBudget,
) -> SszSlice raise {
  let mut cur_ty = schema
  let mut cur_start = 0
  let mut cur_end = data.length()
  let mut cur_path = ""

  for step_idx = 0; step_idx < segs.length(); step_idx = step_idx + 1 {
    if step_idx > budget.max_depth {
      raise make_error(
        Budget,
        BudgetExceeded,
        cur_start,
        cur_path,
        "slice path depth exceeded \{budget.max_depth}",
      )
    }
    let span = cur_end - cur_start
    match segs[step_idx] {
      MetaLength | MetaSelector | MetaActiveFields =>
        raise make_error(
          Path,
          InvalidPath,
          cur_start,
          cur_path,
          "Merkle metadata pseudo-fields (__length__, __selector__, __active_fields__) have no raw SSZ byte slice",
        )
      Field(fname) =>
        match cur_ty {
          Container(cname, fields) => {
            let fixed_part_len = container_fixed_part_length(fields)
            if span < fixed_part_len {
              raise make_error(
                Decode,
                TruncatedInput,
                cur_start,
                cur_path,
                "Container '\{cname}' requires at least \{fixed_part_len} bytes, got \{span}",
              )
            }
            let mut cursor = 0
            let var_indices : Array[Int32] = []
            let var_offsets : Array[Int32] = []
            let fixed_ranges : Array[(Int32, Int32)] = []
            for i = 0; i < fields.length(); i = i + 1 {
              let f = fields[i]
              match f.field_type.fixed_byte_length() {
                Some(flen) => {
                  fixed_ranges.push((cursor, cursor + flen))
                  cursor = cursor + flen
                }
                None => {
                  fixed_ranges.push((-1, -1))
                  let off = read_checked_offset(
                    data,
                    cur_start + cursor,
                    span,
                    join_path(cur_path, f.name),
                  )
                  if var_offsets.length() == 0 {
                    if off != fixed_part_len {
                      raise make_error(
                        Decode,
                        InvalidOffset,
                        cur_start + cursor,
                        join_path(cur_path, f.name),
                        "first variable offset \{off} must equal fixed part length \{fixed_part_len}",
                      )
                    }
                  } else {
                    let prev = var_offsets[var_offsets.length() - 1]
                    if off < prev {
                      raise make_error(
                        Decode,
                        NonMonotonicOffset,
                        cur_start + cursor,
                        join_path(cur_path, f.name),
                        "variable offset \{off} < previous offset \{prev}",
                      )
                    }
                  }
                  var_indices.push(i)
                  var_offsets.push(off)
                  cursor = cursor + 4
                }
              }
            }
            if var_offsets.length() == 0 && span != fixed_part_len {
              raise make_error(
                Decode,
                TrailingBytes,
                cur_start + fixed_part_len,
                cur_path,
                "fixed Container '\{cname}' has \{span - fixed_part_len} trailing bytes",
              )
            }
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
                cur_start,
                cur_path,
                "Container '\{cname}' has no field '\{fname}'",
              )
            }
            cur_path = join_path(cur_path, fname)
            let (fs, fe) = fixed_ranges[found]
            if fs >= 0 {
              cur_end = cur_start + fe
              cur_start = cur_start + fs
            } else {
              let mut vk = -1
              for k = 0; k < var_indices.length(); k = k + 1 {
                if var_indices[k] == found {
                  vk = k
                  break
                }
              }
              let vstart = var_offsets[vk]
              let vend = if vk + 1 < var_offsets.length() {
                var_offsets[vk + 1]
              } else {
                span
              }
              cur_end = cur_start + vend
              cur_start = cur_start + vstart
            }
            cur_ty = fields[found].field_type
          }
          StableContainer(cname, fields, max_fields) => {
            let bv_len = (max_fields + 7) / 8
            if span < bv_len {
              raise make_error(
                Decode,
                TruncatedInput,
                cur_start,
                cur_path,
                "StableContainer '\{cname}' requires \{bv_len} active_fields bytes, got \{span}",
              )
            }
            let bv_slice = slice_bytes(data, cur_start, cur_start + bv_len)
            let active_bits = match
              decode_inner(
                Bitvector(max_fields),
                bv_slice,
                cur_start,
                0,
                budget,
                join_path(cur_path, "__active_fields__"),
              ) {
              VBits(bs) => bs
              _ =>
                raise make_error(
                  Decode,
                  InternalError,
                  cur_start,
                  cur_path,
                  "internal active_fields decode mismatch",
                )
            }
            for i = fields.length(); i < max_fields; i = i + 1 {
              if active_bits[i] {
                raise make_error(
                  Decode,
                  InvalidActiveFields,
                  cur_start + i / 8,
                  join_path(cur_path, "__active_fields__"),
                  "StableContainer '\{cname}' active bit \{i} set beyond declared fields",
                )
              }
            }
            let mut found = -1
            let active_fields : Array[SszField] = []
            for i = 0; i < fields.length(); i = i + 1 {
              if fields[i].name == fname {
                found = i
              }
              if active_bits[i] {
                active_fields.push(fields[i])
              }
            }
            if found < 0 {
              raise make_error(
                Path,
                InvalidPath,
                cur_start,
                cur_path,
                "StableContainer '\{cname}' has no field '\{fname}'",
              )
            }
            if !active_bits[found] {
              raise make_error(
                Path,
                InvalidPath,
                cur_start,
                join_path(cur_path, fname),
                "StableContainer '\{cname}' field '\{fname}' is inactive (None)",
              )
            }
            let sub_slice = slice_by_segments_inner(
              Container(cname, active_fields),
              slice_bytes(data, cur_start + bv_len, cur_end),
              [Field(fname)],
              budget,
            )
            cur_path = join_path(cur_path, fname)
            cur_end = cur_start + bv_len + sub_slice.end
            cur_start = cur_start + bv_len + sub_slice.start
            cur_ty = fields[found].field_type
          }
          _ =>
            raise make_error(
              Path,
              InvalidPath,
              cur_start,
              cur_path,
              "cannot select field '\{fname}' on \{cur_ty.to_string()}",
            )
        }
      Index(idx) =>
        match cur_ty {
          Vector(elem_ty, n) => {
            if n > budget.max_list_elements {
              raise make_error(
                Budget,
                BudgetExceeded,
                cur_start,
                cur_path,
                "Vector length \{n} exceeds budget max_list_elements",
              )
            }
            if idx >= n.to_uint64() {
              raise make_error(
                Path,
                LengthOutOfBounds,
                cur_start,
                cur_path,
                "Vector index \{idx} out of range 0..\{n - 1}",
              )
            }
            let idx_i = idx.to_int()
            cur_path = join_path(cur_path, "[\{idx_i}]")
            match elem_ty.fixed_byte_length() {
              Some(el) => {
                let expected = n * el
                check_exact_len(span, expected, cur_start, cur_path, "Vector")
                cur_end = cur_start + (idx_i + 1) * el
                cur_start = cur_start + idx_i * el
              }
              None => {
                let table_bytes = n * 4
                if span < table_bytes {
                  raise make_error(
                    Decode,
                    TruncatedInput,
                    cur_start,
                    cur_path,
                    "variable Vector requires \{table_bytes} offset bytes, got \{span}",
                  )
                }
                let offsets : Array[Int32] = []
                for i = 0; i < n; i = i + 1 {
                  let off = read_checked_offset(
                    data,
                    cur_start + i * 4,
                    span,
                    cur_path,
                  )
                  if i == 0 && off != table_bytes {
                    raise make_error(
                      Decode,
                      InvalidOffset,
                      cur_start,
                      cur_path,
                      "Vector first offset \{off} must equal \{table_bytes}",
                    )
                  }
                  if i > 0 && off < offsets[i - 1] {
                    raise make_error(
                      Decode,
                      NonMonotonicOffset,
                      cur_start + i * 4,
                      cur_path,
                      "Vector offset \{off} < previous offset \{offsets[i - 1]}",
                    )
                  }
                  offsets.push(off)
                }
                let vstart = offsets[idx_i]
                let vend = if idx_i + 1 < n { offsets[idx_i + 1] } else { span }
                cur_end = cur_start + vend
                cur_start = cur_start + vstart
              }
            }
            cur_ty = elem_ty
          }
          List(elem_ty, limit) => {
            let (elem_start, elem_end) = slice_list_element(
              data,
              cur_start,
              cur_end,
              elem_ty,
              Some(limit),
              idx,
              budget,
              cur_path,
            )
            cur_path = join_path(cur_path, "[\{idx}]")
            cur_start = elem_start
            cur_end = elem_end
            cur_ty = elem_ty
          }
          ProgressiveList(elem_ty) => {
            let (elem_start, elem_end) = slice_list_element(
              data,
              cur_start,
              cur_end,
              elem_ty,
              None,
              idx,
              budget,
              cur_path,
            )
            cur_path = join_path(cur_path, "[\{idx}]")
            cur_start = elem_start
            cur_end = elem_end
            cur_ty = elem_ty
          }
          ByteVector(n) => {
            check_exact_len(span, n, cur_start, cur_path, "ByteVector")
            if idx >= n.to_uint64() {
              raise make_error(
                Path,
                LengthOutOfBounds,
                cur_start,
                cur_path,
                "ByteVector byte index \{idx} out of range 0..\{n - 1}",
              )
            }
            let idx_i = idx.to_int()
            cur_path = join_path(cur_path, "[\{idx_i}]")
            cur_end = cur_start + idx_i + 1
            cur_start = cur_start + idx_i
            cur_ty = Uint8
          }
          ByteList(limit) => {
            if span.to_uint64() > limit {
              raise make_error(
                Decode,
                LengthOutOfBounds,
                cur_start,
                cur_path,
                "ByteList length \{span} exceeds limit \{limit}",
              )
            }
            if idx >= span.to_uint64() {
              raise make_error(
                Path,
                LengthOutOfBounds,
                cur_start,
                cur_path,
                "ByteList byte index \{idx} out of range 0..\{span - 1}",
              )
            }
            let idx_i = idx.to_int()
            cur_path = join_path(cur_path, "[\{idx_i}]")
            cur_end = cur_start + idx_i + 1
            cur_start = cur_start + idx_i
            cur_ty = Uint8
          }
          Union(variants) => {
            if span == 0 {
              raise make_error(
                Decode,
                TruncatedInput,
                cur_start,
                cur_path,
                "Union requires at least 1 selector byte",
              )
            }
            let sel = data[cur_start].to_int() & 0xff
            if sel >= variants.length() {
              raise make_error(
                Decode,
                InvalidUnionSelector,
                cur_start,
                cur_path,
                "Union selector \{sel} out of range",
              )
            }
            if idx != sel.to_uint64() {
              raise make_error(
                Path,
                InvalidUnionSelector,
                cur_start,
                cur_path,
                "Union active selector is \{sel}, requested [\{idx}]",
              )
            }
            match variants[sel] {
              None =>
                raise make_error(
                  Path,
                  InvalidPath,
                  cur_start,
                  cur_path,
                  "Union selector 0 (None) carries no value slice",
                )
              Some(vty) => {
                cur_path = join_path(cur_path, "[\{sel}]")
                cur_start = cur_start + 1
                cur_ty = vty
              }
            }
          }
          _ =>
            raise make_error(
              Path,
              InvalidPath,
              cur_start,
              cur_path,
              "cannot slice by index into \{cur_ty.to_string()}",
            )
        }
    }
  }

  match cur_ty.fixed_byte_length() {
    Some(expected) =>
      check_exact_len(
        cur_end - cur_start,
        expected,
        cur_start,
        cur_path,
        cur_ty.to_string(),
      )
    None => ()
  }
  {
    start: cur_start,
    end: cur_end,
    target_type: cur_ty,
    bytes: slice_bytes(data, cur_start, cur_end),
  }
}

///|
fn slice_list_element(
  data : Array[Byte],
  cur_start : Int32,
  cur_end : Int32,
  elem_ty : SszType,
  limit_opt : UInt64?,
  idx : UInt64,
  budget : SszBudget,
  cur_path : String,
) -> (Int32, Int32) raise {
  let span = cur_end - cur_start
  match elem_ty.fixed_byte_length() {
    Some(el) => {
      if span % el != 0 {
        raise make_error(
          Decode,
          TruncatedInput,
          cur_start,
          cur_path,
          "fixed-element List byte length \{span} is not a multiple of \{el}",
        )
      }
      let count = span / el
      if limit_opt is Some(lim) && count.to_uint64() > lim {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          cur_start,
          cur_path,
          "List element count \{count} exceeds limit \{lim}",
        )
      }
      if count > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          cur_start,
          cur_path,
          "List element count \{count} exceeds budget max_list_elements",
        )
      }
      if idx >= count.to_uint64() {
        raise make_error(
          Path,
          LengthOutOfBounds,
          cur_start,
          cur_path,
          "List index \{idx} out of range (length \{count})",
        )
      }
      let idx_i = idx.to_int()
      (cur_start + idx_i * el, cur_start + (idx_i + 1) * el)
    }
    None => {
      if span == 0 {
        raise make_error(
          Path,
          LengthOutOfBounds,
          cur_start,
          cur_path,
          "cannot index into empty variable-element List",
        )
      }
      if span < 4 {
        raise make_error(
          Decode,
          TruncatedInput,
          cur_start,
          cur_path,
          "variable-element List truncated inside first offset",
        )
      }
      let off0 = read_checked_offset(data, cur_start, span, cur_path)
      if off0 < 4 || off0 % 4 != 0 {
        raise make_error(
          Decode,
          InvalidOffset,
          cur_start,
          cur_path,
          "variable-element List first offset \{off0} is not a positive multiple of 4",
        )
      }
      let count = off0 / 4
      if limit_opt is Some(lim) && count.to_uint64() > lim {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          cur_start,
          cur_path,
          "List element count \{count} exceeds limit \{lim}",
        )
      }
      if count > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          cur_start,
          cur_path,
          "List element count \{count} exceeds budget max_list_elements",
        )
      }
      let offsets : Array[Int32] = [off0]
      for i = 1; i < count; i = i + 1 {
        let off = read_checked_offset(data, cur_start + i * 4, span, cur_path)
        if off < offsets[i - 1] {
          raise make_error(
            Decode,
            NonMonotonicOffset,
            cur_start + i * 4,
            cur_path,
            "List offset \{off} < previous offset \{offsets[i - 1]}",
          )
        }
        offsets.push(off)
      }
      if idx >= count.to_uint64() {
        raise make_error(
          Path,
          LengthOutOfBounds,
          cur_start,
          cur_path,
          "List index \{idx} out of range (length \{count})",
        )
      }
      let idx_i = idx.to_int()
      let vstart = offsets[idx_i]
      let vend = if idx_i + 1 < count { offsets[idx_i + 1] } else { span }
      (cur_start + vstart, cur_start + vend)
    }
  }
}

///|
/// Extract the raw SSZ byte slice and resolved `SszType` at `path_str` directly
/// from `data` via offset-table jumps without decoding sibling fields or elements.
pub fn ssz_slice_by_path(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
) -> Result[SszSlice, SszError] {
  ssz_slice_by_path_with_budget(schema, data, path_str, SszBudget::default())
}

///|
/// Extract an SSZ sub-slice at `path_str` under an explicit `SszBudget`.
pub fn ssz_slice_by_path_with_budget(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
  budget : SszBudget,
) -> Result[SszSlice, SszError] {
  try {
    validate_budget_inner(budget)
    if data.length() > budget.max_bytes {
      raise make_error(
        Budget,
        BudgetExceeded,
        data.length(),
        "",
        "input length \{data.length()} exceeds budget max_bytes \{budget.max_bytes}",
      )
    }
    validate_schema_inner(schema, 0, budget.max_depth, "")
    let segs = parse_ssz_path_inner(path_str)
    Ok(slice_by_segments_inner(schema, data, segs, budget))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Decode only the target SSZ field/element at `path_str` directly from raw SSZ `data`
/// without decoding sibling container fields or sibling list/vector items.
pub fn ssz_decode_by_path(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
) -> Result[SszValue, SszError] {
  ssz_decode_by_path_with_budget(schema, data, path_str, SszBudget::default())
}

///|
/// Decode only the target SSZ field/element at `path_str` under an explicit `SszBudget`.
/// Also supports direct bit-index queries (`[i]`) on `Bitvector`, `Bitlist`, and `ProgressiveBitlist`.
pub fn ssz_decode_by_path_with_budget(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
  budget : SszBudget,
) -> Result[SszValue, SszError] {
  try {
    validate_budget_inner(budget)
    if data.length() > budget.max_bytes {
      raise make_error(
        Budget,
        BudgetExceeded,
        data.length(),
        "",
        "input length \{data.length()} exceeds budget max_bytes \{budget.max_bytes}",
      )
    }
    validate_schema_inner(schema, 0, budget.max_depth, "")
    let segs = parse_ssz_path_inner(path_str)
    if segs.length() > 0 {
      match segs[segs.length() - 1] {
        Index(bit_idx) => {
          let parent_segs : Array[PathSegment] = []
          for i = 0; i < segs.length() - 1; i = i + 1 {
            parent_segs.push(segs[i])
          }
          let parent_slice = slice_by_segments_inner(
            schema, data, parent_segs, budget,
          )
          match parent_slice.target_type {
            Bitvector(_) | Bitlist(_) | ProgressiveBitlist => {
              let v = decode_inner(
                parent_slice.target_type,
                parent_slice.bytes,
                parent_slice.start,
                0,
                budget,
                path_str,
              )
              match v {
                VBits(bits) => {
                  if bit_idx >= bits.length().to_uint64() {
                    raise make_error(
                      Path,
                      LengthOutOfBounds,
                      parent_slice.start,
                      path_str,
                      "bit index \{bit_idx} out of range (length \{bits.length()})",
                    )
                  }
                  return Ok(VBool(bits[bit_idx.to_int()]))
                }
                _ => ()
              }
            }
            _ => ()
          }
        }
        _ => ()
      }
    }
    let slice = slice_by_segments_inner(schema, data, segs, budget)
    Ok(
      decode_inner(
        slice.target_type,
        slice.bytes,
        slice.start,
        0,
        budget,
        path_str,
      ),
    )
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Resolve the SSZ value type targeted by `path_str` on serialized `data`
/// (resolving bit-index `[i]` on bitfields to `Bool` and byte-index `[i]` on byte arrays to `Uint8`).
pub fn resolve_slice_value_type(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
) -> Result[SszType, SszError] {
  resolve_slice_value_type_with_budget(
    schema,
    data,
    path_str,
    SszBudget::default(),
  )
}

///|
/// Resolve the SSZ value type targeted by `path_str` on serialized `data` under an explicit `SszBudget`.
pub fn resolve_slice_value_type_with_budget(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
  budget : SszBudget,
) -> Result[SszType, SszError] {
  try {
    validate_budget_inner(budget)
    if data.length() > budget.max_bytes {
      raise make_error(
        Budget,
        BudgetExceeded,
        data.length(),
        "",
        "input length \{data.length()} exceeds budget max_bytes \{budget.max_bytes}",
      )
    }
    validate_schema_inner(schema, 0, budget.max_depth, "")
    let segs = parse_ssz_path_inner(path_str)
    if segs.length() > 0 {
      match segs[segs.length() - 1] {
        Index(_) => {
          let parent_segs : Array[PathSegment] = []
          for i = 0; i < segs.length() - 1; i = i + 1 {
            parent_segs.push(segs[i])
          }
          let parent_slice = slice_by_segments_inner(
            schema, data, parent_segs, budget,
          )
          match parent_slice.target_type {
            Bitvector(_) | Bitlist(_) | ProgressiveBitlist => return Ok(Bool)
            _ => ()
          }
        }
        _ => ()
      }
    }
    let slice = slice_by_segments_inner(schema, data, segs, budget)
    Ok(slice.target_type)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn splice_byte_range(
  data : Array[Byte],
  start : Int32,
  end : Int32,
  replacement : Array[Byte],
  budget : SszBudget,
  cur_path : String,
) -> Array[Byte] raise {
  let new_len64 = data.length().to_int64() -
    (end - start).to_int64() +
    replacement.length().to_int64()
  if new_len64 > budget.max_bytes.to_int64() || new_len64 > 0x7fffffffL {
    raise make_error(
      Budget,
      BudgetExceeded,
      start,
      cur_path,
      "patched SSZ output \{new_len64} exceeds budget max_bytes \{budget.max_bytes}",
    )
  }
  let out : Array[Byte] = []
  for i = 0; i < start; i = i + 1 {
    out.push(data[i])
  }
  append_bytes(out, replacement)
  for i = end; i < data.length(); i = i + 1 {
    out.push(data[i])
  }
  out
}

///|
fn patch_by_segments_inner(
  cur_ty : SszType,
  data : Array[Byte],
  segs : Array[PathSegment],
  step_idx : Int32,
  new_val : SszValue,
  budget : SszBudget,
  cur_path : String,
) -> Array[Byte] raise {
  if step_idx > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      cur_path,
      "patch path depth exceeded \{budget.max_depth}",
    )
  }
  if step_idx == segs.length() {
    // Also validate existing target slice layout before replacing it so malformed inputs never slip through!
    let _ = slice_by_segments_inner(cur_ty, data, [], budget)
    return encode_inner(cur_ty, new_val, step_idx, budget, cur_path)
  }
  let span = data.length()
  match segs[step_idx] {
    MetaLength | MetaSelector | MetaActiveFields =>
      raise make_error(
        Path,
        InvalidPath,
        0,
        cur_path,
        "Merkle metadata pseudo-fields cannot be patched in raw SSZ bytes",
      )
    Field(fname) =>
      match cur_ty {
        Container(cname, fields) => {
          let fixed_part_len = container_fixed_part_length(fields)
          if span < fixed_part_len {
            raise make_error(
              Decode,
              TruncatedInput,
              0,
              cur_path,
              "Container '\{cname}' requires at least \{fixed_part_len} bytes, got \{span}",
            )
          }
          let mut cursor = 0
          let var_indices : Array[Int32] = []
          let var_offsets : Array[Int32] = []
          let fixed_ranges : Array[(Int32, Int32)] = []
          for i = 0; i < fields.length(); i = i + 1 {
            let f = fields[i]
            match f.field_type.fixed_byte_length() {
              Some(flen) => {
                fixed_ranges.push((cursor, cursor + flen))
                cursor = cursor + flen
              }
              None => {
                fixed_ranges.push((-1, -1))
                let off = read_checked_offset(
                  data,
                  cursor,
                  span,
                  join_path(cur_path, f.name),
                )
                if var_offsets.length() == 0 {
                  if off != fixed_part_len {
                    raise make_error(
                      Decode,
                      InvalidOffset,
                      cursor,
                      join_path(cur_path, f.name),
                      "first variable offset \{off} must equal fixed part length \{fixed_part_len}",
                    )
                  }
                } else {
                  let prev = var_offsets[var_offsets.length() - 1]
                  if off < prev {
                    raise make_error(
                      Decode,
                      NonMonotonicOffset,
                      cursor,
                      join_path(cur_path, f.name),
                      "variable offset \{off} < previous offset \{prev}",
                    )
                  }
                }
                var_indices.push(i)
                var_offsets.push(off)
                cursor = cursor + 4
              }
            }
          }
          if var_offsets.length() == 0 && span != fixed_part_len {
            raise make_error(
              Decode,
              TrailingBytes,
              fixed_part_len,
              cur_path,
              "fixed Container '\{cname}' has \{span - fixed_part_len} trailing bytes",
            )
          }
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
              cur_path,
              "Container '\{cname}' has no field '\{fname}'",
            )
          }
          let next_path = join_path(cur_path, fname)
          let (fs, fe) = fixed_ranges[found]
          if fs >= 0 {
            let old_child = slice_bytes(data, fs, fe)
            let patched = patch_by_segments_inner(
              fields[found].field_type,
              old_child,
              segs,
              step_idx + 1,
              new_val,
              budget,
              next_path,
            )
            splice_byte_range(data, fs, fe, patched, budget, next_path)
          } else {
            let mut vk = -1
            for k = 0; k < var_indices.length(); k = k + 1 {
              if var_indices[k] == found {
                vk = k
                break
              }
            }
            let vstart = var_offsets[vk]
            let vend = if vk + 1 < var_offsets.length() {
              var_offsets[vk + 1]
            } else {
              span
            }
            let old_child = slice_bytes(data, vstart, vend)
            let patched = patch_by_segments_inner(
              fields[found].field_type,
              old_child,
              segs,
              step_idx + 1,
              new_val,
              budget,
              next_path,
            )
            let delta = patched.length() - (vend - vstart)
            let new_total64 = span.to_int64() + delta.to_int64()
            if new_total64 > budget.max_bytes.to_int64() ||
              new_total64 > 0x7fffffffL {
              raise make_error(
                Budget,
                BudgetExceeded,
                vstart,
                next_path,
                "patched Container size \{new_total64} exceeds budget max_bytes \{budget.max_bytes}",
              )
            }
            let out : Array[Byte] = []
            let mut var_pos = 0
            for i = 0; i < fields.length(); i = i + 1 {
              let (ffs, ffe) = fixed_ranges[i]
              if ffs >= 0 {
                for b = ffs; b < ffe; b = b + 1 {
                  out.push(data[b])
                }
              } else {
                let updated_off = var_offsets[var_pos] +
                  (if var_pos > vk { delta } else { 0 })
                write_le_u32(out, updated_off.reinterpret_as_uint())
                var_pos = var_pos + 1
              }
            }
            for b = fixed_part_len; b < vstart; b = b + 1 {
              out.push(data[b])
            }
            append_bytes(out, patched)
            for b = vend; b < span; b = b + 1 {
              out.push(data[b])
            }
            out
          }
        }
        StableContainer(cname, fields, max_fields) => {
          let bv_len = (max_fields + 7) / 8
          if span < bv_len {
            raise make_error(
              Decode,
              TruncatedInput,
              0,
              cur_path,
              "StableContainer '\{cname}' requires \{bv_len} active_fields bytes, got \{span}",
            )
          }
          let bv_slice = slice_bytes(data, 0, bv_len)
          let active_bits = match
            decode_inner(
              Bitvector(max_fields),
              bv_slice,
              0,
              0,
              budget,
              join_path(cur_path, "__active_fields__"),
            ) {
            VBits(bs) => bs
            _ =>
              raise make_error(
                Decode,
                InternalError,
                0,
                cur_path,
                "internal active_fields decode mismatch",
              )
          }
          for i = fields.length(); i < max_fields; i = i + 1 {
            if active_bits[i] {
              raise make_error(
                Decode,
                InvalidActiveFields,
                i / 8,
                join_path(cur_path, "__active_fields__"),
                "StableContainer '\{cname}' active bit \{i} set beyond declared fields",
              )
            }
          }
          let mut found = -1
          let active_fields : Array[SszField] = []
          for i = 0; i < fields.length(); i = i + 1 {
            if fields[i].name == fname {
              found = i
            }
            if active_bits[i] {
              active_fields.push(fields[i])
            }
          }
          if found < 0 {
            raise make_error(
              Path,
              InvalidPath,
              0,
              cur_path,
              "StableContainer '\{cname}' has no field '\{fname}'",
            )
          }
          if !active_bits[found] {
            raise make_error(
              Path,
              InvalidPath,
              0,
              join_path(cur_path, fname),
              "StableContainer '\{cname}' field '\{fname}' is inactive (None)",
            )
          }
          let sub_segs : Array[PathSegment] = []
          for k = step_idx; k < segs.length(); k = k + 1 {
            sub_segs.push(segs[k])
          }
          let patched_body = patch_by_segments_inner(
            Container(cname, active_fields),
            slice_bytes(data, bv_len, span),
            sub_segs,
            0,
            new_val,
            budget,
            cur_path,
          )
          splice_byte_range(data, bv_len, span, patched_body, budget, cur_path)
        }
        _ =>
          raise make_error(
            Path,
            InvalidPath,
            0,
            cur_path,
            "cannot patch field '\{fname}' on \{cur_ty.to_string()}",
          )
      }
    Index(idx) =>
      match cur_ty {
        Vector(elem_ty, n) => {
          if n > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              0,
              cur_path,
              "Vector length \{n} exceeds budget max_list_elements",
            )
          }
          if idx >= n.to_uint64() {
            raise make_error(
              Path,
              LengthOutOfBounds,
              0,
              cur_path,
              "Vector index \{idx} out of range 0..\{n - 1}",
            )
          }
          let idx_i = idx.to_int()
          let next_path = join_path(cur_path, "[\{idx_i}]")
          match elem_ty.fixed_byte_length() {
            Some(el) => {
              check_exact_len(span, n * el, 0, cur_path, "Vector")
              let start = idx_i * el
              let end = start + el
              let patched = patch_by_segments_inner(
                elem_ty,
                slice_bytes(data, start, end),
                segs,
                step_idx + 1,
                new_val,
                budget,
                next_path,
              )
              splice_byte_range(data, start, end, patched, budget, next_path)
            }
            None => {
              let table_bytes = n * 4
              if span < table_bytes {
                raise make_error(
                  Decode,
                  TruncatedInput,
                  0,
                  cur_path,
                  "variable Vector requires \{table_bytes} offset bytes, got \{span}",
                )
              }
              let offsets : Array[Int32] = []
              for i = 0; i < n; i = i + 1 {
                let off = read_checked_offset(data, i * 4, span, cur_path)
                if i == 0 && off != table_bytes {
                  raise make_error(
                    Decode,
                    InvalidOffset,
                    0,
                    cur_path,
                    "Vector first offset \{off} must equal \{table_bytes}",
                  )
                }
                if i > 0 && off < offsets[i - 1] {
                  raise make_error(
                    Decode,
                    NonMonotonicOffset,
                    i * 4,
                    cur_path,
                    "Vector offset \{off} < previous offset \{offsets[i - 1]}",
                  )
                }
                offsets.push(off)
              }
              let vstart = offsets[idx_i]
              let vend = if idx_i + 1 < n { offsets[idx_i + 1] } else { span }
              let patched = patch_by_segments_inner(
                elem_ty,
                slice_bytes(data, vstart, vend),
                segs,
                step_idx + 1,
                new_val,
                budget,
                next_path,
              )
              let delta = patched.length() - (vend - vstart)
              let new_total64 = span.to_int64() + delta.to_int64()
              if new_total64 > budget.max_bytes.to_int64() ||
                new_total64 > 0x7fffffffL {
                raise make_error(
                  Budget,
                  BudgetExceeded,
                  vstart,
                  next_path,
                  "patched Vector size \{new_total64} exceeds budget max_bytes \{budget.max_bytes}",
                )
              }
              let out : Array[Byte] = []
              for i = 0; i < n; i = i + 1 {
                let updated = offsets[i] + (if i > idx_i { delta } else { 0 })
                write_le_u32(out, updated.reinterpret_as_uint())
              }
              for b = table_bytes; b < vstart; b = b + 1 {
                out.push(data[b])
              }
              append_bytes(out, patched)
              for b = vend; b < span; b = b + 1 {
                out.push(data[b])
              }
              out
            }
          }
        }
        List(elem_ty, limit) =>
          patch_list_element(
            data,
            elem_ty,
            Some(limit),
            idx,
            segs,
            step_idx,
            new_val,
            budget,
            cur_path,
          )
        ProgressiveList(elem_ty) =>
          patch_list_element(
            data,
            elem_ty,
            None,
            idx,
            segs,
            step_idx,
            new_val,
            budget,
            cur_path,
          )
        ByteVector(n) => {
          check_exact_len(span, n, 0, cur_path, "ByteVector")
          if idx >= n.to_uint64() {
            raise make_error(
              Path,
              LengthOutOfBounds,
              0,
              cur_path,
              "ByteVector byte index \{idx} out of range 0..\{n - 1}",
            )
          }
          let idx_i = idx.to_int()
          let next_path = join_path(cur_path, "[\{idx_i}]")
          let patched = patch_by_segments_inner(
            Uint8,
            [data[idx_i]],
            segs,
            step_idx + 1,
            new_val,
            budget,
            next_path,
          )
          splice_byte_range(data, idx_i, idx_i + 1, patched, budget, next_path)
        }
        ByteList(limit) => {
          if span.to_uint64() > limit {
            raise make_error(
              Decode,
              LengthOutOfBounds,
              0,
              cur_path,
              "ByteList length \{span} exceeds limit \{limit}",
            )
          }
          if idx >= span.to_uint64() {
            raise make_error(
              Path,
              LengthOutOfBounds,
              0,
              cur_path,
              "ByteList byte index \{idx} out of range 0..\{span - 1}",
            )
          }
          let idx_i = idx.to_int()
          let next_path = join_path(cur_path, "[\{idx_i}]")
          let patched = patch_by_segments_inner(
            Uint8,
            [data[idx_i]],
            segs,
            step_idx + 1,
            new_val,
            budget,
            next_path,
          )
          splice_byte_range(data, idx_i, idx_i + 1, patched, budget, next_path)
        }
        Bitvector(_) | Bitlist(_) | ProgressiveBitlist => {
          if step_idx + 1 != segs.length() {
            raise make_error(
              Path,
              InvalidPath,
              0,
              cur_path,
              "cannot navigate past bit element in \{cur_ty.to_string()}",
            )
          }
          let bits = match
            decode_inner(cur_ty, data, 0, step_idx, budget, cur_path) {
            VBits(bs) => bs
            _ =>
              raise make_error(
                Decode,
                InternalError,
                0,
                cur_path,
                "internal bitfield decode mismatch",
              )
          }
          if idx >= bits.length().to_uint64() {
            raise make_error(
              Path,
              LengthOutOfBounds,
              0,
              cur_path,
              "bit index \{idx} out of range (length \{bits.length()})",
            )
          }
          let b = match new_val {
            VBool(x) => x
            _ =>
              raise make_error(
                Encode,
                TypeMismatch,
                0,
                join_path(cur_path, "[\{idx}]"),
                "bitfield element patch requires a Bool value",
              )
          }
          bits[idx.to_int()] = b
          encode_inner(cur_ty, VBits(bits), step_idx, budget, cur_path)
        }
        Union(variants) => {
          if span == 0 {
            raise make_error(
              Decode,
              TruncatedInput,
              0,
              cur_path,
              "Union requires at least 1 selector byte",
            )
          }
          let sel = data[0].to_int() & 0xff
          if sel >= variants.length() {
            raise make_error(
              Decode,
              InvalidUnionSelector,
              0,
              cur_path,
              "Union selector \{sel} out of range",
            )
          }
          if idx != sel.to_uint64() {
            raise make_error(
              Path,
              InvalidUnionSelector,
              0,
              cur_path,
              "Union active selector is \{sel}, requested [\{idx}]",
            )
          }
          match variants[sel] {
            None =>
              raise make_error(
                Path,
                InvalidPath,
                0,
                cur_path,
                "Union selector 0 (None) carries no value slice",
              )
            Some(vty) => {
              let next_path = join_path(cur_path, "[\{sel}]")
              let patched = patch_by_segments_inner(
                vty,
                slice_bytes(data, 1, span),
                segs,
                step_idx + 1,
                new_val,
                budget,
                next_path,
              )
              splice_byte_range(data, 1, span, patched, budget, next_path)
            }
          }
        }
        _ =>
          raise make_error(
            Path,
            InvalidPath,
            0,
            cur_path,
            "cannot patch by index into \{cur_ty.to_string()}",
          )
      }
  }
}

///|
fn patch_list_element(
  data : Array[Byte],
  elem_ty : SszType,
  limit_opt : UInt64?,
  idx : UInt64,
  segs : Array[PathSegment],
  step_idx : Int32,
  new_val : SszValue,
  budget : SszBudget,
  cur_path : String,
) -> Array[Byte] raise {
  let span = data.length()
  match elem_ty.fixed_byte_length() {
    Some(el) => {
      if span % el != 0 {
        raise make_error(
          Decode,
          TruncatedInput,
          0,
          cur_path,
          "fixed-element List byte length \{span} is not a multiple of \{el}",
        )
      }
      let count = span / el
      if limit_opt is Some(lim) && count.to_uint64() > lim {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          0,
          cur_path,
          "List element count \{count} exceeds limit \{lim}",
        )
      }
      if count > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          cur_path,
          "List element count \{count} exceeds budget max_list_elements",
        )
      }
      if idx >= count.to_uint64() {
        raise make_error(
          Path,
          LengthOutOfBounds,
          0,
          cur_path,
          "List index \{idx} out of range (length \{count})",
        )
      }
      let idx_i = idx.to_int()
      let start = idx_i * el
      let end = start + el
      let next_path = join_path(cur_path, "[\{idx_i}]")
      let patched = patch_by_segments_inner(
        elem_ty,
        slice_bytes(data, start, end),
        segs,
        step_idx + 1,
        new_val,
        budget,
        next_path,
      )
      splice_byte_range(data, start, end, patched, budget, next_path)
    }
    None => {
      if span == 0 {
        raise make_error(
          Path,
          LengthOutOfBounds,
          0,
          cur_path,
          "cannot index into empty variable-element List",
        )
      }
      if span < 4 {
        raise make_error(
          Decode,
          TruncatedInput,
          0,
          cur_path,
          "variable-element List truncated inside first offset",
        )
      }
      let off0 = read_checked_offset(data, 0, span, cur_path)
      if off0 < 4 || off0 % 4 != 0 {
        raise make_error(
          Decode,
          InvalidOffset,
          0,
          cur_path,
          "variable-element List first offset \{off0} is not a positive multiple of 4",
        )
      }
      let count = off0 / 4
      if limit_opt is Some(lim) && count.to_uint64() > lim {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          0,
          cur_path,
          "List element count \{count} exceeds limit \{lim}",
        )
      }
      if count > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          cur_path,
          "List element count \{count} exceeds budget max_list_elements",
        )
      }
      let offsets : Array[Int32] = [off0]
      for i = 1; i < count; i = i + 1 {
        let off = read_checked_offset(data, i * 4, span, cur_path)
        if off < offsets[i - 1] {
          raise make_error(
            Decode,
            NonMonotonicOffset,
            i * 4,
            cur_path,
            "List offset \{off} < previous offset \{offsets[i - 1]}",
          )
        }
        offsets.push(off)
      }
      if idx >= count.to_uint64() {
        raise make_error(
          Path,
          LengthOutOfBounds,
          0,
          cur_path,
          "List index \{idx} out of range (length \{count})",
        )
      }
      let idx_i = idx.to_int()
      let vstart = offsets[idx_i]
      let vend = if idx_i + 1 < count { offsets[idx_i + 1] } else { span }
      let next_path = join_path(cur_path, "[\{idx_i}]")
      let patched = patch_by_segments_inner(
        elem_ty,
        slice_bytes(data, vstart, vend),
        segs,
        step_idx + 1,
        new_val,
        budget,
        next_path,
      )
      let delta = patched.length() - (vend - vstart)
      let new_total64 = span.to_int64() + delta.to_int64()
      if new_total64 > budget.max_bytes.to_int64() || new_total64 > 0x7fffffffL {
        raise make_error(
          Budget,
          BudgetExceeded,
          vstart,
          next_path,
          "patched List size \{new_total64} exceeds budget max_bytes \{budget.max_bytes}",
        )
      }
      let out : Array[Byte] = []
      for i = 0; i < count; i = i + 1 {
        let updated = offsets[i] + (if i > idx_i { delta } else { 0 })
        write_le_u32(out, updated.reinterpret_as_uint())
      }
      for b = off0; b < vstart; b = b + 1 {
        out.push(data[b])
      }
      append_bytes(out, patched)
      for b = vend; b < span; b = b + 1 {
        out.push(data[b])
      }
      out
    }
  }
}

///|
/// Patch the field/element at `path_str` inside raw SSZ `data` directly via offset-table
/// traversal and delta offset rewriting, without decoding untouched sibling fields or elements.
pub fn ssz_patch_by_path(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
  new_val : SszValue,
) -> Result[Array[Byte], SszError] {
  ssz_patch_by_path_with_budget(
    schema,
    data,
    path_str,
    new_val,
    SszBudget::default(),
  )
}

///|
/// Patch the field/element at `path_str` inside raw SSZ `data` under an explicit `SszBudget`.
pub fn ssz_patch_by_path_with_budget(
  schema : SszType,
  data : Array[Byte],
  path_str : String,
  new_val : SszValue,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    if data.length() > budget.max_bytes {
      raise make_error(
        Budget,
        BudgetExceeded,
        data.length(),
        "",
        "input length \{data.length()} exceeds budget max_bytes \{budget.max_bytes}",
      )
    }
    validate_schema_inner(schema, 0, budget.max_depth, "")
    let segs = parse_ssz_path_inner(path_str)
    Ok(patch_by_segments_inner(schema, data, segs, 0, new_val, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

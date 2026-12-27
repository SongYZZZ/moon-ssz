///|
fn write_le_u16(out : Array[Byte], v : Int32) -> Unit {
  out.push((v & 0xff).to_byte())
  out.push(((v >> 8) & 0xff).to_byte())
}

///|
fn write_le_u32(out : Array[Byte], v : UInt32) -> Unit {
  out.push((v & 0xffU).reinterpret_as_int().to_byte())
  out.push(((v >> 8) & 0xffU).reinterpret_as_int().to_byte())
  out.push(((v >> 16) & 0xffU).reinterpret_as_int().to_byte())
  out.push(((v >> 24) & 0xffU).reinterpret_as_int().to_byte())
}

///|
fn read_le_u16(data : Array[Byte], offset : Int32) -> Int32 {
  (data[offset].to_int() & 0xff) | ((data[offset + 1].to_int() & 0xff) << 8)
}

///|
fn read_le_u32(data : Array[Byte], offset : Int32) -> UInt32 {
  let b0 = (data[offset].to_int() & 0xff).reinterpret_as_uint()
  let b1 = (data[offset + 1].to_int() & 0xff).reinterpret_as_uint()
  let b2 = (data[offset + 2].to_int() & 0xff).reinterpret_as_uint()
  let b3 = (data[offset + 3].to_int() & 0xff).reinterpret_as_uint()
  b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

///|
fn append_bytes(dst : Array[Byte], src : Array[Byte]) -> Unit {
  for b in src {
    dst.push(b)
  }
}

///|
fn encode_inner(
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
      "encode nesting depth exceeded \{budget.max_depth}",
    )
  }
  let out : Array[Byte] = match (ty, val) {
    (Bool, VBool(b)) => [if b { b'\x01' } else { b'\x00' }]
    (Uint8, VUint8(n)) => {
      if n < 0 || n > 255 {
        raise make_error(
          Encode,
          InvalidInteger,
          0,
          path,
          "uint8 out of range: \{n}",
        )
      }
      [n.to_byte()]
    }
    (Uint16, VUint16(n)) => {
      if n < 0 || n > 65535 {
        raise make_error(
          Encode,
          InvalidInteger,
          0,
          path,
          "uint16 out of range: \{n}",
        )
      }
      let buf : Array[Byte] = []
      write_le_u16(buf, n)
      buf
    }
    (Uint32, VUint32(n)) => {
      let buf : Array[Byte] = []
      write_le_u32(buf, n)
      buf
    }
    (Uint64, VUint64(n)) => {
      let buf : Array[Byte] = []
      write_le_u64(buf, n)
      buf
    }
    (Uint128, VUint128(n)) => n.to_le_bytes()
    (Uint256, VUint256(n)) => n.to_le_bytes()
    (ByteVector(n), VBytes(bs)) => {
      if bs.length() != n {
        raise make_error(
          Encode,
          LengthOutOfBounds,
          0,
          path,
          "ByteVector[\{n}] expected \{n} bytes, got \{bs.length()}",
        )
      }
      clone_bytes(bs)
    }
    (ByteList(limit), VBytes(bs)) => {
      if bs.length().to_uint64() > limit {
        raise make_error(
          Encode,
          LengthOutOfBounds,
          0,
          path,
          "ByteList length \{bs.length()} exceeds limit \{limit}",
        )
      }
      clone_bytes(bs)
    }
    (Bitvector(n), VBits(bits)) => {
      if bits.length() != n {
        raise make_error(
          Encode,
          LengthOutOfBounds,
          0,
          path,
          "Bitvector[\{n}] expected \{n} bits, got \{bits.length()}",
        )
      }
      let byte_len = (n + 7) / 8
      let buf = zero_bytes(byte_len)
      for i = 0; i < n; i = i + 1 {
        if bits[i] {
          let bi = i / 8
          let bit = 1 << (i % 8)
          buf[bi] = ((buf[bi].to_int() & 0xff) | bit).to_byte()
        }
      }
      buf
    }
    (Bitlist(limit), VBits(bits)) => {
      let n = bits.length()
      if n.to_uint64() > limit {
        raise make_error(
          Encode,
          LengthOutOfBounds,
          0,
          path,
          "Bitlist length \{n} exceeds limit \{limit}",
        )
      }
      let byte_len = n / 8 + 1
      let buf = zero_bytes(byte_len)
      for i = 0; i < n; i = i + 1 {
        if bits[i] {
          let bi = i / 8
          let bit = 1 << (i % 8)
          buf[bi] = ((buf[bi].to_int() & 0xff) | bit).to_byte()
        }
      }
      // Set sentinel bit at bit position `n`.
      let sentinel_bi = n / 8
      let sentinel_bit = 1 << (n % 8)
      buf[sentinel_bi] = ((buf[sentinel_bi].to_int() & 0xff) | sentinel_bit).to_byte()
      buf
    }
    (Vector(elem_ty, n), VSeq(items)) => {
      if items.length() != n {
        raise make_error(
          Encode,
          LengthOutOfBounds,
          0,
          path,
          "Vector expected \{n} elements, got \{items.length()}",
        )
      }
      encode_sequence(elem_ty, items, depth, budget, path)
    }
    (List(elem_ty, limit), VSeq(items)) => {
      if items.length().to_uint64() > limit {
        raise make_error(
          Encode,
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
      encode_sequence(elem_ty, items, depth, budget, path)
    }
    (Container(name, fields), VContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Encode,
          TypeMismatch,
          0,
          path,
          "Container '\{name}' expected \{fields.length()} fields, got \{entries.length()}",
        )
      }
      let fixed_part_len = container_fixed_part_length(fields)
      let fixed_buf : Array[Byte] = []
      let var_buf : Array[Byte] = []
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eval) = entries[i]
        if ename != f.name {
          raise make_error(
            Encode,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "Container '\{name}' field \{i} expected '\{f.name}', got '\{ename}'",
          )
        }
        let fpath = join_path(path, f.name)
        let encoded = encode_inner(f.field_type, eval, depth + 1, budget, fpath)
        if f.field_type.is_variable_size() {
          let offset = fixed_part_len + var_buf.length()
          write_le_u32(fixed_buf, offset.reinterpret_as_uint())
          append_bytes(var_buf, encoded)
        } else {
          append_bytes(fixed_buf, encoded)
        }
      }
      append_bytes(fixed_buf, var_buf)
      fixed_buf
    }
    (Union(variants), VUnion(sel, inner_opt)) => {
      if sel < 0 || sel >= variants.length() {
        raise make_error(
          Encode,
          InvalidUnionSelector,
          0,
          path,
          "Union selector \{sel} out of range",
        )
      }
      let buf : Array[Byte] = [sel.to_byte()]
      match (variants[sel], inner_opt) {
        (None, None) => buf
        (None, Some(_)) =>
          raise make_error(
            Encode,
            TypeMismatch,
            0,
            path,
            "Union None variant cannot carry a value",
          )
        (Some(_), None) =>
          raise make_error(
            Encode,
            TypeMismatch,
            0,
            path,
            "Union selector \{sel} requires a value",
          )
        (Some(vty), Some(vval)) => {
          let encoded = encode_inner(
            vty,
            vval,
            depth + 1,
            budget,
            join_path(path, "union[\{sel}]"),
          )
          append_bytes(buf, encoded)
          buf
        }
      }
    }
    (StableContainer(name, fields, max_fields), VStableContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Encode,
          TypeMismatch,
          0,
          path,
          "StableContainer '\{name}' expected \{fields.length()} fields, got \{entries.length()}",
        )
      }
      let active_bits : Array[Bool] = []
      let active_fields : Array[SszField] = []
      let active_entries : Array[(String, SszValue)] = []
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eopt) = entries[i]
        if ename != f.name {
          raise make_error(
            Encode,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "StableContainer '\{name}' expected field '\{f.name}', got '\{ename}'",
          )
        }
        match eopt {
          None => active_bits.push(false)
          Some(v) => {
            active_bits.push(true)
            active_fields.push(f)
            active_entries.push((f.name, v))
          }
        }
      }
      while active_bits.length() < max_fields {
        active_bits.push(false)
      }
      let buf = encode_inner(
        Bitvector(max_fields),
        VBits(active_bits),
        depth + 1,
        budget,
        join_path(path, "__active_fields__"),
      )
      if active_fields.length() > 0 {
        let sub = encode_inner(
          Container(name, active_fields),
          VContainer(active_entries),
          depth + 1,
          budget,
          path,
        )
        append_bytes(buf, sub)
      }
      buf
    }
    (ProgressiveList(elem_ty), VSeq(items)) => {
      if items.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveList length \{items.length()} exceeds budget max_list_elements",
        )
      }
      encode_sequence(elem_ty, items, depth, budget, path)
    }
    (ProgressiveBitlist, VBits(bits)) => {
      if bits.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveBitlist length \{bits.length()} exceeds budget max_list_elements",
        )
      }
      encode_inner(
        Bitlist(0xffffffffffffffffUL),
        VBits(bits),
        depth,
        budget,
        path,
      )
    }
    _ =>
      raise make_error(
        Encode,
        TypeMismatch,
        0,
        path,
        "value does not match schema \{ty.to_string()}",
      )
  }
  if out.length() > budget.max_bytes {
    raise make_error(
      Budget,
      BudgetExceeded,
      out.length(),
      path,
      "encoded output \{out.length()} exceeds budget max_bytes \{budget.max_bytes}",
    )
  }
  out
}

///|
fn encode_sequence(
  elem_ty : SszType,
  items : Array[SszValue],
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> Array[Byte] raise {
  if items.length() == 0 {
    return []
  }
  if elem_ty.is_variable_size() {
    let fixed_len = items.length() * 4
    let fixed_buf : Array[Byte] = []
    let var_buf : Array[Byte] = []
    for i = 0; i < items.length(); i = i + 1 {
      let offset = fixed_len + var_buf.length()
      write_le_u32(fixed_buf, offset.reinterpret_as_uint())
      let enc = encode_inner(
        elem_ty,
        items[i],
        depth + 1,
        budget,
        join_path(path, "[\{i}]"),
      )
      append_bytes(var_buf, enc)
      if fixed_len + var_buf.length() > budget.max_bytes {
        raise make_error(
          Budget,
          BudgetExceeded,
          fixed_len + var_buf.length(),
          path,
          "encoded sequence exceeds budget max_bytes",
        )
      }
    }
    append_bytes(fixed_buf, var_buf)
    fixed_buf
  } else {
    let buf : Array[Byte] = []
    for i = 0; i < items.length(); i = i + 1 {
      let enc = encode_inner(
        elem_ty,
        items[i],
        depth + 1,
        budget,
        join_path(path, "[\{i}]"),
      )
      append_bytes(buf, enc)
      if buf.length() > budget.max_bytes {
        raise make_error(
          Budget,
          BudgetExceeded,
          buf.length(),
          path,
          "encoded sequence exceeds budget max_bytes",
        )
      }
    }
    buf
  }
}

///|
/// Encode an `SszValue` to canonical SSZ bytes using default budget.
pub fn ssz_encode(
  ty : SszType,
  val : SszValue,
) -> Result[Array[Byte], SszError] {
  ssz_encode_with_budget(ty, val, SszBudget::default())
}

///|
/// Encode an `SszValue` to canonical SSZ bytes under an explicit `SszBudget`.
pub fn ssz_encode_with_budget(
  ty : SszType,
  val : SszValue,
  budget : SszBudget,
) -> Result[Array[Byte], SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    Ok(encode_inner(ty, val, 0, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn checked_offset_to_int(
  raw : UInt32,
  max_len : Int32,
  err_pos : Int32,
  path : String,
) -> Int32 raise {
  let u64 = raw.to_uint64()
  if u64 > max_len.to_uint64() {
    raise make_error(
      Decode,
      InvalidOffset,
      err_pos,
      path,
      "SSZ offset \{u64} exceeds buffer length \{max_len}",
    )
  }
  u64.to_int()
}

///|
fn decode_inner(
  ty : SszType,
  data : Array[Byte],
  base_offset : Int32,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> SszValue raise {
  if depth > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      base_offset,
      path,
      "decode nesting depth exceeded \{budget.max_depth}",
    )
  }
  let len = data.length()
  match ty {
    Bool => {
      if len < 1 {
        raise make_error(
          Decode,
          TruncatedInput,
          base_offset,
          path,
          "expected 1 byte for boolean, got 0",
        )
      }
      if len > 1 {
        raise make_error(
          Decode,
          TrailingBytes,
          base_offset + 1,
          path,
          "boolean must be exactly 1 byte, got \{len}",
        )
      }
      let b = data[0].to_int() & 0xff
      if b == 0 {
        VBool(false)
      } else if b == 1 {
        VBool(true)
      } else {
        raise make_error(
          Decode,
          InvalidBool,
          base_offset,
          path,
          "invalid boolean byte 0x\{bytes_to_hex_raw([data[0]])} (must be 0x00 or 0x01)",
        )
      }
    }
    Uint8 => {
      check_exact_len(len, 1, base_offset, path, "uint8")
      VUint8(data[0].to_int() & 0xff)
    }
    Uint16 => {
      check_exact_len(len, 2, base_offset, path, "uint16")
      VUint16(read_le_u16(data, 0))
    }
    Uint32 => {
      check_exact_len(len, 4, base_offset, path, "uint32")
      VUint32(read_le_u32(data, 0))
    }
    Uint64 => {
      check_exact_len(len, 8, base_offset, path, "uint64")
      VUint64(read_le_u64(data, 0))
    }
    Uint128 => {
      check_exact_len(len, 16, base_offset, path, "uint128")
      VUint128({ lo: read_le_u64(data, 0), hi: read_le_u64(data, 8), })
    }
    Uint256 => {
      check_exact_len(len, 32, base_offset, path, "uint256")
      VUint256({
        w0: read_le_u64(data, 0),
        w1: read_le_u64(data, 8),
        w2: read_le_u64(data, 16),
        w3: read_le_u64(data, 24),
      })
    }
    ByteVector(n) => {
      check_exact_len(len, n, base_offset, path, "ByteVector[\{n}]")
      VBytes(clone_bytes(data))
    }
    ByteList(limit) => {
      if len.to_uint64() > limit {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          base_offset,
          path,
          "ByteList length \{len} exceeds limit \{limit}",
        )
      }
      if len > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          base_offset,
          path,
          "ByteList length \{len} exceeds budget max_list_elements",
        )
      }
      VBytes(clone_bytes(data))
    }
    Bitvector(n) => {
      let expected_bytes = (n + 7) / 8
      check_exact_len(len, expected_bytes, base_offset, path, "Bitvector[\{n}]")
      let rem = n % 8
      if rem != 0 {
        let last = data[expected_bytes - 1].to_int() & 0xff
        let unused = last >> rem
        if unused != 0 {
          raise make_error(
            Decode,
            UnusedBitsSet,
            base_offset + expected_bytes - 1,
            path,
            "Bitvector[\{n}] has non-zero unused padding bits",
          )
        }
      }
      let bits : Array[Bool] = []
      for i = 0; i < n; i = i + 1 {
        let b = data[i / 8].to_int() & 0xff
        bits.push(((b >> (i % 8)) & 1) == 1)
      }
      VBits(bits)
    }
    Bitlist(limit) => {
      if len == 0 {
        raise make_error(
          Decode,
          MissingSentinelBit,
          base_offset,
          path,
          "Bitlist cannot be 0 bytes (missing sentinel bit)",
        )
      }
      let last = data[len - 1].to_int() & 0xff
      if last == 0 {
        raise make_error(
          Decode,
          MissingSentinelBit,
          base_offset + len - 1,
          path,
          "Bitlist trailing zero byte (missing sentinel bit)",
        )
      }
      let mut msb = 7
      while msb > 0 && ((last >> msb) & 1) == 0 {
        msb = msb - 1
      }
      let bit_len = (len - 1) * 8 + msb
      if bit_len.to_uint64() > limit {
        raise make_error(
          Decode,
          LengthOutOfBounds,
          base_offset,
          path,
          "Bitlist bit length \{bit_len} exceeds limit \{limit}",
        )
      }
      if bit_len > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          base_offset,
          path,
          "Bitlist bit length \{bit_len} exceeds budget max_list_elements",
        )
      }
      let bits : Array[Bool] = []
      for i = 0; i < bit_len; i = i + 1 {
        let b = data[i / 8].to_int() & 0xff
        bits.push(((b >> (i % 8)) & 1) == 1)
      }
      VBits(bits)
    }
    Vector(elem_ty, n) => {
      if n > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          base_offset,
          path,
          "Vector length \{n} exceeds budget max_list_elements",
        )
      }
      match elem_ty.fixed_byte_length() {
        Some(elem_len) => {
          let expected = elem_len * n
          check_exact_len(len, expected, base_offset, path, "Vector")
          let items : Array[SszValue] = []
          for i = 0; i < n; i = i + 1 {
            let start = i * elem_len
            let slice = slice_bytes(data, start, start + elem_len)
            items.push(
              decode_inner(
                elem_ty,
                slice,
                base_offset + start,
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(items)
        }
        None => {
          let offset_table_len = n * 4
          if len < offset_table_len {
            raise make_error(
              Decode,
              TruncatedInput,
              base_offset,
              path,
              "variable Vector expected at least \{offset_table_len} offset bytes, got \{len}",
            )
          }
          let offsets : Array[Int32] = []
          for i = 0; i < n; i = i + 1 {
            let raw = read_le_u32(data, i * 4)
            let off = checked_offset_to_int(
              raw,
              len,
              base_offset + i * 4,
              join_path(path, "[\{i}]"),
            )
            if i == 0 && off != offset_table_len {
              raise make_error(
                Decode,
                InvalidOffset,
                base_offset,
                path,
                "variable Vector first offset must equal \{offset_table_len}, got \{off}",
              )
            }
            if i > 0 && off < offsets[i - 1] {
              raise make_error(
                Decode,
                NonMonotonicOffset,
                base_offset + i * 4,
                join_path(path, "[\{i}]"),
                "variable Vector offset \{off} < previous offset \{offsets[i - 1]}",
              )
            }
            offsets.push(off)
          }
          let items : Array[SszValue] = []
          for i = 0; i < n; i = i + 1 {
            let start = offsets[i]
            let end = if i + 1 < n { offsets[i + 1] } else { len }
            let slice = slice_bytes(data, start, end)
            items.push(
              decode_inner(
                elem_ty,
                slice,
                base_offset + start,
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(items)
        }
      }
    }
    List(elem_ty, limit) => {
      if len == 0 {
        return VSeq([])
      }
      match elem_ty.fixed_byte_length() {
        Some(elem_len) => {
          if len % elem_len != 0 {
            raise make_error(
              Decode,
              TrailingBytes,
              base_offset + len - len % elem_len,
              path,
              "fixed-element List byte length \{len} is not a multiple of element size \{elem_len}",
            )
          }
          let count = len / elem_len
          if count.to_uint64() > limit {
            raise make_error(
              Decode,
              LengthOutOfBounds,
              base_offset,
              path,
              "List element count \{count} exceeds limit \{limit}",
            )
          }
          if count > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              base_offset,
              path,
              "List element count \{count} exceeds budget max_list_elements",
            )
          }
          let items : Array[SszValue] = []
          for i = 0; i < count; i = i + 1 {
            let start = i * elem_len
            let slice = slice_bytes(data, start, start + elem_len)
            items.push(
              decode_inner(
                elem_ty,
                slice,
                base_offset + start,
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(items)
        }
        None => {
          if len < 4 {
            raise make_error(
              Decode,
              TruncatedInput,
              base_offset,
              path,
              "non-empty variable List must have at least 4 bytes, got \{len}",
            )
          }
          let first_off = checked_offset_to_int(
            read_le_u32(data, 0),
            len,
            base_offset,
            path,
          )
          if first_off < 4 || first_off % 4 != 0 {
            raise make_error(
              Decode,
              InvalidOffset,
              base_offset,
              path,
              "variable List first offset \{first_off} must be >= 4 and a multiple of 4",
            )
          }
          let count = first_off / 4
          if count.to_uint64() > limit {
            raise make_error(
              Decode,
              LengthOutOfBounds,
              base_offset,
              path,
              "variable List count \{count} exceeds limit \{limit}",
            )
          }
          if count > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              base_offset,
              path,
              "variable List count \{count} exceeds budget max_list_elements",
            )
          }
          let offsets : Array[Int32] = [first_off]
          for i = 1; i < count; i = i + 1 {
            let off = checked_offset_to_int(
              read_le_u32(data, i * 4),
              len,
              base_offset + i * 4,
              join_path(path, "[\{i}]"),
            )
            if off < offsets[i - 1] {
              raise make_error(
                Decode,
                NonMonotonicOffset,
                base_offset + i * 4,
                join_path(path, "[\{i}]"),
                "variable List offset \{off} < previous offset \{offsets[i - 1]}",
              )
            }
            offsets.push(off)
          }
          let items : Array[SszValue] = []
          for i = 0; i < count; i = i + 1 {
            let start = offsets[i]
            let end = if i + 1 < count { offsets[i + 1] } else { len }
            let slice = slice_bytes(data, start, end)
            items.push(
              decode_inner(
                elem_ty,
                slice,
                base_offset + start,
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(items)
        }
      }
    }
    Container(name, fields) => {
      let fixed_part_len = container_fixed_part_length(fields)
      if len < fixed_part_len {
        raise make_error(
          Decode,
          TruncatedInput,
          base_offset,
          path,
          "Container '\{name}' expected at least \{fixed_part_len} fixed bytes, got \{len}",
        )
      }
      // Track decoded fixed fields and variable field offsets in order.
      let decoded_opt : Array[SszValue?] = []
      for _i = 0; _i < fields.length(); _i = _i + 1 {
        decoded_opt.push(None)
      }
      let var_indices : Array[Int32] = []
      let var_offsets : Array[Int32] = []
      let mut cursor = 0
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let fpath = join_path(path, f.name)
        match f.field_type.fixed_byte_length() {
          Some(fl) => {
            let slice = slice_bytes(data, cursor, cursor + fl)
            decoded_opt[i] = Some(
              decode_inner(
                f.field_type,
                slice,
                base_offset + cursor,
                depth + 1,
                budget,
                fpath,
              ),
            )
            cursor = cursor + fl
          }
          None => {
            let off = checked_offset_to_int(
              read_le_u32(data, cursor),
              len,
              base_offset + cursor,
              fpath,
            )
            if var_offsets.length() == 0 {
              if off != fixed_part_len {
                raise make_error(
                  Decode,
                  InvalidOffset,
                  base_offset + cursor,
                  fpath,
                  "Container '\{name}' first variable offset must equal \{fixed_part_len}, got \{off}",
                )
              }
            } else {
              let prev = var_offsets[var_offsets.length() - 1]
              if off < prev {
                raise make_error(
                  Decode,
                  NonMonotonicOffset,
                  base_offset + cursor,
                  fpath,
                  "Container '\{name}' variable offset \{off} < previous \{prev}",
                )
              }
            }
            var_indices.push(i)
            var_offsets.push(off)
            cursor = cursor + 4
          }
        }
      }
      if var_indices.length() == 0 {
        if len != fixed_part_len {
          raise make_error(
            Decode,
            TrailingBytes,
            base_offset + fixed_part_len,
            path,
            "fixed Container '\{name}' has \{len - fixed_part_len} trailing bytes",
          )
        }
      } else {
        for k = 0; k < var_indices.length(); k = k + 1 {
          let fidx = var_indices[k]
          let f = fields[fidx]
          let start = var_offsets[k]
          let end = if k + 1 < var_offsets.length() {
            var_offsets[k + 1]
          } else {
            len
          }
          let slice = slice_bytes(data, start, end)
          decoded_opt[fidx] = Some(
            decode_inner(
              f.field_type,
              slice,
              base_offset + start,
              depth + 1,
              budget,
              join_path(path, f.name),
            ),
          )
        }
      }
      let entries : Array[(String, SszValue)] = []
      for i = 0; i < fields.length(); i = i + 1 {
        match decoded_opt[i] {
          Some(v) => entries.push((fields[i].name, v))
          None =>
            raise make_error(
              Decode,
              InternalError,
              base_offset,
              path,
              "internal error: container field not populated",
            )
        }
      }
      VContainer(entries)
    }
    Union(variants) => {
      if len == 0 {
        raise make_error(
          Decode,
          TruncatedInput,
          base_offset,
          path,
          "Union requires at least 1 selector byte",
        )
      }
      let sel = data[0].to_int() & 0xff
      if sel >= variants.length() {
        raise make_error(
          Decode,
          InvalidUnionSelector,
          base_offset,
          path,
          "Union selector \{sel} out of range 0..\{variants.length() - 1}",
        )
      }
      match variants[sel] {
        None => {
          if len != 1 {
            raise make_error(
              Decode,
              TrailingBytes,
              base_offset + 1,
              path,
              "Union None variant must be 1 byte, got \{len}",
            )
          }
          VUnion(sel, None)
        }
        Some(vty) => {
          let body = slice_bytes(data, 1, len)
          let vval = decode_inner(
            vty,
            body,
            base_offset + 1,
            depth + 1,
            budget,
            join_path(path, "union[\{sel}]"),
          )
          VUnion(sel, Some(vval))
        }
      }
    }
    StableContainer(name, fields, max_fields) => {
      let bv_len = (max_fields + 7) / 8
      if len < bv_len {
        raise make_error(
          Decode,
          TruncatedInput,
          base_offset,
          path,
          "StableContainer '\{name}' requires at least \{bv_len} active_fields bytes, got \{len}",
        )
      }
      let bv_slice = slice_bytes(data, 0, bv_len)
      let active_bits = match
        decode_inner(
          Bitvector(max_fields),
          bv_slice,
          base_offset,
          depth + 1,
          budget,
          join_path(path, "__active_fields__"),
        ) {
        VBits(bs) => bs
        _ =>
          raise make_error(
            Decode,
            InternalError,
            base_offset,
            path,
            "unexpected non-bitvector for active_fields",
          )
      }
      for i = fields.length(); i < max_fields; i = i + 1 {
        if active_bits[i] {
          raise make_error(
            Decode,
            InvalidActiveFields,
            base_offset + i / 8,
            join_path(path, "__active_fields__"),
            "StableContainer '\{name}' active bit \{i} set beyond declared field count \{fields.length()}",
          )
        }
      }
      let active_fields : Array[SszField] = []
      for i = 0; i < fields.length(); i = i + 1 {
        if active_bits[i] {
          active_fields.push(fields[i])
        }
      }
      let rest = slice_bytes(data, bv_len, len)
      if active_fields.length() == 0 {
        if rest.length() != 0 {
          raise make_error(
            Decode,
            TrailingBytes,
            base_offset + bv_len,
            path,
            "StableContainer '\{name}' with no active fields has \{rest.length()} trailing bytes",
          )
        }
        let entries : Array[(String, SszValue?)] = []
        for f in fields {
          entries.push((f.name, None))
        }
        VStableContainer(entries)
      } else {
        let sub_val = decode_inner(
          Container(name, active_fields),
          rest,
          base_offset + bv_len,
          depth + 1,
          budget,
          path,
        )
        let sub_entries = match sub_val {
          VContainer(es) => es
          _ =>
            raise make_error(
              Decode,
              InternalError,
              base_offset + bv_len,
              path,
              "unexpected non-container decoded for StableContainer payload",
            )
        }
        let entries : Array[(String, SszValue?)] = []
        let mut active_cursor = 0
        for i = 0; i < fields.length(); i = i + 1 {
          if active_bits[i] {
            let (_, v) = sub_entries[active_cursor]
            entries.push((fields[i].name, Some(v)))
            active_cursor = active_cursor + 1
          } else {
            entries.push((fields[i].name, None))
          }
        }
        VStableContainer(entries)
      }
    }
    ProgressiveList(elem_ty) =>
      decode_inner(
        List(elem_ty, 0xffffffffffffffffUL),
        data,
        base_offset,
        depth,
        budget,
        path,
      )
    ProgressiveBitlist => {
      let v = decode_inner(
        Bitlist(0xffffffffffffffffUL),
        data,
        base_offset,
        depth,
        budget,
        path,
      )
      match v {
        VBits(bits) =>
          if bits.length() > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              base_offset,
              path,
              "ProgressiveBitlist length \{bits.length()} exceeds budget max_list_elements",
            )
          }
        _ => ()
      }
      v
    }
  }
}

///|
fn check_exact_len(
  actual : Int32,
  expected : Int32,
  base_offset : Int32,
  path : String,
  label : String,
) -> Unit raise {
  if actual < expected {
    raise make_error(
      Decode,
      TruncatedInput,
      base_offset,
      path,
      "\{label} expected \{expected} bytes, got \{actual}",
    )
  }
  if actual > expected {
    raise make_error(
      Decode,
      TrailingBytes,
      base_offset + expected,
      path,
      "\{label} expected \{expected} bytes, got \{actual} (\{actual - expected} trailing bytes)",
    )
  }
}

///|
/// Decode canonical SSZ bytes into `SszValue` using default resource budget.
pub fn ssz_decode(
  ty : SszType,
  data : Array[Byte],
) -> Result[SszValue, SszError] {
  ssz_decode_with_budget(ty, data, SszBudget::default())
}

///|
/// Decode canonical SSZ bytes into `SszValue` under an explicit `SszBudget`.
pub fn ssz_decode_with_budget(
  ty : SszType,
  data : Array[Byte],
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
    validate_schema_inner(ty, 0, budget.max_depth, "")
    Ok(decode_inner(ty, data, 0, 0, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

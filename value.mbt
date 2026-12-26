///|
/// Runtime SSZ value representation paired with an `SszType` schema.
pub(all) enum SszValue {
  VBool(Bool)
  VUint8(Int32)
  VUint16(Int32)
  VUint32(UInt32)
  VUint64(UInt64)
  VUint128(UInt128)
  VUint256(UInt256)
  VBytes(Array[Byte])
  VBits(Array[Bool])
  VSeq(Array[SszValue])
  VContainer(Array[(String, SszValue)])
  VUnion(Int32, SszValue?)
  VStableContainer(Array[(String, SszValue?)])
}

///|
pub fn val_bool(v : Bool) -> SszValue {
  VBool(v)
}

///|
pub fn val_uint8(v : Int32) -> SszValue {
  VUint8(v)
}

///|
pub fn val_uint16(v : Int32) -> SszValue {
  VUint16(v)
}

///|
pub fn val_uint32(v : UInt32) -> SszValue {
  VUint32(v)
}

///|
pub fn val_uint64(v : UInt64) -> SszValue {
  VUint64(v)
}

///|
pub fn val_uint128(v : UInt128) -> SszValue {
  VUint128(v)
}

///|
pub fn val_uint256(v : UInt256) -> SszValue {
  VUint256(v)
}

///|
pub fn val_bytes(v : Array[Byte]) -> SszValue {
  VBytes(v)
}

///|
pub fn val_bits(v : Array[Bool]) -> SszValue {
  VBits(v)
}

///|
pub fn val_seq(v : Array[SszValue]) -> SszValue {
  VSeq(v)
}

///|
pub fn val_container(fields : Array[(String, SszValue)]) -> SszValue {
  VContainer(fields)
}

///|
pub fn val_union(selector : Int32, value : SszValue?) -> SszValue {
  VUnion(selector, value)
}

///|
/// Construct a value for an EIP-7495 `StableContainer` (each field is active `Some(v)` or inactive `None`).
pub fn val_stable_container(fields : Array[(String, SszValue?)]) -> SszValue {
  VStableContainer(fields)
}

///|
/// Deep structural equality between two `SszValue` instances.
pub fn SszValue::equal(self : SszValue, other : SszValue) -> Bool {
  match (self, other) {
    (VBool(a), VBool(b)) => a == b
    (VUint8(a), VUint8(b)) => a == b
    (VUint16(a), VUint16(b)) => a == b
    (VUint32(a), VUint32(b)) => a == b
    (VUint64(a), VUint64(b)) => a == b
    (VUint128(a), VUint128(b)) => a.equal(b)
    (VUint256(a), VUint256(b)) => a.equal(b)
    (VBytes(a), VBytes(b)) => bytes_equal(a, b)
    (VBits(a), VBits(b)) => {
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
    (VSeq(a), VSeq(b)) => {
      if a.length() != b.length() {
        return false
      }
      for i = 0; i < a.length(); i = i + 1 {
        if !a[i].equal(b[i]) {
          return false
        }
      }
      true
    }
    (VContainer(a), VContainer(b)) => {
      if a.length() != b.length() {
        return false
      }
      for i = 0; i < a.length(); i = i + 1 {
        let (na, va) = a[i]
        let (nb, vb) = b[i]
        if na != nb || !va.equal(vb) {
          return false
        }
      }
      true
    }
    (VUnion(sa, va), VUnion(sb, vb)) => {
      if sa != sb {
        return false
      }
      match (va, vb) {
        (None, None) => true
        (Some(xa), Some(xb)) => xa.equal(xb)
        _ => false
      }
    }
    (VStableContainer(a), VStableContainer(b)) => {
      if a.length() != b.length() {
        return false
      }
      for i = 0; i < a.length(); i = i + 1 {
        let (na, va) = a[i]
        let (nb, vb) = b[i]
        if na != nb {
          return false
        }
        match (va, vb) {
          (None, None) => ()
          (Some(xa), Some(xb)) => if !xa.equal(xb) { return false }
          _ => return false
        }
      }
      true
    }
    _ => false
  }
}

///|
/// Look up a field by name inside a `VContainer`.
pub fn SszValue::get_field(self : SszValue, field_name : String) -> SszValue? {
  match self {
    VContainer(entries) => {
      for pair in entries {
        let (k, v) = pair
        if k == field_name {
          return Some(v)
        }
      }
      None
    }
    _ => None
  }
}

///|
fn validate_value_inner(
  ty : SszType,
  val : SszValue,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> Unit raise {
  if depth > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "value nesting depth exceeded \{budget.max_depth}",
    )
  }
  match (ty, val) {
    (Bool, VBool(_)) => ()
    (Uint8, VUint8(n)) =>
      if n < 0 || n > 255 {
        raise make_error(
          Input,
          InvalidInteger,
          0,
          path,
          "uint8 out of range 0..255: \{n}",
        )
      }
    (Uint16, VUint16(n)) =>
      if n < 0 || n > 65535 {
        raise make_error(
          Input,
          InvalidInteger,
          0,
          path,
          "uint16 out of range 0..65535: \{n}",
        )
      }
    (Uint32, VUint32(_)) => ()
    (Uint64, VUint64(_)) => ()
    (Uint128, VUint128(_)) => ()
    (Uint256, VUint256(_)) => ()
    (ByteVector(n), VBytes(bs)) =>
      if bs.length() != n {
        raise make_error(
          Input,
          LengthOutOfBounds,
          0,
          path,
          "ByteVector[\{n}] expected \{n} bytes, got \{bs.length()}",
        )
      }
    (ByteList(limit), VBytes(bs)) =>
      if bs.length().to_uint64() > limit {
        raise make_error(
          Input,
          LengthOutOfBounds,
          0,
          path,
          "ByteList[\{limit}] length \{bs.length()} exceeds limit",
        )
      }
    (Bitvector(n), VBits(bits)) =>
      if bits.length() != n {
        raise make_error(
          Input,
          LengthOutOfBounds,
          0,
          path,
          "Bitvector[\{n}] expected \{n} bits, got \{bits.length()}",
        )
      }
    (Bitlist(limit), VBits(bits)) =>
      if bits.length().to_uint64() > limit {
        raise make_error(
          Input,
          LengthOutOfBounds,
          0,
          path,
          "Bitlist[\{limit}] length \{bits.length()} exceeds limit",
        )
      }
    (Vector(elem_ty, n), VSeq(items)) => {
      if items.length() != n {
        raise make_error(
          Input,
          LengthOutOfBounds,
          0,
          path,
          "Vector expected \{n} elements, got \{items.length()}",
        )
      }
      for i = 0; i < items.length(); i = i + 1 {
        validate_value_inner(
          elem_ty,
          items[i],
          depth + 1,
          budget,
          join_path(path, "[\{i}]"),
        )
      }
    }
    (List(elem_ty, limit), VSeq(items)) => {
      if items.length().to_uint64() > limit {
        raise make_error(
          Input,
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
          "List length \{items.length()} exceeds budget max_list_elements \{budget.max_list_elements}",
        )
      }
      for i = 0; i < items.length(); i = i + 1 {
        validate_value_inner(
          elem_ty,
          items[i],
          depth + 1,
          budget,
          join_path(path, "[\{i}]"),
        )
      }
    }
    (Container(name, fields), VContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Input,
          TypeMismatch,
          0,
          path,
          "Container '\{name}' expected \{fields.length()} fields, got \{entries.length()}",
        )
      }
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eval) = entries[i]
        if ename != f.name {
          raise make_error(
            Input,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "Container '\{name}' field \{i} expected '\{f.name}', got '\{ename}'",
          )
        }
        validate_value_inner(
          f.field_type,
          eval,
          depth + 1,
          budget,
          join_path(path, f.name),
        )
      }
    }
    (Union(variants), VUnion(sel, inner_opt)) => {
      if sel < 0 || sel >= variants.length() {
        raise make_error(
          Input,
          InvalidUnionSelector,
          0,
          path,
          "Union selector \{sel} out of range 0..\{variants.length() - 1}",
        )
      }
      match (variants[sel], inner_opt) {
        (None, None) => ()
        (None, Some(_)) =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "Union selector 0 is None and cannot carry a value",
          )
        (Some(_), None) =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "Union selector \{sel} requires a value",
          )
        (Some(vty), Some(vval)) =>
          validate_value_inner(
            vty,
            vval,
            depth + 1,
            budget,
            join_path(path, "union[\{sel}]"),
          )
      }
    }
    (StableContainer(name, fields, _), VStableContainer(entries)) => {
      if entries.length() != fields.length() {
        raise make_error(
          Input,
          TypeMismatch,
          0,
          path,
          "StableContainer '\{name}' expected \{fields.length()} fields, got \{entries.length()}",
        )
      }
      for i = 0; i < fields.length(); i = i + 1 {
        let f = fields[i]
        let (ename, eopt) = entries[i]
        if ename != f.name {
          raise make_error(
            Input,
            TypeMismatch,
            0,
            join_path(path, f.name),
            "StableContainer '\{name}' field \{i} expected '\{f.name}', got '\{ename}'",
          )
        }
        match eopt {
          None => ()
          Some(eval) =>
            validate_value_inner(
              f.field_type,
              eval,
              depth + 1,
              budget,
              join_path(path, f.name),
            )
        }
      }
    }
    (ProgressiveList(elem_ty), VSeq(items)) => {
      if items.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveList length \{items.length()} exceeds budget max_list_elements \{budget.max_list_elements}",
        )
      }
      for i = 0; i < items.length(); i = i + 1 {
        validate_value_inner(
          elem_ty,
          items[i],
          depth + 1,
          budget,
          join_path(path, "[\{i}]"),
        )
      }
    }
    (ProgressiveBitlist, VBits(bits)) =>
      if bits.length() > budget.max_list_elements {
        raise make_error(
          Budget,
          BudgetExceeded,
          0,
          path,
          "ProgressiveBitlist length \{bits.length()} exceeds budget max_list_elements \{budget.max_list_elements}",
        )
      }
    _ =>
      raise make_error(
        Input,
        TypeMismatch,
        0,
        path,
        "value does not match schema \{ty.to_string()}",
      )
  }
}

///|
/// Validate that `val` conforms strictly to `ty` under `budget`.
pub fn validate_value(
  ty : SszType,
  val : SszValue,
  budget : SszBudget,
) -> Result[Unit, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    validate_value_inner(ty, val, 0, budget, "")
    Ok(())
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Construct the canonical default (zero) `SszValue` for a given `SszType`.
pub fn default_value(ty : SszType) -> Result[SszValue, SszError] {
  try {
    let b = SszBudget::default()
    validate_schema_inner(ty, 0, b.max_depth, "")
    Ok(default_value_inner(ty))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn default_value_inner(ty : SszType) -> SszValue {
  match ty {
    Bool => VBool(false)
    Uint8 => VUint8(0)
    Uint16 => VUint16(0)
    Uint32 => VUint32(0U)
    Uint64 => VUint64(0UL)
    Uint128 => VUint128(UInt128::zero())
    Uint256 => VUint256(UInt256::zero())
    ByteVector(n) => VBytes(zero_bytes(n))
    ByteList(_) => VBytes([])
    Bitvector(n) => {
      let bits : Array[Bool] = []
      for _i = 0; _i < n; _i = _i + 1 {
        bits.push(false)
      }
      VBits(bits)
    }
    Bitlist(_) => VBits([])
    Vector(elem, n) => {
      let items : Array[SszValue] = []
      for _i = 0; _i < n; _i = _i + 1 {
        items.push(default_value_inner(elem))
      }
      VSeq(items)
    }
    List(_, _) => VSeq([])
    Container(_, fields) => {
      let entries : Array[(String, SszValue)] = []
      for f in fields {
        entries.push((f.name, default_value_inner(f.field_type)))
      }
      VContainer(entries)
    }
    Union(variants) =>
      match variants[0] {
        None => VUnion(0, None)
        Some(vty) => VUnion(0, Some(default_value_inner(vty)))
      }
    StableContainer(_, fields, _) => {
      let entries : Array[(String, SszValue?)] = []
      for f in fields {
        entries.push((f.name, None))
      }
      VStableContainer(entries)
    }
    ProgressiveList(_) => VSeq([])
    ProgressiveBitlist => VBits([])
  }
}

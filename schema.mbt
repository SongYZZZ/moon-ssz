///|
/// Named field inside an SSZ `Container`.
pub struct SszField {
  name : String
  field_type : SszType
}

///|
/// SSZ type system covering Ethereum Consensus Specification basic and composite types.
pub(all) enum SszType {
  Bool
  Uint8
  Uint16
  Uint32
  Uint64
  Uint128
  Uint256
  ByteVector(Int32)
  ByteList(UInt64)
  Vector(SszType, Int32)
  List(SszType, UInt64)
  Bitvector(Int32)
  Bitlist(UInt64)
  Container(String, Array[SszField])
  Union(Array[SszType?])
  StableContainer(String, Array[SszField], Int32)
  ProgressiveList(SszType)
  ProgressiveBitlist
}

///|
/// Construct a container field descriptor.
pub fn ssz_field(name : String, field_type : SszType) -> SszField {
  { name, field_type, }
}

///|
pub fn ssz_bool() -> SszType {
  Bool
}

///|
pub fn ssz_uint8() -> SszType {
  Uint8
}

///|
pub fn ssz_uint16() -> SszType {
  Uint16
}

///|
pub fn ssz_uint32() -> SszType {
  Uint32
}

///|
pub fn ssz_uint64() -> SszType {
  Uint64
}

///|
pub fn ssz_uint128() -> SszType {
  Uint128
}

///|
pub fn ssz_uint256() -> SszType {
  Uint256
}

///|
pub fn ssz_byte_vector(length : Int32) -> SszType {
  ByteVector(length)
}

///|
pub fn ssz_byte_list(limit : UInt64) -> SszType {
  ByteList(limit)
}

///|
pub fn ssz_vector(elem : SszType, length : Int32) -> SszType {
  Vector(elem, length)
}

///|
pub fn ssz_list(elem : SszType, limit : UInt64) -> SszType {
  List(elem, limit)
}

///|
pub fn ssz_bitvector(length : Int32) -> SszType {
  Bitvector(length)
}

///|
pub fn ssz_bitlist(limit : UInt64) -> SszType {
  Bitlist(limit)
}

///|
pub fn ssz_container(name : String, fields : Array[SszField]) -> SszType {
  Container(name, fields)
}

///|
pub fn ssz_union(variants : Array[SszType?]) -> SszType {
  Union(variants)
}

///|
/// Construct an EIP-7495 `StableContainer[max_fields]` schema.
pub fn ssz_stable_container(
  name : String,
  fields : Array[SszField],
  max_fields : Int32,
) -> SszType {
  StableContainer(name, fields, max_fields)
}

///|
/// Construct an EIP-7916 `ProgressiveList[elem]` schema.
pub fn ssz_progressive_list(elem : SszType) -> SszType {
  ProgressiveList(elem)
}

///|
/// Construct an EIP-7916 `ProgressiveBitlist` schema.
pub fn ssz_progressive_bitlist() -> SszType {
  ProgressiveBitlist
}

///|
/// Returns true iff `self` is an SSZ basic type (`Bool` or `UintN`).
pub fn SszType::is_basic(self : SszType) -> Bool {
  match self {
    Bool | Uint8 | Uint16 | Uint32 | Uint64 | Uint128 | Uint256 => true
    _ => false
  }
}

///|
/// Byte size of an SSZ basic type, or 0 if composite.
pub fn SszType::basic_byte_size(self : SszType) -> Int32 {
  match self {
    Bool | Uint8 => 1
    Uint16 => 2
    Uint32 => 4
    Uint64 => 8
    Uint128 => 16
    Uint256 => 32
    _ => 0
  }
}

///|
/// Returns true iff `self` is a variable-size SSZ type.
pub fn SszType::is_variable_size(self : SszType) -> Bool {
  match self {
    Bool | Uint8 | Uint16 | Uint32 | Uint64 | Uint128 | Uint256 => false
    ByteVector(_) | Bitvector(_) => false
    ByteList(_) | List(_, _) | Bitlist(_) | Union(_) => true
    StableContainer(_, _, _) | ProgressiveList(_) | ProgressiveBitlist => true
    Vector(elem, _) => elem.is_variable_size()
    Container(_, fields) => {
      for f in fields {
        if f.field_type.is_variable_size() {
          return true
        }
      }
      false
    }
  }
}

///|
const MAX_FIXED_SSZ_BYTES : Int64 = 2147483647L

///|
/// Checked 64-bit fixed serialized byte length, returning `None` for variable-size types
/// and `-1L` if the fixed byte size overflows `Int32`.
fn fixed_byte_length_i64(ty : SszType) -> Int64? {
  match ty {
    Bool | Uint8 => Some(1L)
    Uint16 => Some(2L)
    Uint32 => Some(4L)
    Uint64 => Some(8L)
    Uint128 => Some(16L)
    Uint256 => Some(32L)
    ByteVector(n) => if n <= 0 { Some(-1L) } else { Some(n.to_int64()) }
    Bitvector(n) =>
      if n <= 0 {
        Some(-1L)
      } else {
        Some((n.to_int64() + 7L) / 8L)
      }
    Vector(elem, n) =>
      if n <= 0 {
        match elem.is_variable_size() {
          true => None
          false => Some(-1L)
        }
      } else {
        match fixed_byte_length_i64(elem) {
          Some(el) =>
            if el < 0L || el > MAX_FIXED_SSZ_BYTES / n.to_int64() {
              Some(-1L)
            } else {
              Some(el * n.to_int64())
            }
          None => None
        }
      }
    Container(_, fields) => {
      let mut total : Int64 = 0L
      let mut overflow = false
      for f in fields {
        match fixed_byte_length_i64(f.field_type) {
          Some(fl) =>
            if fl < 0L || total > MAX_FIXED_SSZ_BYTES - fl {
              overflow = true
            } else {
              total = total + fl
            }
          None => return None
        }
      }
      if overflow {
        Some(-1L)
      } else {
        Some(total)
      }
    }
    ByteList(_) | List(_, _) | Bitlist(_) | Union(_) => None
    StableContainer(_, _, _) | ProgressiveList(_) | ProgressiveBitlist => None
  }
}

///|
/// Checked 64-bit container fixed-part byte length (`-1L` on `Int32` overflow).
fn container_fixed_part_length_i64(fields : Array[SszField]) -> Int64 {
  let mut total : Int64 = 0L
  for f in fields {
    let add : Int64 = match fixed_byte_length_i64(f.field_type) {
      Some(fl) => if fl < 0L { return -1L } else { fl }
      None => 4L
    }
    if total > MAX_FIXED_SSZ_BYTES - add {
      return -1L
    }
    total = total + add
  }
  total
}

///|
/// Fixed-size serialized byte length for fixed-size types, or `None` for variable-size types.
pub fn SszType::fixed_byte_length(self : SszType) -> Int32? {
  match fixed_byte_length_i64(self) {
    Some(v) =>
      if v >= 0L && v <= MAX_FIXED_SSZ_BYTES {
        Some(v.to_int())
      } else {
        None
      }
    None => None
  }
}

///|
/// Length of the fixed part (bytes before variable heap) for a Container.
pub fn container_fixed_part_length(fields : Array[SszField]) -> Int32 {
  let v = container_fixed_part_length_i64(fields)
  if v < 0L {
    2147483647
  } else {
    v.to_int()
  }
}

///|
fn validate_schema_inner(
  ty : SszType,
  depth : Int32,
  max_depth : Int32,
  path : String,
) -> Unit raise {
  if depth > max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "schema nesting depth exceeded \{max_depth}",
    )
  }
  match ty {
    Bool | Uint8 | Uint16 | Uint32 | Uint64 | Uint128 | Uint256 => ()
    ByteVector(n) =>
      if n <= 0 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "ByteVector length must be >= 1, got \{n}",
        )
      }
    ByteList(_) => ()
    Bitvector(n) =>
      if n <= 0 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Bitvector length must be >= 1, got \{n}",
        )
      }
    Bitlist(_) => ()
    Vector(elem, n) => {
      if n <= 0 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Vector length must be >= 1, got \{n}",
        )
      }
      validate_schema_inner(elem, depth + 1, max_depth, join_path(path, "[]"))
      match fixed_byte_length_i64(ty) {
        Some(v) =>
          if v < 0L {
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "fixed Vector byte length overflows Int32",
            )
          }
        None =>
          if n.to_int64() * 4L > MAX_FIXED_SSZ_BYTES {
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "variable Vector offset table byte length overflows Int32",
            )
          }
      }
    }
    List(elem, _) =>
      validate_schema_inner(elem, depth + 1, max_depth, join_path(path, "[]"))
    Container(name, fields) => {
      if fields.length() == 0 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Container '\{name}' must have at least one field",
        )
      }
      for i = 0; i < fields.length(); i = i + 1 {
        let fi = fields[i]
        if fi.name.length() == 0 {
          raise make_error(
            Schema,
            InvalidSchema,
            0,
            path,
            "Container '\{name}' has empty field name at index \{i}",
          )
        }
        for j = i + 1; j < fields.length(); j = j + 1 {
          if fields[j].name == fi.name {
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              join_path(path, fi.name),
              "duplicate field name '\{fi.name}' in Container '\{name}'",
            )
          }
        }
        validate_schema_inner(
          fi.field_type,
          depth + 1,
          max_depth,
          join_path(path, fi.name),
        )
      }
      if container_fixed_part_length_i64(fields) < 0L {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Container '\{name}' fixed-part byte length overflows Int32",
        )
      }
    }
    Union(variants) => {
      if variants.length() == 0 || variants.length() > 128 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Union must have between 1 and 128 variants, got \{variants.length()}",
        )
      }
      let mut has_none = false
      for i = 0; i < variants.length(); i = i + 1 {
        match variants[i] {
          None => {
            if i != 0 {
              raise make_error(
                Schema,
                InvalidSchema,
                0,
                path,
                "Union None variant is only permitted at selector 0 (found at \{i})",
              )
            }
            has_none = true
          }
          Some(vt) =>
            validate_schema_inner(
              vt,
              depth + 1,
              max_depth,
              join_path(path, "union[\{i}]"),
            )
        }
      }
      if has_none && variants.length() < 2 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "Union with None variant must have at least 2 options",
        )
      }
    }
    StableContainer(name, fields, max_fields) => {
      if max_fields <= 0 {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "StableContainer '\{name}' max_fields must be >= 1, got \{max_fields}",
        )
      }
      if fields.length() == 0 || fields.length() > max_fields {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "StableContainer '\{name}' field count \{fields.length()} must be in 1..\{max_fields}",
        )
      }
      for i = 0; i < fields.length(); i = i + 1 {
        let fi = fields[i]
        if fi.name.length() == 0 {
          raise make_error(
            Schema,
            InvalidSchema,
            0,
            path,
            "StableContainer '\{name}' has empty field name at index \{i}",
          )
        }
        for j = i + 1; j < fields.length(); j = j + 1 {
          if fields[j].name == fi.name {
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              join_path(path, fi.name),
              "duplicate field name '\{fi.name}' in StableContainer '\{name}'",
            )
          }
        }
        validate_schema_inner(
          fi.field_type,
          depth + 1,
          max_depth,
          join_path(path, fi.name),
        )
      }
      if container_fixed_part_length_i64(fields) < 0L {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "StableContainer '\{name}' fixed-part byte length overflows Int32",
        )
      }
    }
    ProgressiveList(elem) =>
      validate_schema_inner(elem, depth + 1, max_depth, join_path(path, "[]"))
    ProgressiveBitlist => ()
  }
}

///|
/// Validate an SSZ schema against specification rules and resource budget.
pub fn validate_schema(
  ty : SszType,
  budget : SszBudget,
) -> Result[Unit, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    Ok(())
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Render a human-readable SSZ type signature.
pub fn SszType::to_string(self : SszType) -> String {
  match self {
    Bool => "boolean"
    Uint8 => "uint8"
    Uint16 => "uint16"
    Uint32 => "uint32"
    Uint64 => "uint64"
    Uint128 => "uint128"
    Uint256 => "uint256"
    ByteVector(n) => "ByteVector[\{n}]"
    ByteList(limit) => "ByteList[\{limit}]"
    Vector(elem, n) => "Vector[\{elem.to_string()}, \{n}]"
    List(elem, limit) => "List[\{elem.to_string()}, \{limit}]"
    Bitvector(n) => "Bitvector[\{n}]"
    Bitlist(limit) => "Bitlist[\{limit}]"
    Container(name, fields) => {
      let sb = StringBuilder()
      sb.write_string("Container(")
      sb.write_string(name)
      sb.write_string("{")
      for i = 0; i < fields.length(); i = i + 1 {
        if i > 0 {
          sb.write_string(", ")
        }
        sb.write_string(fields[i].name)
        sb.write_string(": ")
        sb.write_string(fields[i].field_type.to_string())
      }
      sb.write_string("})")
      sb.to_string()
    }
    Union(variants) => {
      let sb = StringBuilder()
      sb.write_string("Union[")
      for i = 0; i < variants.length(); i = i + 1 {
        if i > 0 {
          sb.write_string(", ")
        }
        match variants[i] {
          None => sb.write_string("None")
          Some(vt) => sb.write_string(vt.to_string())
        }
      }
      sb.write_string("]")
      sb.to_string()
    }
    StableContainer(name, fields, max_fields) => {
      let sb = StringBuilder()
      sb.write_string("StableContainer(")
      sb.write_string(name)
      sb.write_string("[\{max_fields}]{")
      for i = 0; i < fields.length(); i = i + 1 {
        if i > 0 {
          sb.write_string(", ")
        }
        sb.write_string(fields[i].name)
        sb.write_string(": ")
        sb.write_string(fields[i].field_type.to_string())
      }
      sb.write_string("})")
      sb.to_string()
    }
    ProgressiveList(elem) => "ProgressiveList[\{elem.to_string()}]"
    ProgressiveBitlist => "ProgressiveBitlist"
  }
}

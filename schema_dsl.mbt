///|
/// Parse a JSON Schema DSL description into an `SszType`.
/// Supports primitive strings (`"bool"`, `"uint8"`, ..., `"uint256"`) and
/// structured objects (`{"kind": "container" | "list" | "vector" | ...}`).
pub fn parse_schema_json(json_str : String) -> Result[SszType, SszError] {
  parse_schema_json_with_budget(json_str, SszBudget::default())
}

///|
/// Parse a JSON Schema DSL description under an explicit `SszBudget`.
pub fn parse_schema_json_with_budget(
  json_str : String,
  budget : SszBudget,
) -> Result[SszType, SszError] {
  try {
    validate_budget_inner(budget)
    let j = match parse_json(json_str) {
      Ok(v) => v
      Err(e) => raise e
    }
    let ty = schema_from_json_inner(j, 0, budget.max_depth, "")
    validate_schema_inner(ty, 0, budget.max_depth, "")
    Ok(ty)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn schema_from_json_inner(
  j : JsonVal,
  depth : Int32,
  max_depth : Int32,
  path : String,
) -> SszType raise {
  if depth > max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "schema DSL nesting depth exceeded \{max_depth}",
    )
  }
  match j {
    JString(s) => {
      let lower = s.to_lower()
      if lower == "bool" || lower == "boolean" {
        Bool
      } else if lower == "uint8" {
        Uint8
      } else if lower == "uint16" {
        Uint16
      } else if lower == "uint32" {
        Uint32
      } else if lower == "uint64" {
        Uint64
      } else if lower == "uint128" {
        Uint128
      } else if lower == "uint256" {
        Uint256
      } else if lower == "bytes32" || lower == "root" {
        ByteVector(32)
      } else if lower == "bytes48" {
        ByteVector(48)
      } else if lower == "bytes96" {
        ByteVector(96)
      } else if lower == "progressive_bitlist" || lower == "progressivebitlist" {
        ProgressiveBitlist
      } else {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "unknown primitive SSZ schema name '\{s}'",
        )
      }
    }
    JObject(entries) => {
      let kind_str = match jobj_get(entries, "kind") {
        Some(JString(k)) => k.to_lower()
        _ =>
          raise make_error(
            Schema,
            InvalidSchema,
            0,
            path,
            "schema object requires string 'kind'",
          )
      }
      if kind_str == "bool" || kind_str == "boolean" {
        Bool
      } else if kind_str == "uint8" {
        Uint8
      } else if kind_str == "uint16" {
        Uint16
      } else if kind_str == "uint32" {
        Uint32
      } else if kind_str == "uint64" {
        Uint64
      } else if kind_str == "uint128" {
        Uint128
      } else if kind_str == "uint256" {
        Uint256
      } else if kind_str == "byte_vector" || kind_str == "bytevector" {
        let len_j = require_obj_field(entries, "length", path)
        let n = json_to_int(len_j, 16 * 1024 * 1024, join_path(path, "length"))
        ByteVector(n)
      } else if kind_str == "byte_list" || kind_str == "bytelist" {
        let lim_j = require_obj_field(entries, "limit", path)
        let lim = json_to_u64(lim_j, join_path(path, "limit"))
        ByteList(lim)
      } else if kind_str == "bitvector" || kind_str == "bit_vector" {
        let len_j = require_obj_field(entries, "length", path)
        let n = json_to_int(len_j, 16 * 1024 * 1024, join_path(path, "length"))
        Bitvector(n)
      } else if kind_str == "bitlist" || kind_str == "bit_list" {
        let lim_j = require_obj_field(entries, "limit", path)
        let lim = json_to_u64(lim_j, join_path(path, "limit"))
        Bitlist(lim)
      } else if kind_str == "vector" {
        let elem_j = require_obj_field(entries, "element", path)
        let len_j = require_obj_field(entries, "length", path)
        let n = json_to_int(len_j, 16 * 1024 * 1024, join_path(path, "length"))
        let elem = schema_from_json_inner(
          elem_j,
          depth + 1,
          max_depth,
          join_path(path, "element"),
        )
        Vector(elem, n)
      } else if kind_str == "list" {
        let elem_j = require_obj_field(entries, "element", path)
        let lim_j = require_obj_field(entries, "limit", path)
        let lim = json_to_u64(lim_j, join_path(path, "limit"))
        let elem = schema_from_json_inner(
          elem_j,
          depth + 1,
          max_depth,
          join_path(path, "element"),
        )
        List(elem, lim)
      } else if kind_str == "container" {
        let name = match jobj_get(entries, "name") {
          Some(JString(nm)) => nm
          None => "Anonymous"
          _ =>
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "container 'name' must be a string",
            )
        }
        let fields_j = require_obj_field(entries, "fields", path)
        let field_items = match fields_j {
          JArray(arr) => arr
          _ =>
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "container 'fields' must be a JSON array",
            )
        }
        let fields : Array[SszField] = []
        for i = 0; i < field_items.length(); i = i + 1 {
          match field_items[i] {
            JObject(f_entries) => {
              let fname = match jobj_get(f_entries, "name") {
                Some(JString(fnm)) => fnm
                _ =>
                  raise make_error(
                    Schema,
                    InvalidSchema,
                    0,
                    join_path(path, "fields[\{i}]"),
                    "container field requires string 'name'",
                  )
              }
              let ftype_j = require_obj_field(
                f_entries,
                "type",
                join_path(path, fname),
              )
              let fty = schema_from_json_inner(
                ftype_j,
                depth + 1,
                max_depth,
                join_path(path, fname),
              )
              fields.push({ name: fname, field_type: fty, })
            }
            _ =>
              raise make_error(
                Schema,
                InvalidSchema,
                0,
                join_path(path, "fields[\{i}]"),
                "container field must be an object",
              )
          }
        }
        Container(name, fields)
      } else if kind_str == "union" {
        let vars_j = require_obj_field(entries, "variants", path)
        let var_items = match vars_j {
          JArray(arr) => arr
          _ =>
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "union 'variants' must be a JSON array",
            )
        }
        let variants : Array[SszType?] = []
        for i = 0; i < var_items.length(); i = i + 1 {
          match var_items[i] {
            JNull => variants.push(None)
            other => {
              let vt = schema_from_json_inner(
                other,
                depth + 1,
                max_depth,
                join_path(path, "variants[\{i}]"),
              )
              variants.push(Some(vt))
            }
          }
        }
        Union(variants)
      } else if kind_str == "stable_container" || kind_str == "stablecontainer" {
        let name = match jobj_get(entries, "name") {
          Some(JString(nm)) => nm
          None => "AnonymousStable"
          _ =>
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "stable_container 'name' must be a string",
            )
        }
        let max_j = require_obj_field(entries, "max_fields", path)
        let max_fields = json_to_int(
          max_j,
          65536,
          join_path(path, "max_fields"),
        )
        let fields_j = require_obj_field(entries, "fields", path)
        let field_items = match fields_j {
          JArray(arr) => arr
          _ =>
            raise make_error(
              Schema,
              InvalidSchema,
              0,
              path,
              "stable_container 'fields' must be a JSON array",
            )
        }
        let fields : Array[SszField] = []
        for i = 0; i < field_items.length(); i = i + 1 {
          match field_items[i] {
            JObject(f_entries) => {
              let fname = match jobj_get(f_entries, "name") {
                Some(JString(fnm)) => fnm
                _ =>
                  raise make_error(
                    Schema,
                    InvalidSchema,
                    0,
                    join_path(path, "fields[\{i}]"),
                    "stable_container field requires string 'name'",
                  )
              }
              let ftype_j = require_obj_field(
                f_entries,
                "type",
                join_path(path, fname),
              )
              let fty = schema_from_json_inner(
                ftype_j,
                depth + 1,
                max_depth,
                join_path(path, fname),
              )
              fields.push({ name: fname, field_type: fty, })
            }
            _ =>
              raise make_error(
                Schema,
                InvalidSchema,
                0,
                join_path(path, "fields[\{i}]"),
                "stable_container field must be an object",
              )
          }
        }
        StableContainer(name, fields, max_fields)
      } else if kind_str == "progressive_list" || kind_str == "progressivelist" {
        let elem_j = require_obj_field(entries, "element", path)
        let elem = schema_from_json_inner(
          elem_j,
          depth + 1,
          max_depth,
          join_path(path, "element"),
        )
        ProgressiveList(elem)
      } else if kind_str == "progressive_bitlist" ||
        kind_str == "progressivebitlist" {
        ProgressiveBitlist
      } else {
        raise make_error(
          Schema,
          InvalidSchema,
          0,
          path,
          "unknown SSZ schema kind '\{kind_str}'",
        )
      }
    }
    _ =>
      raise make_error(
        Schema,
        InvalidSchema,
        0,
        path,
        "schema must be a primitive name string or schema object",
      )
  }
}

///|
fn require_obj_field(
  entries : Array[(String, JsonVal)],
  key : String,
  path : String,
) -> JsonVal raise {
  match jobj_get(entries, key) {
    Some(v) => v
    None =>
      raise make_error(
        Schema,
        InvalidSchema,
        0,
        path,
        "schema object missing required field '\{key}'",
      )
  }
}

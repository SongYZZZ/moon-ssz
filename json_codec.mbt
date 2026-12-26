///|
/// Lightweight JSON AST used internally for SSZ value and Schema DSL interchange.
pub(all) enum JsonVal {
  JNull
  JBool(Bool)
  JNumber(String)
  JString(String)
  JArray(Array[JsonVal])
  JObject(Array[(String, JsonVal)])
}

///|
priv struct JsonParser {
  chars : Array[Char]
  mut pos : Int32
}

///|
fn JsonParser::skip_ws(self : JsonParser) -> Unit {
  while self.pos < self.chars.length() {
    let c = self.chars[self.pos]
    if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
      self.pos = self.pos + 1
    } else {
      break
    }
  }
}

///|
fn JsonParser::peek(self : JsonParser) -> Char? {
  if self.pos < self.chars.length() {
    Some(self.chars[self.pos])
  } else {
    None
  }
}

///|
fn JsonParser::parse_string(self : JsonParser) -> String raise {
  if self.pos >= self.chars.length() || self.chars[self.pos] != '"' {
    raise make_error(Input, InvalidJson, self.pos, "", "expected '\"'")
  }
  self.pos = self.pos + 1
  let sb = StringBuilder()
  while self.pos < self.chars.length() {
    let ch = self.chars[self.pos]
    self.pos = self.pos + 1
    if ch == '"' {
      return sb.to_string()
    }
    if ch == '\\' {
      if self.pos >= self.chars.length() {
        raise make_error(
          Input,
          InvalidJson,
          self.pos,
          "",
          "unterminated string escape",
        )
      }
      let esc = self.chars[self.pos]
      self.pos = self.pos + 1
      if esc == '"' {
        sb.write_char('"')
      } else if esc == '\\' {
        sb.write_char('\\')
      } else if esc == '/' {
        sb.write_char('/')
      } else if esc == 'n' {
        sb.write_char('\n')
      } else if esc == 'r' {
        sb.write_char('\r')
      } else if esc == 't' {
        sb.write_char('\t')
      } else if esc == 'b' {
        sb.write_char((8).to_char().unwrap())
      } else if esc == 'f' {
        sb.write_char((12).to_char().unwrap())
      } else if esc == 'u' {
        if self.pos + 4 > self.chars.length() {
          raise make_error(
            Input,
            InvalidJson,
            self.pos,
            "",
            "truncated \\u escape",
          )
        }
        let mut code = 0
        for _k = 0; _k < 4; _k = _k + 1 {
          let nib = hex_char_to_nibble(self.chars[self.pos])
          if nib < 0 {
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              "",
              "invalid hex in \\u escape",
            )
          }
          code = (code << 4) | nib
          self.pos = self.pos + 1
        }
        if code >= 0xD800 && code <= 0xDBFF {
          if self.pos + 6 > self.chars.length() ||
            self.chars[self.pos] != '\\' ||
            self.chars[self.pos + 1] != 'u' {
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              "",
              "unpaired UTF-16 high surrogate in \\u escape",
            )
          }
          self.pos = self.pos + 2
          let mut low = 0
          for _k = 0; _k < 4; _k = _k + 1 {
            let nib = hex_char_to_nibble(self.chars[self.pos])
            if nib < 0 {
              raise make_error(
                Input,
                InvalidJson,
                self.pos,
                "",
                "invalid hex in low surrogate \\u escape",
              )
            }
            low = (low << 4) | nib
            self.pos = self.pos + 1
          }
          if low < 0xDC00 || low > 0xDFFF {
            raise make_error(
              Input,
              InvalidJson,
              self.pos - 4,
              "",
              "expected UTF-16 low surrogate in 0xDC00..0xDFFF",
            )
          }
          let scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
          sb.write_char(scalar.to_char().unwrap())
        } else {
          match code.to_char() {
            Some(c) => sb.write_char(c)
            None =>
              raise make_error(
                Input,
                InvalidJson,
                self.pos,
                "",
                "invalid unicode code point",
              )
          }
        }
      } else {
        raise make_error(
          Input,
          InvalidJson,
          self.pos - 1,
          "",
          "unsupported escape sequence",
        )
      }
    } else if ch.to_int() < 0x20 {
      raise make_error(
        Input,
        InvalidJson,
        self.pos - 1,
        "",
        "unescaped ASCII control character in JSON string",
      )
    } else {
      sb.write_char(ch)
    }
  }
  raise make_error(Input, InvalidJson, self.pos, "", "unterminated JSON string")
}

///|
fn JsonParser::expect_literal(self : JsonParser, lit : String) -> Unit raise {
  for ch in lit {
    if self.pos >= self.chars.length() || self.chars[self.pos] != ch {
      raise make_error(
        Input,
        InvalidJson,
        self.pos,
        "",
        "expected literal '\{lit}'",
      )
    }
    self.pos = self.pos + 1
  }
}

///|
fn JsonParser::parse_number(self : JsonParser) -> String raise {
  let start = self.pos
  let sb = StringBuilder()
  if self.pos < self.chars.length() && self.chars[self.pos] == '-' {
    sb.write_char('-')
    self.pos = self.pos + 1
  }
  let int_start = self.pos
  let mut digits = 0
  while self.pos < self.chars.length() {
    let c = self.chars[self.pos]
    let code = c.to_int()
    if code >= 48 && code <= 57 {
      sb.write_char(c)
      digits = digits + 1
      self.pos = self.pos + 1
    } else {
      break
    }
  }
  if digits == 0 {
    raise make_error(Input, InvalidJson, start, "", "invalid JSON number")
  }
  if digits > 1 && self.chars[int_start] == '0' {
    raise make_error(
      Input,
      InvalidJson,
      start,
      "",
      "JSON number cannot have leading zeros",
    )
  }
  if self.pos < self.chars.length() && self.chars[self.pos] == '.' {
    sb.write_char('.')
    self.pos = self.pos + 1
    let mut frac = 0
    while self.pos < self.chars.length() {
      let c = self.chars[self.pos]
      let code = c.to_int()
      if code >= 48 && code <= 57 {
        sb.write_char(c)
        frac = frac + 1
        self.pos = self.pos + 1
      } else {
        break
      }
    }
    if frac == 0 {
      raise make_error(
        Input,
        InvalidJson,
        self.pos,
        "",
        "invalid fractional JSON number",
      )
    }
  }
  if self.pos < self.chars.length() &&
    (self.chars[self.pos] == 'e' || self.chars[self.pos] == 'E') {
    sb.write_char(self.chars[self.pos])
    self.pos = self.pos + 1
    if self.pos < self.chars.length() &&
      (self.chars[self.pos] == '+' || self.chars[self.pos] == '-') {
      sb.write_char(self.chars[self.pos])
      self.pos = self.pos + 1
    }
    let mut exp_digits = 0
    while self.pos < self.chars.length() {
      let c = self.chars[self.pos]
      let code = c.to_int()
      if code >= 48 && code <= 57 {
        sb.write_char(c)
        exp_digits = exp_digits + 1
        self.pos = self.pos + 1
      } else {
        break
      }
    }
    if exp_digits == 0 {
      raise make_error(
        Input,
        InvalidJson,
        self.pos,
        "",
        "invalid exponent in JSON number",
      )
    }
  }
  sb.to_string()
}

///|
fn JsonParser::parse_value(self : JsonParser, depth : Int32) -> JsonVal raise {
  if depth > 128 {
    raise make_error(
      Budget,
      BudgetExceeded,
      self.pos,
      "",
      "JSON nesting depth exceeded 128",
    )
  }
  self.skip_ws()
  match self.peek() {
    None =>
      raise make_error(
        Input,
        InvalidJson,
        self.pos,
        "",
        "unexpected end of JSON",
      )
    Some('"') => JString(self.parse_string())
    Some('t') => {
      self.expect_literal("true")
      JBool(true)
    }
    Some('f') => {
      self.expect_literal("false")
      JBool(false)
    }
    Some('n') => {
      self.expect_literal("null")
      JNull
    }
    Some('[') => {
      self.pos = self.pos + 1
      let items : Array[JsonVal] = []
      self.skip_ws()
      match self.peek() {
        Some(']') => {
          self.pos = self.pos + 1
          return JArray(items)
        }
        _ => ()
      }
      while true {
        items.push(self.parse_value(depth + 1))
        self.skip_ws()
        match self.peek() {
          Some(',') => self.pos = self.pos + 1
          Some(']') => {
            self.pos = self.pos + 1
            break
          }
          _ =>
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              "",
              "expected ',' or ']' in JSON array",
            )
        }
      }
      JArray(items)
    }
    Some('{') => {
      self.pos = self.pos + 1
      let entries : Array[(String, JsonVal)] = []
      self.skip_ws()
      match self.peek() {
        Some('}') => {
          self.pos = self.pos + 1
          return JObject(entries)
        }
        _ => ()
      }
      while true {
        self.skip_ws()
        let key = self.parse_string()
        for existing in entries {
          if existing.0 == key {
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              key,
              "duplicate JSON object key '\{key}'",
            )
          }
        }
        self.skip_ws()
        match self.peek() {
          Some(':') => self.pos = self.pos + 1
          _ =>
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              "",
              "expected ':' after JSON object key",
            )
        }
        let val = self.parse_value(depth + 1)
        entries.push((key, val))
        self.skip_ws()
        match self.peek() {
          Some(',') => self.pos = self.pos + 1
          Some('}') => {
            self.pos = self.pos + 1
            break
          }
          _ =>
            raise make_error(
              Input,
              InvalidJson,
              self.pos,
              "",
              "expected ',' or '}' in JSON object",
            )
        }
      }
      JObject(entries)
    }
    Some(c) => {
      let code = c.to_int()
      if c == '-' || (code >= 48 && code <= 57) {
        JNumber(self.parse_number())
      } else {
        raise make_error(
          Input,
          InvalidJson,
          self.pos,
          "",
          "unexpected character in JSON at offset \{self.pos}",
        )
      }
    }
  }
}

///|
/// Parse a JSON string into `JsonVal`.
pub fn parse_json(input : String) -> Result[JsonVal, SszError] {
  try {
    let chars : Array[Char] = []
    for ch in input {
      chars.push(ch)
    }
    let parser : JsonParser = { chars, pos: 0, }
    let v = parser.parse_value(0)
    parser.skip_ws()
    if parser.pos != chars.length() {
      raise make_error(
        Input,
        InvalidJson,
        parser.pos,
        "",
        "trailing tokens after JSON document",
      )
    }
    Ok(v)
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Look up a key inside a `JObject` entry list.
fn jobj_get(entries : Array[(String, JsonVal)], key : String) -> JsonVal? {
  for pair in entries {
    let (k, v) = pair
    if k == key {
      return Some(v)
    }
  }
  None
}

///|
/// Parse a non-negative `UInt64` from decimal or `0x` hex string.
pub fn parse_uint64_str(input : String) -> Result[UInt64, SszError] {
  Ok(parse_uint64_inner(input, "")) catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
fn parse_uint64_inner(input : String, path : String) -> UInt64 raise {
  let u256_res = UInt256::parse(input)
  let u256 = match u256_res {
    Ok(x) => x
    Err(e) =>
      raise make_error(
        Input,
        InvalidInteger,
        e.byte_offset(),
        path,
        e.message(),
      )
  }
  if u256.w1 != 0UL || u256.w2 != 0UL || u256.w3 != 0UL {
    raise make_error(
      Input,
      InvalidInteger,
      0,
      path,
      "integer '\{input}' exceeds UInt64 range",
    )
  }
  u256.w0
}

///|
fn json_to_u64(j : JsonVal, path : String) -> UInt64 raise {
  match j {
    JNumber(s) => parse_uint64_inner(s, path)
    JString(s) => parse_uint64_inner(s, path)
    _ =>
      raise make_error(
        Input,
        TypeMismatch,
        0,
        path,
        "expected JSON integer or decimal string",
      )
  }
}

///|
fn json_to_int(j : JsonVal, max_v : Int32, path : String) -> Int32 raise {
  let v = json_to_u64(j, path)
  if v > max_v.to_uint64() {
    raise make_error(
      Input,
      InvalidInteger,
      0,
      path,
      "integer \{v} exceeds maximum \{max_v}",
    )
  }
  v.to_int()
}

///|
fn json_to_ssz_value_inner(
  ty : SszType,
  j : JsonVal,
  depth : Int32,
  budget : SszBudget,
  path : String,
) -> SszValue raise {
  if depth > budget.max_depth {
    raise make_error(
      Budget,
      BudgetExceeded,
      0,
      path,
      "JSON value nesting exceeded max_depth \{budget.max_depth}",
    )
  }
  match ty {
    Bool =>
      match j {
        JBool(b) => VBool(b)
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON boolean",
          )
      }
    Uint8 => VUint8(json_to_int(j, 255, path))
    Uint16 => VUint16(json_to_int(j, 65535, path))
    Uint32 => {
      let v = json_to_u64(j, path)
      if v > 0xffffffffUL {
        raise make_error(
          Input,
          InvalidInteger,
          0,
          path,
          "uint32 overflow: \{v}",
        )
      }
      VUint32(v.to_uint())
    }
    Uint64 => VUint64(json_to_u64(j, path))
    Uint128 =>
      match j {
        JNumber(s) | JString(s) =>
          match UInt128::parse(s) {
            Ok(v) => VUint128(v)
            Err(e) =>
              raise make_error(
                Input,
                InvalidInteger,
                e.byte_offset(),
                path,
                e.message(),
              )
          }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON integer/string for uint128",
          )
      }
    Uint256 =>
      match j {
        JNumber(s) | JString(s) =>
          match UInt256::parse(s) {
            Ok(v) => VUint256(v)
            Err(e) =>
              raise make_error(
                Input,
                InvalidInteger,
                e.byte_offset(),
                path,
                e.message(),
              )
          }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON integer/string for uint256",
          )
      }
    ByteVector(n) =>
      match j {
        JString(s) => {
          let bs = hex_to_bytes_inner(s)
          if bs.length() != n {
            raise make_error(
              Input,
              LengthOutOfBounds,
              0,
              path,
              "ByteVector[\{n}] expected \{n} bytes, got \{bs.length()}",
            )
          }
          VBytes(bs)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected 0x hex string for ByteVector",
          )
      }
    ByteList(limit) =>
      match j {
        JString(s) => {
          let bs = hex_to_bytes_inner(s)
          if bs.length().to_uint64() > limit {
            raise make_error(
              Input,
              LengthOutOfBounds,
              0,
              path,
              "ByteList length \{bs.length()} exceeds limit \{limit}",
            )
          }
          VBytes(bs)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected 0x hex string for ByteList",
          )
      }
    Bitvector(n) =>
      match j {
        JArray(items) => {
          if items.length() != n {
            raise make_error(
              Input,
              LengthOutOfBounds,
              0,
              path,
              "Bitvector[\{n}] expected \{n} bits, got \{items.length()}",
            )
          }
          let bits : Array[Bool] = []
          for i = 0; i < items.length(); i = i + 1 {
            match items[i] {
              JBool(b) => bits.push(b)
              _ =>
                raise make_error(
                  Input,
                  TypeMismatch,
                  0,
                  join_path(path, "[\{i}]"),
                  "expected boolean bit",
                )
            }
          }
          VBits(bits)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON boolean array for Bitvector",
          )
      }
    Bitlist(limit) =>
      match j {
        JArray(items) => {
          if items.length().to_uint64() > limit {
            raise make_error(
              Input,
              LengthOutOfBounds,
              0,
              path,
              "Bitlist length \{items.length()} exceeds limit \{limit}",
            )
          }
          let bits : Array[Bool] = []
          for i = 0; i < items.length(); i = i + 1 {
            match items[i] {
              JBool(b) => bits.push(b)
              _ =>
                raise make_error(
                  Input,
                  TypeMismatch,
                  0,
                  join_path(path, "[\{i}]"),
                  "expected boolean bit",
                )
            }
          }
          VBits(bits)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON boolean array for Bitlist",
          )
      }
    Vector(elem_ty, n) =>
      match j {
        JArray(items) => {
          if items.length() != n {
            raise make_error(
              Input,
              LengthOutOfBounds,
              0,
              path,
              "Vector expected \{n} elements, got \{items.length()}",
            )
          }
          let out : Array[SszValue] = []
          for i = 0; i < items.length(); i = i + 1 {
            out.push(
              json_to_ssz_value_inner(
                elem_ty,
                items[i],
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(out)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON array for Vector",
          )
      }
    List(elem_ty, limit) =>
      match j {
        JArray(items) => {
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
              "List length exceeds budget max_list_elements",
            )
          }
          let out : Array[SszValue] = []
          for i = 0; i < items.length(); i = i + 1 {
            out.push(
              json_to_ssz_value_inner(
                elem_ty,
                items[i],
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(out)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON array for List",
          )
      }
    Container(name, fields) =>
      match j {
        JObject(entries) => {
          let out : Array[(String, SszValue)] = []
          for f in fields {
            match jobj_get(entries, f.name) {
              None =>
                raise make_error(
                  Input,
                  TypeMismatch,
                  0,
                  join_path(path, f.name),
                  "Container '\{name}' missing required field '\{f.name}'",
                )
              Some(fj) => {
                let fv = json_to_ssz_value_inner(
                  f.field_type,
                  fj,
                  depth + 1,
                  budget,
                  join_path(path, f.name),
                )
                out.push((f.name, fv))
              }
            }
          }
          VContainer(out)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON object for Container '\{name}'",
          )
      }
    Union(variants) =>
      match j {
        JObject(entries) => {
          let sel_j = match jobj_get(entries, "selector") {
            Some(x) => x
            None =>
              raise make_error(
                Input,
                TypeMismatch,
                0,
                path,
                "Union JSON requires 'selector' field",
              )
          }
          let sel = json_to_int(sel_j, 127, join_path(path, "selector"))
          if sel < 0 || sel >= variants.length() {
            raise make_error(
              Input,
              InvalidUnionSelector,
              0,
              path,
              "Union selector \{sel} out of range",
            )
          }
          let val_j = jobj_get(entries, "value")
          match variants[sel] {
            None =>
              match val_j {
                None | Some(JNull) => VUnion(sel, None)
                Some(_) =>
                  raise make_error(
                    Input,
                    TypeMismatch,
                    0,
                    path,
                    "Union None variant must have null value",
                  )
              }
            Some(vty) =>
              match val_j {
                None =>
                  raise make_error(
                    Input,
                    TypeMismatch,
                    0,
                    path,
                    "Union non-None variant requires 'value' field",
                  )
                Some(vj) => {
                  let vv = json_to_ssz_value_inner(
                    vty,
                    vj,
                    depth + 1,
                    budget,
                    join_path(path, "value"),
                  )
                  VUnion(sel, Some(vv))
                }
              }
          }
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON object for Union",
          )
      }
    StableContainer(name, fields, _) =>
      match j {
        JObject(entries) => {
          let out : Array[(String, SszValue?)] = []
          for f in fields {
            match jobj_get(entries, f.name) {
              None | Some(JNull) => out.push((f.name, None))
              Some(fj) => {
                let fv = json_to_ssz_value_inner(
                  f.field_type,
                  fj,
                  depth + 1,
                  budget,
                  join_path(path, f.name),
                )
                out.push((f.name, Some(fv)))
              }
            }
          }
          VStableContainer(out)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON object for StableContainer '\{name}'",
          )
      }
    ProgressiveList(elem_ty) =>
      match j {
        JArray(items) => {
          if items.length() > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              0,
              path,
              "ProgressiveList length exceeds budget max_list_elements",
            )
          }
          let out : Array[SszValue] = []
          for i = 0; i < items.length(); i = i + 1 {
            out.push(
              json_to_ssz_value_inner(
                elem_ty,
                items[i],
                depth + 1,
                budget,
                join_path(path, "[\{i}]"),
              ),
            )
          }
          VSeq(out)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON array for ProgressiveList",
          )
      }
    ProgressiveBitlist =>
      match j {
        JArray(items) => {
          if items.length() > budget.max_list_elements {
            raise make_error(
              Budget,
              BudgetExceeded,
              0,
              path,
              "ProgressiveBitlist length exceeds budget max_list_elements",
            )
          }
          let bits : Array[Bool] = []
          for i = 0; i < items.length(); i = i + 1 {
            match items[i] {
              JBool(b) => bits.push(b)
              _ =>
                raise make_error(
                  Input,
                  TypeMismatch,
                  0,
                  join_path(path, "[\{i}]"),
                  "expected boolean bit",
                )
            }
          }
          VBits(bits)
        }
        _ =>
          raise make_error(
            Input,
            TypeMismatch,
            0,
            path,
            "expected JSON boolean array for ProgressiveBitlist",
          )
      }
  }
}

///|
/// Parse a JSON string into a typed `SszValue` matching `ty`.
pub fn value_from_json(
  ty : SszType,
  json_str : String,
) -> Result[SszValue, SszError] {
  value_from_json_with_budget(ty, json_str, SszBudget::default())
}

///|
/// Parse a JSON string into a typed `SszValue` under an explicit `SszBudget`.
pub fn value_from_json_with_budget(
  ty : SszType,
  json_str : String,
  budget : SszBudget,
) -> Result[SszValue, SszError] {
  try {
    validate_budget_inner(budget)
    validate_schema_inner(ty, 0, budget.max_depth, "")
    let j = match parse_json(json_str) {
      Ok(v) => v
      Err(e) => raise e
    }
    Ok(json_to_ssz_value_inner(ty, j, 0, budget, ""))
  } catch {
    e => Err(unwrap_ssz_error(e))
  }
}

///|
/// Serialize an `SszValue` to canonical JSON.
pub fn value_to_json(val : SszValue) -> String {
  let sb = StringBuilder()
  write_value_json(val, sb)
  sb.to_string()
}

///|
fn write_value_json(val : SszValue, sb : StringBuilder) -> Unit {
  match val {
    VBool(b) => sb.write_string(if b { "true" } else { "false" })
    VUint8(n) => sb.write_string(n.to_string())
    VUint16(n) => sb.write_string(n.to_string())
    VUint32(n) => sb.write_string(n.to_string())
    VUint64(n) => {
      sb.write_char('"')
      sb.write_string(n.to_string())
      sb.write_char('"')
    }
    VUint128(n) => {
      sb.write_char('"')
      sb.write_string(n.to_decimal())
      sb.write_char('"')
    }
    VUint256(n) => {
      sb.write_char('"')
      sb.write_string(n.to_decimal())
      sb.write_char('"')
    }
    VBytes(bs) => {
      sb.write_char('"')
      sb.write_string(bytes_to_hex(bs))
      sb.write_char('"')
    }
    VBits(bits) => {
      sb.write_char('[')
      for i = 0; i < bits.length(); i = i + 1 {
        if i > 0 {
          sb.write_char(',')
        }
        sb.write_string(if bits[i] { "true" } else { "false" })
      }
      sb.write_char(']')
    }
    VSeq(items) => {
      sb.write_char('[')
      for i = 0; i < items.length(); i = i + 1 {
        if i > 0 {
          sb.write_char(',')
        }
        write_value_json(items[i], sb)
      }
      sb.write_char(']')
    }
    VContainer(entries) => {
      sb.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          sb.write_char(',')
        }
        let (k, v) = entries[i]
        sb.write_char('"')
        sb.write_string(json_escape(k))
        sb.write_string("\":")
        write_value_json(v, sb)
      }
      sb.write_char('}')
    }
    VUnion(sel, inner_opt) => {
      sb.write_string("{\"selector\":")
      sb.write_string(sel.to_string())
      sb.write_string(",\"value\":")
      match inner_opt {
        None => sb.write_string("null")
        Some(v) => write_value_json(v, sb)
      }
      sb.write_char('}')
    }
    VStableContainer(entries) => {
      sb.write_char('{')
      for i = 0; i < entries.length(); i = i + 1 {
        if i > 0 {
          sb.write_char(',')
        }
        let (k, vopt) = entries[i]
        sb.write_char('"')
        sb.write_string(json_escape(k))
        sb.write_string("\":")
        match vopt {
          None => sb.write_string("null")
          Some(v) => write_value_json(v, sb)
        }
      }
      sb.write_char('}')
    }
  }
}

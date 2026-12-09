///|
/// Processing stage where an SSZ operation failed.
pub(all) enum SszErrorStage {
  Schema
  Input
  Encode
  Decode
  Merkle
  Gindex
  Proof
  Path
  Budget
}

///|
pub fn SszErrorStage::to_string(self : SszErrorStage) -> String {
  match self {
    Schema => "Schema"
    Input => "Input"
    Encode => "Encode"
    Decode => "Decode"
    Merkle => "Merkle"
    Gindex => "Gindex"
    Proof => "Proof"
    Path => "Path"
    Budget => "Budget"
  }
}

///|
/// Structured error kind for programmatic error handling.
pub(all) enum SszErrorKind {
  InvalidSchema
  TypeMismatch
  InvalidHex
  InvalidJson
  InvalidInteger
  InvalidBool
  TruncatedInput
  TrailingBytes
  InvalidOffset
  NonMonotonicOffset
  LengthOutOfBounds
  UnusedBitsSet
  MissingSentinelBit
  InvalidUnionSelector
  InvalidActiveFields
  InvalidGindex
  GindexOverflow
  InvalidProof
  InvalidPath
  BudgetExceeded
  InternalError
}

///|
pub fn SszErrorKind::to_string(self : SszErrorKind) -> String {
  match self {
    InvalidSchema => "InvalidSchema"
    TypeMismatch => "TypeMismatch"
    InvalidHex => "InvalidHex"
    InvalidJson => "InvalidJson"
    InvalidInteger => "InvalidInteger"
    InvalidBool => "InvalidBool"
    TruncatedInput => "TruncatedInput"
    TrailingBytes => "TrailingBytes"
    InvalidOffset => "InvalidOffset"
    NonMonotonicOffset => "NonMonotonicOffset"
    LengthOutOfBounds => "LengthOutOfBounds"
    UnusedBitsSet => "UnusedBitsSet"
    MissingSentinelBit => "MissingSentinelBit"
    InvalidUnionSelector => "InvalidUnionSelector"
    InvalidActiveFields => "InvalidActiveFields"
    InvalidGindex => "InvalidGindex"
    GindexOverflow => "GindexOverflow"
    InvalidProof => "InvalidProof"
    InvalidPath => "InvalidPath"
    BudgetExceeded => "BudgetExceeded"
    InternalError => "InternalError"
  }
}

///|
/// Structured SSZ error carried across `Result[T, SszError]` boundaries.
pub suberror SszError {
  SszError(SszErrorStage, SszErrorKind, Int32, String, String)
}

///|
fn make_error(
  stage : SszErrorStage,
  kind : SszErrorKind,
  byte_offset : Int32,
  path : String,
  message : String,
) -> SszError {
  SszError(stage, kind, byte_offset, path, message)
}

///|
fn unwrap_ssz_error(e : Error) -> SszError {
  match e {
    SszError(stage, kind, byte_offset, path, message) =>
      SszError(stage, kind, byte_offset, path, message)
    _ =>
      abort("internal error: unexpected non-SszError propagated to public API")
  }
}

///|
pub fn SszError::stage(self : SszError) -> SszErrorStage {
  match self {
    SszError(stage, _, _, _, _) => stage
  }
}

///|
pub fn SszError::kind(self : SszError) -> SszErrorKind {
  match self {
    SszError(_, kind, _, _, _) => kind
  }
}

///|
pub fn SszError::byte_offset(self : SszError) -> Int32 {
  match self {
    SszError(_, _, byte_offset, _, _) => byte_offset
  }
}

///|
pub fn SszError::path(self : SszError) -> String {
  match self {
    SszError(_, _, _, path, _) => path
  }
}

///|
pub fn SszError::message(self : SszError) -> String {
  match self {
    SszError(_, _, _, _, message) => message
  }
}

///|
pub fn SszError::to_display(self : SszError) -> String {
  let stage = self.stage().to_string()
  let kind = self.kind().to_string()
  let off = self.byte_offset()
  let p = self.path()
  let msg = self.message()
  if p.length() == 0 {
    "[\{stage}/\{kind}@\{off}] \{msg}"
  } else {
    "[\{stage}/\{kind}@\{off} path=\{p}] \{msg}"
  }
}

///|
pub fn SszError::to_json(self : SszError) -> String {
  let stage = json_escape(self.stage().to_string())
  let kind = json_escape(self.kind().to_string())
  let off = self.byte_offset()
  let p = json_escape(self.path())
  let msg = json_escape(self.message())
  "{\"stage\":\"\{stage}\",\"kind\":\"\{kind}\",\"byte_offset\":\{off},\"path\":\"\{p}\",\"message\":\"\{msg}\"}"
}

///|
fn json_escape(s : String) -> String {
  let sb = StringBuilder()
  for ch in s {
    if ch == '"' {
      sb.write_string("\\\"")
    } else if ch == '\\' {
      sb.write_string("\\\\")
    } else if ch == '\n' {
      sb.write_string("\\n")
    } else if ch == '\r' {
      sb.write_string("\\r")
    } else if ch == '\t' {
      sb.write_string("\\t")
    } else {
      let code = ch.to_int()
      if code < 32 {
        sb.write_string("\\u00")
        sb.write_char(nibble_to_hex((code >> 4) & 0x0f))
        sb.write_char(nibble_to_hex(code & 0x0f))
      } else {
        sb.write_char(ch)
      }
    }
  }
  sb.to_string()
}

///|
pub fn join_path(base : String, seg : String) -> String {
  if base.length() == 0 {
    seg
  } else if seg.has_prefix("[") {
    "\{base}\{seg}"
  } else {
    "\{base}.\{seg}"
  }
}

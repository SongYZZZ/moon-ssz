///|
fn is_program_path(arg : String) -> Bool {
  let lower = arg.to_lower()
  if lower == "node" || lower == "deno" || lower == "bun" || lower == "moonrun" {
    return true
  }
  let has_sep = arg.contains("/") || arg.contains("\\")
  let is_bin_ext = lower.has_suffix(".exe") ||
    lower.has_suffix(".js") ||
    lower.has_suffix(".cjs") ||
    lower.has_suffix(".mjs") ||
    lower.has_suffix(".wasm")
  has_sep && is_bin_ext
}

///|
/// Strip backend-specific executable/runtime prefixes from `@env.args()`.
fn strip_program_name(args : Array[String]) -> Array[String] {
  let mut idx = 0
  if idx < args.length() {
    // Always skip argv[0] (the executable or node binary).
    idx = idx + 1
  }
  while idx < args.length() && is_program_path(args[idx]) {
    idx = idx + 1
  }
  let out : Array[String] = []
  for i = idx; i < args.length(); i = i + 1 {
    out.push(args[i])
  }
  out
}

///|
fn cli_err_json(stage : String, kind : String, msg : String) -> String {
  "{\"ok\":false,\"error\":{\"stage\":\"\{stage}\",\"kind\":\"\{kind}\",\"byte_offset\":0,\"path\":\"\",\"message\":\"\{msg}\"}}"
}

///|
fn cli_from_ssz_err(e : @ssz.SszError) -> String {
  "{\"ok\":false,\"error\":\{e.to_json()}}"
}

///|
fn parse_hex_array(json_str : String) -> Result[Array[Array[Byte]], String] {
  match @ssz.parse_json(json_str) {
    Err(e) => Err(cli_from_ssz_err(e))
    Ok(JArray(items)) => {
      let out : Array[Array[Byte]] = []
      for i = 0; i < items.length(); i = i + 1 {
        match items[i] {
          JString(s) =>
            match @ssz.hex_to_bytes(s) {
              Ok(bs) => out.push(bs)
              Err(e) => return Err(cli_from_ssz_err(e))
            }
          _ =>
            return Err(
              cli_err_json("Input", "TypeMismatch", "expected hex string array"),
            )
        }
      }
      Ok(out)
    }
    Ok(_) => Err(cli_err_json("Input", "TypeMismatch", "expected JSON array"))
  }
}

///|
/// Pure CLI dispatcher returning canonical JSON output.
pub fn run_cli(args : Array[String]) -> String {
  if args.length() == 0 {
    return help_json()
  }
  let cmd = args[0].to_lower()
  if cmd == "version" || cmd == "--version" || cmd == "-v" {
    let ver = @ssz.library_version()
    return "{\"ok\":true,\"command\":\"version\",\"version\":\"\{ver}\"}"
  }
  if cmd == "help" || cmd == "--help" || cmd == "-h" {
    return help_json()
  }
  if cmd == "encode" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: encode <schema-json> <value-json>",
      )
    }
    let ty = match @ssz.parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match @ssz.value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let encoded = match @ssz.ssz_encode(ty, val) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let hex = @ssz.bytes_to_hex(encoded)
    let n = encoded.length()
    return "{\"ok\":true,\"command\":\"encode\",\"bytes\":\{n},\"ssz_hex\":\"\{hex}\"}"
  }
  if cmd == "decode" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: decode <schema-json> <ssz-hex>",
      )
    }
    let ty = match @ssz.parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let raw = match @ssz.hex_to_bytes(args[2]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match @ssz.ssz_decode(ty, raw) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let vj = @ssz.value_to_json(val)
    return "{\"ok\":true,\"command\":\"decode\",\"value\":\{vj}}"
  }
  if cmd == "hash-tree-root" || cmd == "htr" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: hash-tree-root <schema-json> <value-json>",
      )
    }
    let ty = match @ssz.parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match @ssz.value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let root = match @ssz.hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let hex = @ssz.bytes_to_hex(root)
    return "{\"ok\":true,\"command\":\"hash-tree-root\",\"root\":\"\{hex}\"}"
  }
  if cmd == "prove" {
    if args.length() != 4 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: prove <schema-json> <value-json> <gindex>",
      )
    }
    let ty = match @ssz.parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match @ssz.value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindex = match @ssz.parse_uint64_str(args[3]) {
      Ok(g) => g
      Err(e) => return cli_from_ssz_err(e)
    }
    let root = match @ssz.hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let proof = match @ssz.create_single_proof(ty, val, gindex) {
      Ok(p) => p
      Err(e) => return cli_from_ssz_err(e)
    }
    let rhex = @ssz.bytes_to_hex(root)
    let pj = proof.to_json()
    return "{\"ok\":true,\"command\":\"prove\",\"root\":\"\{rhex}\",\"proof\":\{pj}}"
  }
  if cmd == "verify-proof" {
    if args.length() != 5 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: verify-proof <root-hex> <gindex> <leaf-hex> <branch-json-array>",
      )
    }
    let root = match @ssz.hex_to_bytes(args[1]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindex = match @ssz.parse_uint64_str(args[2]) {
      Ok(g) => g
      Err(e) => return cli_from_ssz_err(e)
    }
    let leaf = match @ssz.hex_to_bytes(args[3]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let branch = match parse_hex_array(args[4]) {
      Ok(b) => b
      Err(err_json) => return err_json
    }
    let proof = @ssz.SingleProof::new(gindex, leaf, branch)
    match @ssz.verify_single_proof(proof, root) {
      Ok(valid) => {
        let vstr = if valid { "true" } else { "false" }
        return "{\"ok\":true,\"command\":\"verify-proof\",\"valid\":\{vstr}}"
      }
      Err(e) => return cli_from_ssz_err(e)
    }
  }
  cli_err_json("Input", "InvalidJson", "unknown command: \{cmd}")
}

///|
fn help_json() -> String {
  let ver = @ssz.library_version()
  "{\"ok\":true,\"command\":\"help\",\"version\":\"\{ver}\",\"commands\":[\"version\",\"help\",\"encode\",\"decode\",\"hash-tree-root\",\"prove\",\"verify-proof\"]}"
}

///|
fn main {
  let args = strip_program_name(@env.args())
  let out = run_cli(args)
  println(out)
  if out.has_prefix("{\"ok\":false") {
    cli_exit(1)
  }
}

///|
fn cli_err_json(stage : String, kind : String, msg : String) -> String {
  "{\"ok\":false,\"error\":{\"stage\":\"\{stage}\",\"kind\":\"\{kind}\",\"byte_offset\":0,\"path\":\"\",\"message\":\"\{json_escape(msg)}\"}}"
}

///|
fn cli_from_ssz_err(e : SszError) -> String {
  "{\"ok\":false,\"error\":\{e.to_json()}}"
}

///|
fn parse_hex_array(json_str : String) -> Result[Array[Array[Byte]], String] {
  match parse_json(json_str) {
    Err(e) => Err(cli_from_ssz_err(e))
    Ok(JArray(items)) => {
      let out : Array[Array[Byte]] = []
      for i = 0; i < items.length(); i = i + 1 {
        match items[i] {
          JString(s) =>
            match hex_to_bytes(s) {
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
fn parse_u64_array(json_str : String) -> Result[Array[UInt64], String] {
  match parse_json(json_str) {
    Err(e) => Err(cli_from_ssz_err(e))
    Ok(JArray(items)) => {
      let out : Array[UInt64] = []
      for i = 0; i < items.length(); i = i + 1 {
        match items[i] {
          JNumber(s) | JString(s) =>
            match parse_uint64_str(s) {
              Ok(v) => out.push(v)
              Err(e) => return Err(cli_from_ssz_err(e))
            }
          _ =>
            return Err(
              cli_err_json(
                "Input", "TypeMismatch", "expected JSON array of uint64 gindices",
              ),
            )
        }
      }
      Ok(out)
    }
    Ok(_) => Err(cli_err_json("Input", "TypeMismatch", "expected JSON array"))
  }
}

///|
fn u64_array_to_json(arr : Array[UInt64]) -> String {
  let sb = StringBuilder()
  sb.write_char('[')
  for i = 0; i < arr.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(arr[i].to_string())
    sb.write_char('"')
  }
  sb.write_char(']')
  sb.to_string()
}

///|
/// Run a deterministic built-in micro-benchmark workload across native/js/wasm-gc.
fn run_builtin_bench(iters : Int32) -> String {
  let count = if iters <= 0 {
    100
  } else if iters > 50000 {
    50000
  } else {
    iters
  }
  let header_ty = ssz_container("BeaconBlockHeader", [
    ssz_field("slot", ssz_uint64()),
    ssz_field("proposer_index", ssz_uint64()),
    ssz_field("parent_root", ssz_byte_vector(32)),
    ssz_field("state_root", ssz_byte_vector(32)),
    ssz_field("body_root", ssz_byte_vector(32)),
  ])
  let sparse_ty = ssz_list(ssz_uint64(), 1_099_511_627_776UL)
  let sparse_val = val_seq([
    val_uint64(10UL),
    val_uint64(20UL),
    val_uint64(30UL),
    val_uint64(40UL),
  ])
  let mut last_hdr_root = zero_bytes(32)
  let mut last_sparse_root = zero_bytes(32)
  let mut verified = 0
  for i = 0; i < count; i = i + 1 {
    let hdr = val_container([
      ("slot", val_uint64(i.to_uint64())),
      ("proposer_index", val_uint64((i * 3).to_uint64())),
      ("parent_root", val_bytes(zero_bytes(32))),
      ("state_root", val_bytes(last_hdr_root)),
      ("body_root", val_bytes(zero_bytes(32))),
    ])
    let enc = match ssz_encode(header_ty, hdr) {
      Ok(b) => b
      Err(e) => return cli_from_ssz_err(e)
    }
    let dec = match ssz_decode(header_ty, enc) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    last_hdr_root = match hash_tree_root(header_ty, dec) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    last_sparse_root = match hash_tree_root(sparse_ty, sparse_val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let mp = match create_multi_proof(header_ty, dec, [8UL, 11UL]) {
      Ok(p) => p
      Err(e) => return cli_from_ssz_err(e)
    }
    match verify_multi_proof(mp, last_hdr_root) {
      Ok(true) => verified = verified + 1
      Ok(false) =>
        return cli_err_json(
          "Proof", "InvalidProof", "bench verification failed",
        )
      Err(e) => return cli_from_ssz_err(e)
    }
  }
  let hhex = bytes_to_hex(last_hdr_root)
  let shex = bytes_to_hex(last_sparse_root)
  "{\"ok\":true,\"command\":\"bench\",\"iterations\":\{count},\"verified_multiproofs\":\{verified},\"final_header_root\":\"\{hhex}\",\"sparse_2_40_root\":\"\{shex}\"}"
}

///|
/// Pure CLI command dispatcher returning canonical JSON output.
pub fn run_cli(args : Array[String]) -> String {
  if args.length() == 0 {
    return help_json()
  }
  let cmd = args[0].to_lower()
  if cmd == "version" || cmd == "--version" || cmd == "-v" {
    let ver = library_version()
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
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let encoded = match ssz_encode(ty, val) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let hex = bytes_to_hex(encoded)
    let n = encoded.length()
    return "{\"ok\":true,\"command\":\"encode\",\"bytes\":\{n},\"ssz_hex\":\"\{hex}\"}"
  }
  if cmd == "decode" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: decode <schema-json> <ssz-hex>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let raw = match hex_to_bytes(args[2]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match ssz_decode(ty, raw) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let vj = value_to_json(val)
    return "{\"ok\":true,\"command\":\"decode\",\"value\":\{vj}}"
  }
  if cmd == "hash-tree-root" || cmd == "htr" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: hash-tree-root <schema-json> <value-json>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let root = match hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let hex = bytes_to_hex(root)
    return "{\"ok\":true,\"command\":\"hash-tree-root\",\"root\":\"\{hex}\"}"
  }
  if cmd == "gindex" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidPath", "usage: gindex <schema-json> <path>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let g = match compile_path(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let depth = match get_generalized_index_length(g) {
      Ok(d) => d
      Err(e) => return cli_from_ssz_err(e)
    }
    let branch = match get_branch_indices(g) {
      Ok(b) => b
      Err(e) => return cli_from_ssz_err(e)
    }
    let bjson = u64_array_to_json(branch)
    return "{\"ok\":true,\"command\":\"gindex\",\"gindex\":\"\{g}\",\"depth\":\{depth},\"branch_indices\":\{bjson}}"
  }
  if cmd == "prove" {
    if args.length() != 4 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: prove <schema-json> <value-json> <gindex-or-path>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindex = match parse_uint64_str(args[3]) {
      Ok(g) => g
      Err(_) =>
        match compile_path(ty, args[3]) {
          Ok(g) => g
          Err(e) => return cli_from_ssz_err(e)
        }
    }
    let root = match hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let proof = match create_single_proof(ty, val, gindex) {
      Ok(p) => p
      Err(e) => return cli_from_ssz_err(e)
    }
    let rhex = bytes_to_hex(root)
    let pj = proof.to_json()
    return "{\"ok\":true,\"command\":\"prove\",\"root\":\"\{rhex}\",\"proof\":\{pj}}"
  }
  if cmd == "verify-proof" {
    if args.length() != 5 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: verify-proof <root-hex> <gindex> <leaf-hex> <branch-json-array>",
      )
    }
    let root = match hex_to_bytes(args[1]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindex = match parse_uint64_str(args[2]) {
      Ok(g) => g
      Err(e) => return cli_from_ssz_err(e)
    }
    let leaf = match hex_to_bytes(args[3]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let branch = match parse_hex_array(args[4]) {
      Ok(b) => b
      Err(err_json) => return err_json
    }
    let proof = SingleProof::new(gindex, leaf, branch)
    match verify_single_proof(proof, root) {
      Ok(valid) => {
        let vstr = if valid { "true" } else { "false" }
        return "{\"ok\":true,\"command\":\"verify-proof\",\"valid\":\{vstr}}"
      }
      Err(e) => return cli_from_ssz_err(e)
    }
  }
  if cmd == "multiproof" {
    if args.length() != 4 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: multiproof <schema-json> <value-json> <gindices-json-array>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match value_from_json(ty, args[2]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindices = match parse_u64_array(args[3]) {
      Ok(gs) => gs
      Err(err_json) => return err_json
    }
    let root = match hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let helper_indices = match get_helper_indices(gindices) {
      Ok(hs) => hs
      Err(e) => return cli_from_ssz_err(e)
    }
    let mp = match create_multi_proof(ty, val, gindices) {
      Ok(p) => p
      Err(e) => return cli_from_ssz_err(e)
    }
    let rhex = bytes_to_hex(root)
    let hjson = u64_array_to_json(helper_indices)
    let mpj = mp.to_json()
    return "{\"ok\":true,\"command\":\"multiproof\",\"root\":\"\{rhex}\",\"helper_indices\":\{hjson},\"proof\":\{mpj}}"
  }
  if cmd == "verify-multiproof" {
    if args.length() != 5 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: verify-multiproof <root-hex> <gindices-json> <leaves-json> <helpers-json>",
      )
    }
    let root = match hex_to_bytes(args[1]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let gindices = match parse_u64_array(args[2]) {
      Ok(gs) => gs
      Err(err_json) => return err_json
    }
    let leaves = match parse_hex_array(args[3]) {
      Ok(ls) => ls
      Err(err_json) => return err_json
    }
    let helpers = match parse_hex_array(args[4]) {
      Ok(hs) => hs
      Err(err_json) => return err_json
    }
    let mp = MultiProof::new(gindices, leaves, helpers)
    match verify_multi_proof(mp, root) {
      Ok(valid) => {
        let vstr = if valid { "true" } else { "false" }
        return "{\"ok\":true,\"command\":\"verify-multiproof\",\"valid\":\{vstr}}"
      }
      Err(e) => return cli_from_ssz_err(e)
    }
  }
  if cmd == "inspect" {
    if args.length() != 3 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: inspect <schema-json> <ssz-hex>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let raw = match hex_to_bytes(args[2]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match ssz_decode(ty, raw) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let root = match hash_tree_root(ty, val) {
      Ok(r) => r
      Err(e) => return cli_from_ssz_err(e)
    }
    let is_var = if ty.is_variable_size() { "true" } else { "false" }
    let chunks = ty.chunk_count()
    let rhex = bytes_to_hex(root)
    let vj = value_to_json(val)
    let n = raw.length()
    return "{\"ok\":true,\"command\":\"inspect\",\"bytes\":\{n},\"variable_size\":\{is_var},\"chunk_count\":\"\{chunks}\",\"root\":\"\{rhex}\",\"value\":\{vj}}"
  }
  if cmd == "slice" {
    if args.length() != 4 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: slice <schema-json> <ssz-hex> <path>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let raw = match hex_to_bytes(args[2]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let sl = match ssz_slice_by_path(ty, raw, args[3]) {
      Ok(s) => s
      Err(e) => return cli_from_ssz_err(e)
    }
    let val = match ssz_decode_by_path(ty, raw, args[3]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let shex = bytes_to_hex(sl.bytes())
    let vj = value_to_json(val)
    let p_esc = json_escape(args[3])
    return "{\"ok\":true,\"command\":\"slice\",\"path\":\"\{p_esc}\",\"start\":\{sl.start()},\"end\":\{sl.end()},\"bytes\":\{sl.byte_length()},\"ssz_hex\":\"\{shex}\",\"value\":\{vj}}"
  }
  if cmd == "patch" {
    if args.length() != 5 {
      return cli_err_json(
        "Input", "InvalidJson", "usage: patch <schema-json> <ssz-hex> <path> <new-field-value-json>",
      )
    }
    let ty = match parse_schema_json(args[1]) {
      Ok(t) => t
      Err(e) => return cli_from_ssz_err(e)
    }
    let raw = match hex_to_bytes(args[2]) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let target_ty = match resolve_slice_value_type(ty, raw, args[3]) {
      Ok(tt) => tt
      Err(e) => return cli_from_ssz_err(e)
    }
    let new_val = match value_from_json(target_ty, args[4]) {
      Ok(v) => v
      Err(e) => return cli_from_ssz_err(e)
    }
    let patched = match ssz_patch_by_path(ty, raw, args[3], new_val) {
      Ok(bs) => bs
      Err(e) => return cli_from_ssz_err(e)
    }
    let p_esc = json_escape(args[3])
    let phex = bytes_to_hex(patched)
    let old_n = raw.length()
    let new_n = patched.length()
    return "{\"ok\":true,\"command\":\"patch\",\"path\":\"\{p_esc}\",\"old_bytes\":\{old_n},\"new_bytes\":\{new_n},\"ssz_hex\":\"\{phex}\"}"
  }
  if cmd == "bench" {
    let iters = if args.length() >= 2 {
      match parse_uint64_str(args[1]) {
        Ok(v) => v.to_int()
        Err(e) => return cli_from_ssz_err(e)
      }
    } else {
      200
    }
    return run_builtin_bench(iters)
  }
  cli_err_json("Input", "InvalidJson", "unknown command: \{cmd}")
}

///|
fn help_json() -> String {
  let ver = library_version()
  "{\"ok\":true,\"command\":\"help\",\"version\":\"\{ver}\",\"commands\":[\"version\",\"help\",\"encode\",\"decode\",\"slice\",\"patch\",\"hash-tree-root\",\"gindex\",\"prove\",\"verify-proof\",\"multiproof\",\"verify-multiproof\",\"inspect\",\"bench\"]}"
}

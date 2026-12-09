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
fn strip_program_name(args : Array[String]) -> Array[String] {
  let mut idx = 0
  if idx < args.length() {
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
fn main {
  let args = strip_program_name(@env.args())
  let out = @ssz.run_cli(args)
  println(out)
  if out.has_prefix("{\"ok\":false") {
    cli_exit(1)
  }
}

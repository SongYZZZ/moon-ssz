// Generic analysis mode used by `moon check` during package validation.

///|
#cfg(not(any(target="native", target="js", target="wasm-gc")))
fn cli_exit(_code : Int32) -> Unit {
  ()
}

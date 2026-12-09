///|
#cfg(target="native")
extern "c" fn cli_process_exit(code : Int32) = "exit"

///|
#cfg(target="native")
fn cli_exit(code : Int32) -> Unit {
  cli_process_exit(code)
}

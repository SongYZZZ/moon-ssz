///|
#cfg(target="native")
extern "c" fn cli_process_exit(code : Int) = "exit"

///|
#cfg(target="native")
fn cli_exit(code : Int) -> Unit {
  cli_process_exit(code)
}

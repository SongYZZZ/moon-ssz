///|
#cfg(target="js")
extern "js" fn cli_process_exit(code : Int32) =
  #| function(code) {
  #|   if (typeof process !== "undefined" && typeof process.exit === "function") {
  #|     process.exit(code);
  #|   }
  #| }

///|
#cfg(target="js")
fn cli_exit(code : Int32) -> Unit {
  cli_process_exit(code)
}

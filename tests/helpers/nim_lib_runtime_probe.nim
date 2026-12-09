## A Nim `--app:lib` library whose module initialisation must run before its
## exported functions answer. `test_io_mon_shim_keeps_its_nim_runtime_private`
## builds it and loads it under the preloaded shim.
##
## `greeting` is a `string`, so Nim cannot give it a static C initializer: it
## is assigned in the module's `Init000`, which only this library's own
## `NimMain` runs. If a caller's `NimMain` binds to another object's
## definition, the assignment never happens and `greeting` stays empty.

var greeting = "initialised by " & "NimMain"

proc NimMain() {.importc, cdecl.}
  ## This library's own runtime entry point, called through the PLT like
  ## any exported function of a position-independent library.

proc nim_probe_greeting_len(): cint {.exportc, dynlib, cdecl.} =
  ## The length of `greeting`: 0 until this library's runtime initialised it.
  cint(greeting.len)

proc nim_probe_self_init(): cint {.exportc, dynlib, cdecl.} =
  ## Initialise the runtime from inside the library (an nginx module's
  ## shape), then report `greeting`'s length.
  NimMain()
  cint(greeting.len)

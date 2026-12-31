## The `io-mon` command line as a program: the parser, help and completion
## clispec generates from `io_mon/cli_description`, and the driver that runs
## what they parse.
##
## Not re-exported by `io_mon`: the library API (`runMonitored`,
## `startMonitor`, ...) carries no command-line dependency. A program that
## runs io-mon's command line (`cmd/io_mon_snoop.nim`, or a tool that mounts
## the description under a command of its own) imports this module.
##
## Help, completion and usage errors are clispec's (the error block and the
## usage exit code 2); there is no hand-written usage text. A command line
## that parses but cannot run (no shim, an unreadable dependency file, an
## `--interest` value naming no category) is reported as
## `<program>: error: <message>` with exit 1, as before the description.

import std/[macros, options, os, parseutils, strutils]

import clispec

import ./types
import ./fs_snoop
from ./encode import clearDepFilePath
import ./host_termination
import ./render
import ./cli_description

export options

macro ioMonCommandLineProgram() =
  ## `IoMonCommandLine`: the configuration object, `load`, `printHelp`,
  ## `printError`, `helpText`, `completionScript`, ... of `io-mon`.
  #
  # The root's statements (`help`, and the command line's naming convention,
  # kebab-case: `eventStream` is `--event-stream`) are the program's, not the
  # description's: a program that splices the description under a command
  # of its own states them at its own root.
  var body = parseStmt("""
help "Run a command under io-mon's filesystem monitor and write the files it read and wrote to a dependency file, or print one"
convention cli = kebabCase
""")
  for statement in ioMonCommandLineDescription():
    body.add(statement)
  let model = parseCliModel[NoCliExtension, NoCliExtension](body,
    NoCliExtension())
  cliProgramCode(model, "IoMonCommandLine", "io-mon", exported = true)

ioMonCommandLineProgram()

type
  ParsedFsSnoopCommand* = object
    ## What a command line asks io-mon to do: print the dependency file
    ## `inspectPath` in `inspectFormat` (`inspectMode`), or run `request`.
    inspectMode*: bool
    inspectPath*: string
    inspectFormat*: string
    request*: FsSnoopRequest
    depfileWasExplicit*: bool
      ## `--depfile` was given: the run keeps the dependency file. Without
      ## it the file lives in a temporary directory removed after the run.

proc requestOf[T](c: T): ParsedFsSnoopCommand =
  ## The run the parameters of `run`, or of the bare form, ask for. `T` is
  ## the configuration object of either; both declare the same parameters
  ## (`cli_description.runParams`). Raises `ValueError` for a value the
  ## description cannot refuse by itself (`--interest`, `--evidence`).
  result.request.streamMode = parseOutputMode(c.events)
  result.request.passthroughChildStdout = true
  result.request.passthroughChildStderr = true
  result.request.depFilePath = c.depfile
  result.depfileWasExplicit = c.depfile.len > 0
  result.request.eventStreamPath = c.eventStream
  result.request.inlineSiteTables = c.inlineSiteTables
  result.request.exemptImages = c.exemptImage
  result.request.nestedLaunchers = c.nestedLauncher
  result.request.ioUring = if c.ioUring == "allow": iuAllow else: iuRefuse
  # Absent: the request's zero value `{}`, which `normalizeInterest` reads
  # as every category. Given empty: `parseInterestFlag("")`, every category
  # spelt out. Both mean the same to the child (`childEnv`).
  if c.interest.isSome:
    result.request.interest = parseInterestFlag(c.interest.get())
  # Absent: full scope (the request's zero value). Given, even empty: the
  # flag's own decoding, which refuses an empty or unknown scope.
  if c.evidence.isSome:
    result.request.evidenceScope = parseEvidenceScopeFlag(c.evidence.get())
  if c.captureBudget.isSome:
    let raw = c.captureBudget.get().strip()
    var bytes: BiggestInt
    if parseBiggestInt(raw, bytes) != raw.len or raw.len == 0 or bytes <= 0:
      raise newException(ValueError,
        "--capture-budget: expected a positive byte count, got '" & raw & "'")
    result.request.captureBudgetBytes = int64(bytes)
  result.request.captureChildStdio = c.captureStdio
  if c.captureStdioPath.isSome:
    result.request.captureStdioPath = c.captureStdioPath.get()
    result.request.captureChildStdio = true
  result.request.command = c.command

proc fsSnoopCommandOf*(conf: IoMonCommandLine): ParsedFsSnoopCommand =
  ## The command a parsed command line asks for. Raises `ValueError` as
  ## `requestOf` does.
  case conf.command
  of IoMonCommandLineCommand.inspect:
    result.inspectMode = true
    result.inspectPath = conf.inspect.path
    result.inspectFormat = conf.inspect.format
  of IoMonCommandLineCommand.run:
    result = requestOf(conf.run)
  of IoMonCommandLineCommand.call:
    result = requestOf(conf.call)

proc parseFsSnoopArgs*(args: seq[string]): ParsedFsSnoopCommand =
  ## `args` (io-mon's arguments, without the program name) parsed by the
  ## generated parser. Raises clispec's `CliHelpRequest` / `CliUsageError`
  ## for a help request or a command line it rejects, and `ValueError` as
  ## `fsSnoopCommandOf` does.
  fsSnoopCommandOf(IoMonCommandLine.load(args))

proc runFsSnoopCli*(programName: string; args: seq[string];
                    shimLibrary = "";
                    captureTransport = ctUnspecified;
                    transportRecordPath = ""): int =
  ## Runs io-mon's command line `args` (without the program name). Never
  ## raises:
  ##
  ## * a help or completion request is printed on stdout (exit 0);
  ## * a command line the parser rejects is clispec's error block on stderr
  ##   (exit 2);
  ## * `inspect` prints the dependency file (exit 0);
  ## * a run returns the monitored command's exit status;
  ## * any other failure is `<programName>: error: <message>` (exit 1).
  ##
  ## `programName` names the program in that last message only: help and
  ## usage errors name `io-mon`, whose command line this is. A program that
  ## mounts the description under its own command answers help and usage
  ## errors with its own parser before calling this.
  ##
  ## `shimLibrary`, when non-empty, is the monitor shim the run preloads
  ## (`FsSnoopRequest.shimLibrary`): a program that mounts this command line
  ## and starts it on behalf of a build engine passes the shim the engine
  ## chose, and `REPRO_MONITOR_SHIM_LIB` in this process's
  ## environment is then not consulted. Empty keeps the standalone lookup.
  ## `captureTransport` is the run's record transport, chosen the same way
  ## (`FsSnoopRequest.captureTransport`); `ctUnspecified` keeps the
  ## standalone behaviour. `transportRecordPath`, when non-empty, receives
  ## the transport the run actually used (`MonitorResult.captureTransport`,
  ## one word and a newline) once the capture is finished, so the program
  ## that chose the transport can record the one that ran.
  var parsed: ParsedFsSnoopCommand
  try:
    parsed = parseFsSnoopArgs(args)
  except CliHelpRequest as e:
    IoMonCommandLine.printHelp(e)
    return 0
  except CliUsageError as e:
    IoMonCommandLine.printError(e)
    return e.exitCode
  except CatchableError as err:
    stderr.writeLine(programName & ": error: " & err.msg)
    return 1
  try:
    if parsed.inspectMode:
      echo renderMonitorDepFile(parsed.inspectPath, parsed.inspectFormat)
      return 0

    if shimLibrary.len > 0:
      parsed.request.shimLibrary = shimLibrary
    if captureTransport != ctUnspecified:
      parsed.request.captureTransport = captureTransport
    var tempRoot = ""
    if parsed.request.depFilePath.len == 0:
      tempRoot = createLocalTempDir("repro-fs-snoop")
      parsed.request.depFilePath = tempRoot / "evidence.iomon"
    else:
      # A depfile path holds one run's depfile or nothing (docs/usage.md,
      # "`io-mon run`"): the arguments are accepted, so whatever an earlier
      # run left at the path goes now, before the command starts. A run that
      # fails at any later point then leaves no depfile there, never the
      # earlier run's complete one for a consumer to take as this run's. The
      # merge publishes the new one by rename (`writeCanonicalInPlace`).
      clearDepFilePath(parsed.request.depFilePath)
    # A terminating signal sent to this host ends the capture rather than
    # orphaning it (`io_mon/host_termination`). Taken before the spawn, so no
    # signal can end the host between the spawn and naming the root.
    acquireHostTermination()
    var terminatedBy: cint = 0
    try:
      # The CLI is a thin wrapper over the public host API — no duplicated
      # lifecycle. `startMonitor` then `finishMonitor` is exactly what
      # `runMonitored` is; the CLI takes the two halves only to name the
      # spawned root to the termination handler in between. We surface the
      # exit code (the depfile it wrote is inspected out-of-band).
      var handle = startMonitor(parsed.request)
      setHostTerminationTarget(int(handle.rootPid))
      let outcome = finishMonitor(move handle)
      result = outcome.exitCode
      if transportRecordPath.len > 0:
        writeFile(transportRecordPath, $outcome.captureTransport & "\n")
      # A budget hit is presumed to be a defect in the monitor or its
      # transport, not a genuine workload: say so loudly, with the figures.
      if outcome.captureBudget.exceeded:
        stderr.writeLine(programName & ": MONITOR DEFECT: the capture " &
          "exceeded its byte budget (" & $outcome.captureBudget.used &
          " of " & $outcome.captureBudget.budget & " bytes, " &
          $outcome.fragmentCount & " fragments). The edge is incomplete and " &
          "will not be cached. This is presumed to be a defect in io-mon " &
          "(duplicates, a feedback loop, an unbounded retry), not your " &
          "workload; please file an issue with this line.")
    finally:
      terminatedBy = releaseHostTermination()
      if tempRoot.len > 0:
        # Best-effort cleanup. On Windows the monitor shim's lingering
        # handles (file-handle reuse, deferred delete on close) can leave
        # directory entries that the regular ``removeDir`` cannot
        # immediately unlink. Surfacing that as an action failure would mask
        # the monitored command's actual exit status: `removeLocalTempDir`
        # warns and returns instead of raising, and the scratch reclaimer
        # takes what it leaves once this host has exited. The temp
        # directory's contents are evidence-only and never cross-process
        # consumed.
        try:
          removeLocalTempDir(tempRoot)
        except OSError:
          discard
      # Last: the capture is finished and its scratch deleted, so the host
      # now ends the way the sender of the signal asked.
      reraiseHostTermination(terminatedBy)
  except CatchableError as err:
    stderr.writeLine(programName & ": error: " & err.msg)
    result = 1

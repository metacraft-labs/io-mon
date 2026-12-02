## The blessed daemon connection: the one daemon endpoint an agent harness
## names as its own, whose connect (and the harness's client libraries'
## entropy reads) is not a monitor loss.
##
## An agent harness such as Agent Harbor injects tracer libraries into every
## process of a build action, and they talk to the harness's daemon over one
## Unix socket. Without a blessing that connect is an out-of-tree IPC peer, a
## monitor loss, and no record of the action is ever published. The harness
## names the endpoint and its client libraries in `BlessedDaemonEnvVar`:
##
##   endpoint=unix:<absolute socket path>;client=<absolute path>[;client=...]
##
## exactly one endpoint, one to three clients. This module only PARSES the
## value. Whether a given connect is to the blessed endpoint, and whether its
## identity holds (a socket owned by and peered with the action's own uid), is
## decided where the connect happens, in the shim.
##
## A value that does not parse blesses nothing, and is refused whole: a
## blessing exempts evidence, so a partly honoured value would exempt
## something its author did not name.

import std/[options, os, strutils]

const
  BlessedDaemonEnvVar* = "REPRO_MONITOR_BLESSED_DAEMON"
    ## The variable's one spelling. Agent Harbor sets it in its sandboxes and
    ## sessions; nothing else reads or writes it under another name.
  MaxBlessedClients* = 3
    ## One per library the harness injects (Agent Harbor: its command-trace
    ## shim, its sandbox interpose shim and its file-system interpose shim).
  EndpointScheme = "unix:"
  BlessedPinFile* = "blessed-daemon"
    ## The action's blessing, in its fragment directory: written by the
    ## monitor HOST, before it spawns the action's root, from the value the
    ## root will see (`writeBlessedPin`); read by every shim, which honours its
    ## own variable only when it matches. Never written by a shim: a process
    ## that redirected its fragment directory could otherwise pin a blessing
    ## of its own there, while its records still reach the host through the
    ## shared-memory transport. The host creates the directory fresh for each
    ## run, so a fixed name is that run's.
  BlessedPinMaxBytes* = 4096
    ## A pin longer than this is not one the host wrote: unverified.

type
  BlessedDaemon* = object
    endpoint*: string
      ## Absolute path of the daemon's AF_UNIX socket, byte for byte.
    clients*: seq[string]
      ## Absolute paths of the harness's client libraries, in the order given.

  BlessedDaemonParse* = object
    blessed*: Option[BlessedDaemon]
    refusal*: string
      ## Why nothing is blessed; "" when `blessed` is set.

proc blessedPinContent*(value: string): string =
  ## What the pin holds for a variable value: "set:<value>", or "unset" for an
  ## absent or empty variable, so the two can never compare equal.
  if value.len > 0: "set:" & value else: "unset"

const RefusedPinContent* = "refused"
  ## A pin no value matches (neither "set:..." nor "unset"): what a host
  ## running inside another capture pins when the blessing it was asked to
  ## give differs from the enclosing capture's (`hostPinContent`).

proc writeBlessedPinContent*(dir, content: string): bool =
  ## Write `content` as the pin in `dir` (the HOST's call, before the
  ## spawn), readable and writable by the owner only. False when it could
  ## not be written; the shims then find no pin and bless nothing (fail
  ## closed).
  try:
    let path = dir / BlessedPinFile
    writeFile(path, content)
    setFilePermissions(path, {fpUserRead, fpUserWrite})
    true
  except CatchableError:
    false

type BlessedPinRead* = object
  ok*: bool
    ## False when there is no pin to honour: missing, not a regular file,
    ## empty, longer than `BlessedPinMaxBytes`, or unreadable.
  content*: string

when defined(posix):
  import std/posix
  var O_NOFOLLOW_C {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
  var O_NONBLOCK_C {.importc: "O_NONBLOCK", header: "<fcntl.h>".}: cint
  proc openatC(dirFd: cint; path: cstring; flags: cint): cint
    {.importc: "openat", header: "<fcntl.h>", varargs.}
    ## Not in std/posix.

proc readBlessedPinAt*(dirFd: cint): BlessedPinRead =
  ## The pin in the directory open as `dirFd` (`openat`), for a reader that
  ## opened its fragment directory once and opens its fragments through the
  ## same descriptor, so the pin and the records share one directory. Same
  ## rules as `readBlessedPin`. POSIX only.
  when defined(posix):
    let fd = openatC(dirFd, cstring(BlessedPinFile),
      O_RDONLY or O_NOFOLLOW_C or O_NONBLOCK_C or O_CLOEXEC)
    if fd < 0:
      return
    var st: Stat
    if fstat(fd, st) != 0 or not S_ISREG(st.st_mode):
      discard posix.close(fd)
      return
    var buf = newString(BlessedPinMaxBytes + 1)
    var got = 0
    while got < buf.len:
      let n = posix.read(fd, addr buf[got], buf.len - got)
      if n < 0:
        discard posix.close(fd)
        return
      if n == 0:
        break
      got += n
    discard posix.close(fd)
    if got == 0 or got > BlessedPinMaxBytes:
      return
    buf.setLen(got)
    BlessedPinRead(ok: true, content: buf)
  else:
    discard dirFd

proc readBlessedPin*(dir: string): BlessedPinRead =
  ## The pin in `dir`, as the shims read it. Opened without following a
  ## symlink and non-blocking, so a FIFO at the path cannot hang a process's
  ## start; only a regular file counts. Never raises. POSIX only: elsewhere
  ## there is no pin to read (`ok` false).
  when defined(posix):
    let fd = posix.open(cstring(dir / BlessedPinFile),
      O_RDONLY or O_NOFOLLOW_C or O_NONBLOCK_C or O_CLOEXEC)
    if fd < 0:
      return
    var st: Stat
    if fstat(fd, st) != 0 or not S_ISREG(st.st_mode):
      discard posix.close(fd)
      return
    var buf = newString(BlessedPinMaxBytes + 1)
    var got = 0
    while got < buf.len:
      let n = posix.read(fd, addr buf[got], buf.len - got)
      if n < 0:
        discard posix.close(fd)
        return
      if n == 0:
        break
      got += n
    discard posix.close(fd)
    if got == 0 or got > BlessedPinMaxBytes:
      return
    buf.setLen(got)
    BlessedPinRead(ok: true, content: buf)
  else:
    discard dir

proc writeBlessedPin*(dir, value: string): bool =
  ## Write the pin for the variable value `value` into `dir`.
  writeBlessedPinContent(dir, blessedPinContent(value))

proc pinDirFor*(depShm, fragmentDir: string): string =
  ## Where a process finds its action's pin: beside the host's
  ## shared-memory set when it publishes there (the set's shards live in the
  ## host's fragment directory), else in its fragment directory. Either way
  ## the place its records go, so a process that redirects it to a pin of
  ## its own redirects its records away from the host too.
  if depShm.endsWith(".shard0"): parentDir(depShm) else: fragmentDir

proc hostPinContent*(requested, enclosingDepShm,
                     enclosingFragmentDir: string): string =
  ## The pin a monitor host writes for a root given the variable value
  ## `requested`. A host that is itself inside a capture (its own
  ## environment names one) passes the blessing down only when it is the
  ## enclosing capture's: otherwise a descendant could start a host of its
  ## own with a blessing of its own, and its records, folded into the
  ## enclosing capture, would carry `blessed=1` there. On a mismatch, or an
  ## enclosing pin that cannot be read, it pins `RefusedPinContent`, and
  ## nothing below it is blessed.
  let wanted = blessedPinContent(requested)
  let enclosing = pinDirFor(enclosingDepShm, enclosingFragmentDir)
  if enclosing.len == 0:
    return wanted
  let outer = readBlessedPin(enclosing)
  if outer.ok and outer.content == wanted: wanted else: RefusedPinContent

proc refuse(why: string): BlessedDaemonParse =
  BlessedDaemonParse(blessed: none(BlessedDaemon), refusal: why)

proc pathProblem(path: string): string =
  ## "" when `path` may be blessed; otherwise why not.
  if path.len == 0:
    return "an empty path"
  if not path.startsWith('/'):
    return "a path that is not absolute (" & path & ")"
  if '=' in path:
    return "a path containing '=' (" & path & ")"
  for c in ['*', '?', '[']:
    if c in path:
      # Never a pattern: a blessing names one file, so anything a shell or a
      # matcher would expand is refused rather than taken literally.
      return "a path containing the pattern character '" & c & "' (" &
        path & ")"
  ""

proc parseBlessedDaemon*(value: string): BlessedDaemonParse =
  ## Parse the variable's value (see the module comment). Never raises.
  if value.len == 0:
    return refuse("the value is empty")
  var endpoint = ""
  var endpointSeen = 0
  var clients: seq[string] = @[]
  for entry in value.split(';'):
    let eq = entry.find('=')
    if eq <= 0:
      return refuse("an entry without a key (" & entry & ")")
    let key = entry[0 ..< eq]
    let val = entry[eq + 1 .. ^1]
    case key
    of "endpoint":
      inc endpointSeen
      if not val.startsWith(EndpointScheme):
        return refuse("the endpoint is not a unix: socket (" & val & ")")
      endpoint = val[EndpointScheme.len .. ^1]
      let problem = pathProblem(endpoint)
      if problem.len > 0:
        return refuse("the endpoint is " & problem)
    of "client":
      let problem = pathProblem(val)
      if problem.len > 0:
        return refuse("a client is " & problem)
      clients.add(val)
    else:
      return refuse("an unknown key (" & key & ")")
  if endpointSeen != 1:
    return refuse("there must be exactly one endpoint, not " & $endpointSeen)
  if clients.len == 0 or clients.len > MaxBlessedClients:
    return refuse("there must be one to " & $MaxBlessedClients &
      " client entries, not " & $clients.len)
  BlessedDaemonParse(
    blessed: some(BlessedDaemon(endpoint: endpoint, clients: clients)),
    refusal: "")

const StorePrefix = "/nix/store/"

proc clientPackageRoot*(realpath: string): string =
  ## The package a blessed client library belongs to, as a path prefix: for a
  ## library under the Nix store, `/nix/store/<first component>/` of its
  ## realpath. Anywhere else there is no package boundary that can be trusted,
  ## so "" (the client owns only its exact image).
  if not realpath.startsWith(StorePrefix):
    return ""
  let rest = realpath[StorePrefix.len .. ^1]
  let slash = rest.find('/')
  if slash <= 0:
    return ""
  StorePrefix & rest[0 ..< slash] & "/"

proc isClientImage*(imageRealpath: string; clients: openArray[string]): bool =
  ## Whether a loaded image is a blessed client's own: one of the client
  ## images exactly, or under one's package root (`clientPackageRoot`). Both
  ## sides are realpaths. Anything else the program may load too, and its
  ## load is the program's input.
  for c in clients:
    if imageRealpath == c:
      return true
    let root = clientPackageRoot(c)
    if root.len > 0 and imageRealpath.startsWith(root):
      return true
  false

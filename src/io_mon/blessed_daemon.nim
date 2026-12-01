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

import std/[options, strutils]

const
  BlessedDaemonEnvVar* = "REPRO_MONITOR_BLESSED_DAEMON"
    ## The variable's one spelling. Agent Harbor sets it in its sandboxes and
    ## sessions; nothing else reads or writes it under another name.
  MaxBlessedClients* = 3
    ## One per library the harness injects (Agent Harbor: its command-trace
    ## shim, its sandbox interpose shim and its file-system interpose shim).
  EndpointScheme = "unix:"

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

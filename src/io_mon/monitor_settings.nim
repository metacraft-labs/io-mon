## The capture settings of a run are the launcher's
## (docs/contributors/architecture.md, "Launcher settings").
##
## What a process in a monitored tree captures, where its records go and
## which run they belong to were once read by the shim from `REPRO_MONITOR_*`
## variables. A program in the tree sets its children's environment, and a
## library initialiser can change the process's own environment before the
## shim reads it, so those variables could narrow a child's capture while the
## run still graded complete. The launcher now writes the values to ONE file
## before the tree starts, keeps the file's digest, and names the file with
## `REPRO_MONITOR_SETTINGS`. On Linux the shim takes the values from that
## file only, and every process reports the digest of the file it read in its
## process-start record (`SettingsToken`). The launcher's merge grades every
## process that reports another digest, or none, as event loss.
##
## Integrity comes from the digest the launcher holds, not from the file's
## mode: the program runs as the same user and could rewrite the file, but
## not the digest in the launcher's memory.
##
## A NESTED LAUNCHER (an io-mon host started inside the run) writes settings
## of its own, so its tree reports another digest. The enclosing merge accepts
## that digest only when the nested launcher ANNOUNCED it through the
## enclosing shim and the process descends from the announcement
## (`AnnounceToken`; docs/contributors/architecture.md, "Nested launchers").
## The enclosing settings list the launchers allowed to announce, by the
## sha256 of their content (`NestedLaunchersEnvVar`).
##
## The format: a header line, then `NAME=VALUE` lines in `SettingsNames`
## order, one for each variable the launcher set to a non-empty value. A value
## never contains a newline (the writer refuses one). The parser accepts
## exactly what the writer writes and nothing else.
import std/[os, posix, strutils]
import io_mon/sha256
from io_mon/inline_site_table import SiteTableEnv
from io_mon/blessed_daemon import BlessedDaemonEnvVar

const
  SettingsEnvVar* = "REPRO_MONITOR_SETTINGS"
    ## Names the launcher's settings file to the tree.
  SettingsFileName* = "monitor-settings"
    ## The file's name in the run's fragment directory.
  SettingsToken* = "settings"
    ## The process-start token that carries the digest a process used.
  SettingsNone* = "none"
    ## The token's value for a process that found no settings it could use.
  SettingsHeader = "io-mon-settings 1"
  NestedLaunchersEnvVar* = "REPRO_MONITOR_NESTED_LAUNCHERS"
    ## The executables allowed to announce a nested capture: a comma-separated
    ## list of the sha256 of each file's content, the launcher's own first.
  AnnounceToken* = "announce"
    ## On an exec record: the digest of the nested settings the exec enters,
    ## which the enclosing shim accepted from this process's launcher.
  AnnounceRunToken* = "announce-run"
    ## On the same record: the nested run's id (its `REPRO_MONITOR_SESSION`).
  AnnounceStartToken* = "announce-start"
    ## On the same record: the exec'ing process's kernel start time (field 22
    ## of `/proc/self/stat`), which an exec keeps.
  LibraryPathEnvVar* = "REPRO_MONITOR_LIBRARY_PATH"
    ## The `LD_LIBRARY_PATH` the launcher gave the tree (absent when none). A
    ## nested launcher must have started with exactly this value: a library
    ## path the program chose can swap the libraries of a listed executable
    ## whose own content still matches.
  SettingsNames* = [
    "REPRO_MONITOR_FRAGMENT_DIR", "REPRO_MONITOR_SESSION",
    "REPRO_MONITOR_DEP_SHM", "REPRO_MONITOR_APP_ID",
    "REPRO_MONITOR_SHIM_LIB", "REPRO_MONITOR_INTEREST",
    "REPRO_MONITOR_EVIDENCE", "REPRO_MONITOR_COLLECTION_EVIDENCE",
    "REPRO_MONITOR_IO_URING", SiteTableEnv, BlessedDaemonEnvVar,
    NestedLaunchersEnvVar, LibraryPathEnvVar]
    ## Every variable whose value the shim takes from the settings. The
    ## per-exec generation (`REPRO_MONITOR_EXEC_GEN`) is not a run setting.

type
  LauncherSettings* = object
    ok*: bool              ## The file was read and is exactly what a launcher writes.
    problem*: string       ## Why not, when `ok` is false.
    digest*: string        ## sha256 of the file's bytes, hex; "" unless `ok`.
    values: array[SettingsNames.len, string]

proc nameIndex(name: string): int {.raises: [].} =
  for i, known in SettingsNames:
    if known == name:
      return i
  -1

proc value*(s: LauncherSettings; name: string): string {.raises: [].} =
  ## The launcher's value for `name`, or "" (unset, or not a setting).
  let i = nameIndex(name)
  if i >= 0: s.values[i] else: ""

proc settingsDigest*(text: string): string {.raises: [].} =
  sha256Hex(sha256(text))

proc renderSettings*(lookup: proc (name: string): string): string =
  ## The file's bytes for the values `lookup` gives (an empty value is left
  ## out). Raises ValueError for a value with a newline.
  result = SettingsHeader & "\n"
  for name in SettingsNames:
    let v = lookup(name)
    if v.len == 0:
      continue
    if '\n' in v or '\r' in v:
      raise newException(ValueError, name & " contains a line break")
    result.add name & "=" & v & "\n"

proc parseSettings*(text: string): LauncherSettings {.raises: [].} =
  ## Exactly the format `renderSettings` writes: anything else is refused.
  if not text.startsWith(SettingsHeader & "\n"):
    return LauncherSettings(problem: "not a settings file")
  var last = -1
  var pos = SettingsHeader.len + 1
  while pos < text.len:
    let eol = text.find('\n', pos)
    if eol < 0:
      return LauncherSettings(problem: "unterminated line")
    let line = text[pos ..< eol]
    pos = eol + 1
    let eq = line.find('=')
    if eq <= 0:
      return LauncherSettings(problem: "malformed line")
    let i = nameIndex(line[0 ..< eq])
    # In `SettingsNames` order, each at most once: the writer's order.
    if i <= last:
      return LauncherSettings(problem: "unknown, repeated or misordered setting")
    if eq + 1 >= line.len:
      return LauncherSettings(problem: "empty setting")
    result.values[i] = line[eq + 1 .. ^1]
    last = i
  result.ok = true
  result.digest = settingsDigest(text)

proc readSettings*(path: string): LauncherSettings {.raises: [].} =
  ## The settings in the file at `path`. Not `ok` when there is no path, no
  ## file, or the file is not exactly what a launcher writes.
  if path.len == 0:
    return LauncherSettings(problem: "no settings named")
  var text: string
  try:
    text = readFile(path)
  except CatchableError:
    return LauncherSettings(problem: "unreadable")
  parseSettings(text)

var O_NOFOLLOW_S {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

proc contentSha256*(fd: cint): string {.raises: [].} =
  ## The sha256 (hex) of the regular file open at `fd`, read from its start;
  ## "" when it is not a regular file, cannot be read, or changed while it
  ## was read (its stat identity before and after differ).
  var before, after: Stat
  if fstat(fd, before) != 0 or not S_ISREG(before.st_mode):
    return ""
  var state = initSha256()
  var buf = newSeq[byte](1 shl 16)
  var offset = 0
  while true:
    let n = pread(fd, addr buf[0], buf.len, Off(offset))
    if n < 0:
      return ""
    if n == 0:
      break
    state.update(buf.toOpenArray(0, n - 1))
    offset += n
  if fstat(fd, after) != 0 or before.st_dev != after.st_dev or
      before.st_ino != after.st_ino or before.st_size != after.st_size or
      before.st_mtim.tv_sec != after.st_mtim.tv_sec or
      before.st_mtim.tv_nsec != after.st_mtim.tv_nsec or
      before.st_ctim.tv_sec != after.st_ctim.tv_sec or
      before.st_ctim.tv_nsec != after.st_ctim.tv_nsec or
      offset != int(after.st_size):
    return ""
  sha256Hex(state.finish())

proc fileContentSha256*(path: string): string {.raises: [].} =
  ## `contentSha256` of the file at `path` (links followed), or "".
  let fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
  if fd < 0:
    return ""
  result = contentSha256(fd)
  discard posix.close(fd)

proc fileIdentity*(path: string): string {.raises: [].} =
  ## Device, inode, size and modification time of the file at `path` (links
  ## followed), or "": a cache key for `fileContentSha256`.
  var st: Stat
  if posix.stat(cstring(path), st) != 0:
    return ""
  $st.st_dev.uint64 & ":" & $st.st_ino.uint64 & ":" & $int64(st.st_size) &
    ":" & $int64(st.st_mtim.tv_sec) & "." & $int64(st.st_mtim.tv_nsec)

proc initialEnvironment*(name: string): tuple[ok: bool, value: string]
    {.raises: [].} =
  ## The value `name` had when this process started, from
  ## `/proc/self/environ` (the exec's own environment block, which `setenv`
  ## and `putenv` do not change). `ok` is false when the block cannot be read.
  var data: string
  try:
    data = readFile("/proc/self/environ")
  except IOError, OSError:
    return (false, "")
  let prefix = name & "="
  for entry in data.split('\0'):
    if entry.startsWith(prefix):
      return (true, entry[prefix.len .. ^1])
  (true, "")

proc listsLauncher*(launchers, digest: string): bool {.raises: [].} =
  ## Whether `digest` is one of the comma-separated `launchers`.
  if digest.len != 64:
    return false
  for entry in launchers.split(','):
    if entry == digest:
      return true
  false

proc writeSettingsFile*(fragmentDir: string;
                        lookup: proc (name: string): string):
                          tuple[path, digest: string] =
  ## Write the run's settings into its fragment directory, created
  ## exclusively and mode 0400, before the tree starts. Returns the path
  ## to name with `SettingsEnvVar` and the digest to check against.
  let text = renderSettings(lookup)
  let path = fragmentDir / SettingsFileName
  let fd = posix.open(cstring(path),
    O_WRONLY or O_CREAT or O_EXCL or O_CLOEXEC or O_NOFOLLOW_S, Mode(0o400))
  if fd < 0:
    raiseOSError(osLastError(), "cannot create " & path)
  var at = 0
  try:
    while at < text.len:
      let n = posix.write(fd, unsafeAddr text[at], text.len - at)
      if n <= 0:
        raiseOSError(osLastError(), "cannot write " & path)
      at += n
  finally:
    discard posix.close(fd)
  (path, settingsDigest(text))

## Linux: a stdio (`fopen`) open must be recorded on every access side its mode
## actually grants, as a RECORD KIND — not encoded in a free-text `detail`.
##
## The Linux shim hooks `fopen`/`fopen64` by symbol (unlike macOS, which
## body-patches `open` and therefore classifies from the real `O_*` flags). Its
## classification used to be a single either/or —
## `if modeLooksReadable(mode): moFileOpen else: moFileWrite` — and
## `modeLooksReadable` answers true for any mode containing `+`. So `"w+"`,
## which CREATES AND TRUNCATES, took the readable arm and produced no write-side
## record at all: the only surviving trace of the write was the string
## `detail="stdio:w+"`.
##
## That is a classification defect with a consumer consequence, not a cosmetic
## one. reprobuild separates an action's inputs from its outputs by record kind;
## `mrFileOpen` sits on the input side. A gcc-produced object file — `as` opens
## it `"w+"` — was therefore recorded as an input, or as nothing, while
## `mcapFileCreate` and `mcapFileTruncate` were advertised Linux capabilities.
##
## Each mode below is exercised by a REAL C program calling the real `fopen`
## under the real shim. The modes are enumerated one at a time (rather than
## inferred from one compiler run) because a single workload only exercises the
## mode it happens to use: a `"w+"`-only workload leaves the plain `"w"` and
## `"a"` paths unverified, and a mutation there survives silently.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc canonical(path: string): string =
  try: expandFilename(path)
  except OSError, IOError: path

proc stdioMode(detail: string): string =
  ## A stdio record's `detail` is `stdio:<mode>` plus the per-run scope token
  ## `mergeFragments` needs (`stdio:w run=1789…-757108-1`). Strip the token.
  let cut = detail.find(" run=")
  if cut < 0: detail else: detail[0 ..< cut]

suite "io-mon Linux stdio mode classification":
  let work = getTempDir() / ("io-mon-stdio-mode-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let cc = getEnv("CC", "cc")
  let shimBuild = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  checkpoint(shimBuild.output)
  require shimBuild.code == 0
  let shimLib = findShimLibrary()

  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  # One program, one mode, one path — so a captured record is unambiguously
  # attributable to the mode under test.
  const appSource = """
#include <stdio.h>
int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], argv[2]);
  if (f == NULL) { perror("fopen"); return 1; }
  fputs("x", f);
  fclose(f);
  return 0;
}
"""
  let app = work / "stdio_app"
  writeFile(work / "stdio_app.c", appSource)
  let built = run(cc, @[work / "stdio_app.c", "-o", app])
  checkpoint(built.output)
  require built.code == 0

  proc recordsFor(bin, mode, tag: string; preCreate: bool):
      tuple[records: seq[MonitorRecord]; code: int] =
    let target = work / ("target-" & tag & ".bin")
    removeFile(target)
    if preCreate:
      # `"r+"` requires the file to exist; creating it first keeps the case
      # about classification rather than about a failed open.
      writeFile(target, "seed")
    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let depfile = work / ("stdio-" & tag & ".iomon")
    let res = run(snoopBin,
      @["run", "--depfile", depfile, "--", bin, target, mode], childEnv)
    checkpoint("mode " & mode & ": " & res.output)
    require res.code == 0
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    let want = canonical(target)
    result.records = dep.records
      .filterIt(it.path.len > 0 and canonical(it.path) == want)
    result.code = res.code

  proc kindsFor(mode, tag: string; preCreate: bool):
      tuple[kinds: seq[MonitorRecordKind]; code: int] =
    let got = recordsFor(app, mode, tag, preCreate)
    (got.records.mapIt(it.kind).deduplicate, got.code)

  test "\"w\" (create+truncate) records a write":
    let got = kindsFor("w", "w", preCreate = false)
    checkpoint($got.kinds)
    check mrFileWrite in got.kinds

  test "\"a\" (create+append) records a write":
    let got = kindsFor("a", "a", preCreate = false)
    checkpoint($got.kinds)
    check mrFileWrite in got.kinds

  test "\"w+\" records BOTH a write and an open — this is the regression":
    # The mode gcc's `as` uses for its object file, and the exact case the old
    # either/or classification got wrong: readable (because of the `+`), so the
    # readable arm won and the create+truncate was never recorded as a write.
    let got = kindsFor("w+", "wplus", preCreate = false)
    checkpoint($got.kinds)
    check mrFileWrite in got.kinds
    check mrFileOpen in got.kinds

  test "\"r+\" (update an existing file) records BOTH":
    let got = kindsFor("r+", "rplus", preCreate = true)
    checkpoint($got.kinds)
    check mrFileWrite in got.kinds
    check mrFileOpen in got.kinds

  test "\"r\" (read-only) records an open and NOT a write":
    # The over-correction guard. Without it, "every mode yields a write" would
    # satisfy every assertion above, and the classification would be just as
    # useless in the other direction.
    let got = kindsFor("r", "r", preCreate = true)
    checkpoint($got.kinds)
    check mrFileOpen in got.kinds
    check mrFileWrite notin got.kinds

  # -------------------------------------------------------------------------
  # A `FILE*` is not an observation.
  #
  # `recordFopen` used to store `cast[int64](stream)` in `record.result`: the raw
  # stdio handle, a per-process HEAP ADDRESS, in a field that is part of the
  # dependency identity. On `mrFileOpen` (path-scoped) the set encoder happened
  # to reduce `result` to success/failure and the address never reached the key —
  # laundered by an arm written for descriptor numbers. On `mrFileWrite`
  # (process-scoped) nothing normalised it, so the address travelled into the
  # depfile: an ASLR-dependent value in a file that is supposed to be
  # reproducible, and one element per `fopen` call instead of one per fact.
  # -------------------------------------------------------------------------

  test "a stdio record carries a success code, NOT the FILE* address":
    for (mode, tag, preCreate) in [("w", "ptr-w", false), ("r", "ptr-r", true),
                                   ("w+", "ptr-wplus", false)]:
      let got = recordsFor(app, mode, tag, preCreate)
      var stdioRecords = 0
      for r in got.records:
        if r.detail.startsWith("stdio:"):
          inc stdioRecords
          checkpoint("mode " & mode & " kind " & $r.kind &
            " result=" & $r.result)
          # A `FILE*` on x86-64 Linux is a heap address: large and positive. A
          # success code is 0. Anything else here is a pointer that escaped.
          check r.result == 0
      check stdioRecords > 0
    echo "stdio records across 3 modes carry result=0 (no FILE*)"

  test "two fopens of one path publish ONE stdio write, not one per handle":
    # Two handles held open SIMULTANEOUSLY, so glibc cannot hand back the same
    # `FILE*` twice. Before `recordFopen` stopped storing it, the two records differed only in that address
    # and reached the depfile as two elements — deduping nothing while looking as
    # if it had. They are the same fact and must arrive once.
    const twiceSource = """
#include <stdio.h>
int main(int argc, char **argv) {
  FILE *a = fopen(argv[1], argv[2]);
  FILE *b = fopen(argv[1], argv[2]);
  if (a == NULL || b == NULL) { perror("fopen"); return 1; }
  if (a == b) { fprintf(stderr, "same FILE* twice\n"); return 2; }
  fclose(a);
  fclose(b);
  return 0;
}
"""
    let twiceApp = work / "stdio_twice"
    writeFile(work / "stdio_twice.c", twiceSource)
    let builtTwice = run(cc, @[work / "stdio_twice.c", "-o", twiceApp])
    checkpoint(builtTwice.output)
    require builtTwice.code == 0

    let got = recordsFor(twiceApp, "w", "twice", preCreate = false)
    # `detail` carries the per-run scope token (`stdio:w run=<id>`), so match the
    # mode prefix rather than the whole string — an equality test here found
    # ZERO records in both arms and would have reddened for the wrong reason.
    let stdioWrites = got.records.filterIt(
      it.kind == mrFileWrite and stdioMode(it.detail) == "stdio:w")
    checkpoint($stdioWrites)
    echo "two simultaneous fopen(\"w\") handles -> ",
      stdioWrites.len, " stdio write record(s)"
    # POSITIVE CONTROL for the filter: the write side is recorded at all, so a
    # `0` here is a broken filter and not a passing dedup.
    check got.records.anyIt(it.kind == mrFileWrite)
    check stdioWrites.len == 1

  # -------------------------------------------------------------------------
  # A FAILED `fopen` is a failed open, not a successful one.
  #
  # `recordFopen` used to write `result = 0` whether or not `fopen` returned a
  # stream. A `fopen` of a file that does not exist — a compiler looking for an
  # optional `nim.cfg` in every parent directory — was therefore recorded as
  # `mrFileOpen result=0`, indistinguishable from a successful open, while a
  # failed `open`/`openat` of the same path carries a negative result. A
  # consumer that reads every successful `mrFileOpen` as a read of an existing
  # file had to refuse the whole capture.
  #
  # The fixture here never fails: it reports `fopen`'s answer on stdout and exits
  # 0, so the capture is about the record and not about the exit status.
  # -------------------------------------------------------------------------

  const probeSource = """
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  /* argv[3] == "close-stdin": free descriptor 0 first, so a SUCCESSFUL fopen
     gets fd 0 -- the legal descriptor the old encoding was afraid to drop. */
  if (argc > 3 && strcmp(argv[3], "close-stdin") == 0) close(0);
  FILE *f = fopen(argv[1], argv[2]);
  if (f == NULL) { printf("fopen-failed\n"); return 0; }
  printf("fopen-fd=%d\n", fileno(f));
  fclose(f);
  return 0;
}
"""
  let probeApp = work / "stdio_probe"
  writeFile(work / "stdio_probe.c", probeSource)
  let builtProbe = run(cc, @[work / "stdio_probe.c", "-o", probeApp])
  checkpoint(builtProbe.output)
  require builtProbe.code == 0

  proc probeRecords(target, mode, tag: string; evidence = "";
                    closeStdin = false):
      tuple[records: seq[MonitorRecord]; output: string] =
    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let depfile = work / ("probe-" & tag & ".iomon")
    removeFile(depfile)
    var args = @["run", "--depfile", depfile]
    if evidence.len > 0: args.add @["--evidence", evidence]
    args.add @["--", probeApp, target, mode]
    if closeStdin: args.add "close-stdin"
    let res = run(snoopBin, args, childEnv)
    checkpoint("probe " & tag & ": " & res.output)
    require res.code == 0
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    # The path does not exist, so `canonical` cannot resolve it; the shim
    # records the absolute path it resolved against the cwd, which `target`
    # already is.
    result.records = dep.records.filterIt(
      it.path == target or (it.path.len > 0 and canonical(it.path) == target))
    result.output = res.output

  test "a failed fopen(\"r\") is recorded with a NEGATIVE result":
    let missing = canonical(work) / "no-such-nim.cfg"
    removeFile(missing)
    let got = probeRecords(missing, "rbe", "missing-r")
    require "fopen-failed" in got.output
    let stdio = got.records.filterIt(it.detail.startsWith("stdio:"))
    for r in stdio:
      checkpoint($r.kind & " result=" & $r.result & " detail=" & r.detail)
    # POSITIVE CONTROL: the attempt is still recorded — the path is evidence
    # that the program looked — so an empty list is a broken capture, not a pass.
    check stdio.len > 0
    check stdio.anyIt(it.kind == mrFileOpen)
    for r in stdio:
      check r.result < 0
    # And under the same rules as a failed `open`: the reads-only predicate
    # classifies it as an absence.
    for r in stdio.filterIt(it.kind == mrFileOpen):
      check recordIsFailedExistenceLookup(r)

  test "a failed fopen(\"w\") records no write: nothing was created":
    let missing = canonical(work) / "no-such-dir" / "out.o"
    removeDir(work / "no-such-dir")
    let got = probeRecords(missing, "w", "missing-w")
    require "fopen-failed" in got.output
    let stdio = got.records.filterIt(it.detail.startsWith("stdio:"))
    for r in stdio:
      checkpoint($r.kind & " result=" & $r.result & " detail=" & r.detail)
    check stdio.len > 0
    check not stdio.anyIt(it.kind == mrFileWrite)
    for r in stdio:
      check r.kind == mrFileOpen
      check r.result < 0
      # The attempt was a write-side open, as a failed `open(O_WRONLY|O_CREAT)`
      # is classified.
      check r.observationKind == moFileWrite

  test "reads-only drops a failed fopen and keeps a successful one on fd 0":
    let missing = canonical(work) / "absent-reads-only.cfg"
    removeFile(missing)
    let dropped = probeRecords(missing, "rbe", "ro-missing",
                               evidence = "reads-only")
    require "fopen-failed" in dropped.output
    checkpoint($dropped.records)
    check not dropped.records.anyIt(it.detail.startsWith("stdio:"))

    # THE CASE THE OLD ENCODING WAS PROTECTING: a successful `fopen` whose
    # stream sits on descriptor 0. It must survive the reads-only gate.
    let present = canonical(work) / "present-fd0.cfg"
    writeFile(present, "seed")
    let kept = probeRecords(present, "rbe", "ro-fd0",
                            evidence = "reads-only", closeStdin = true)
    # POSITIVE CONTROL that the case was really exercised: fd 0 was handed out.
    require "fopen-fd=0" in kept.output
    let stdio = kept.records.filterIt(it.detail.startsWith("stdio:"))
    checkpoint($stdio)
    check stdio.anyIt(it.kind == mrFileOpen and it.result >= 0)

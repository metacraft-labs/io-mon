## A growth failure in the shared-memory dependency set, or an element in it
## that the host cannot decode, grades the capture incomplete.
##
## WHY. On Linux the shim publishes every record into the edge's
## shared-memory set (nim-shm-gset). When the set cannot take an element, it
## bumps shard0's growth-failure counter instead of dropping it silently: an
## OOM growth failure, or an element published with `emitNoGrow`, the shim's
## descriptor-free loss channel, that shard0 could not take. The set then
## lacks an element a producer had. io-mon's consumer used to print that to
## stderr only, so the depfile still read `mcComplete`.
##
## WHAT THIS TEST GRADES. The monitored command is a small producer that
## attaches to the set the monitor named (`REPRO_MONITOR_DEP_SHM`) and fills
## shard0 through `emitNoGrow` until it reports `emSaturated`, i.e. until the
## counter is bumped. The capture must carry a `dep-set growth failed` loss
## and must not be complete. A control producer publishes one real record and
## stops: its capture holds the record, has no such loss and is complete.
##
## AN ELEMENT THE HOST CANNOT DECODE. `unknown` publishes the control's record
## with a kind one past the newest this build knows, as a shim newer than the
## host would. The host used to skip it without a word and grade the capture
## complete. It must carry a loss that says so, and must not be complete.
##
## Linux only: the set is the Linux shim's transport.
##
## Mocks: none. Real CLI, real shim, real set; the producer is the real
## nim-shm-gset producer API, standing in for a shim whose loss element did
## not fit.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import io_mon/shm/dep_set_policy
import build_test_shim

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

const producerSource = """
import std/[os, strutils]
import shm_gset/transport
import io_mon/types
import io_mon/shm/[dep_queue, dep_set_policy]

# argv[1]: "fill" publishes until shard0 is full (the counter is bumped),
# "one" publishes a single record, "unknown" the same with an unknown kind.
let path = getEnv("REPRO_MONITOR_DEP_SHM")
var p = attachProducerT(path, IoMonKey)
if not p.available: quit(3)
let mode = paramStr(1)
if mode != "fill":
  var buf: array[4096, byte]
  let n = encodeDepRecordIdentity(MonitorRecord(kind: mrPathProbe,
    observationKind: moPathProbe, path: "/dep-set-test-record",
    probeResult: prExistingFile,
    detail: "run=" & getEnv("REPRO_MONITOR_SESSION")), buf)
  if n <= 0: quit(6)
  if mode == "unknown":
    let kind = uint16(ord(high(MonitorRecordKind)) + 1)
    buf[0] = byte(kind and 0xff)
    buf[1] = byte(kind shr 8)
  let published = p.emitNoGrow(buf.toOpenArray(0, n - 1))
  p.detach()
  quit(if published == emInserted: 0 else: 4)
var saturated = false
for i in 0 ..< 1_000_000:
  let s = "growth-failure-test-" & $i & "-" & repeat('x', 200)
  case p.emitNoGrow(s.toOpenArrayByte(0, s.high))
  of emSaturated:
    saturated = true
    break
  of emInserted, emExists: discard
  else: quit(4)
p.detach()
quit(if saturated: 0 else: 5)
"""

suite "io-mon Linux: dependency-set growth failure":
  test "t_dep_set_growth_failure_grades_the_capture_incomplete":
    when not defined(linux):
      skip()   # the set is the Linux shim's transport
    else:
      let work = expandFilename(getTempDir()) /
        ("io-mon-growth-failure-" & $getCurrentProcessId())
      removeDir(work)
      createDir(work)
      let shimLib = buildPrivateLinuxShim(repoRoot)
      let snoopBin = work / "io-mon"
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
      let gsetSrc = getEnv("SHM_GSET_SRC",
        repoRoot.parentDir() / "nim-shm-gset" / "src")
      let producer = work / "producer"
      writeFile(producer & ".nim", producerSource)
      let built = run("nim", @["c", "--hints:off", "--warnings:off",
        "--threads:on", "--path:" & gsetSrc, "--path:" & (repoRoot / "src"),
        "--nimcache:" & (work / "nc"),
        "--out:" & producer, producer & ".nim"])
      checkpoint(built.output)
      check built.code == 0

      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env.del("LD_PRELOAD")
      env.del("REPRO_MONITOR_DEP_SHM_DISABLE")
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib

      for mode in ["one", "fill", "unknown"]:
        checkpoint("mode: " & mode)
        let depfile = work / (mode & ".iomon")
        let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
          producer, mode], env)
        checkpoint(cap.output)
        check cap.code == 0
        let dep = readMonitorDepFile(depfile)
        let growthLoss = dep.records.anyIt(it.kind == mrEventLoss and
          it.detail.startsWith("dep-set growth failed"))
        let unreadLoss = dep.records.anyIt(it.kind == mrEventLoss and
          it.detail.startsWith("dep-set held 1 element(s)"))
        for r in dep.records:
          if r.kind == mrEventLoss:
            checkpoint("event-loss " & r.detail)
        checkpoint("growth loss: " & $growthLoss & ", completeness: " &
          $dep.completeness)
        if mode == "fill":
          check growthLoss
          check dep.completeness != mcComplete
        elif mode == "unknown":
          check not growthLoss
          check unreadLoss
          check dep.completeness != mcComplete
        else:
          check not growthLoss
          check not unreadLoss
          check dep.records.anyIt(it.path == "/dep-set-test-record")
          check dep.completeness == mcComplete
      removeDir(work)

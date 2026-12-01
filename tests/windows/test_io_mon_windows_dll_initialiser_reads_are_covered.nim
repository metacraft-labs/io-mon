## test_io_mon_windows_dll_initialiser_reads_are_covered — a file that a
## statically imported DLL's initialiser reads is either recorded, or the
## capture says it could not see it.
##
## THE PROPERTY. `docs/contributors/architecture.md`: "Every uncertainty
## downgrades to `mcIncomplete`." An input the monitor cannot see makes the
## capture `mcIncomplete`, or is declared as an input-channel capability gap so
## a consumer can tell the capture does not cover it.
##
## WHAT THIS TEST PROVOKES. A monitored grandchild is injected through the
## Windows entry-point park (nim-stackable-hooks `platform-primitives.md`,
## "Windows Entry-Point Park"), which lets the child's loader run every static
## import's `DLL_PROCESS_ATTACH` before the shim is injected. Here the
## grandchild statically imports a DLL whose `DllMain(DLL_PROCESS_ATTACH)`
## opens and reads a marker file, and prints a value derived from it. The
## capture must name the marker file as an open or a read, be `mcIncomplete`,
## or carry an input-channel capability gap.
##
## CONTROL. The same executable with the initialiser's read switched off and
## the marker read from `main` instead: the read is recorded today. That shows
## the fixture, the grandchild injection and the path matching all work, and
## the failure is about when the read happens.
##
## EXPECTED-FAILURE STATUS. On the current head the initialiser case grades
## `mcComplete` with no record of the marker and no input gap, so the
## defect is present. The case is a strict expected failure
## (`tests/helpers/expected_failure.nim`): it is green while `checkFixed` fails
## and every fixture `check` holds, and it turns the suite red with UNEXPECTED
## PASS once the fix makes `checkFixed` hold. The fix then renames
## `expectedFailure` to `test` and `checkFixed` to `check`, weakening nothing.
##
## NOT COVERED: the same read from a TLS callback of the executable.
##
## NO MOCKS. The real shim (`build/lib/librepro_monitor_shim.dll`, built by
## `scripts/build_shim.sh` as CI does), `runMonitored`, a gcc-built DLL and
## importer, and the real Windows loader.

import descendant_guard_expectations
import std/[os, osproc, sequtils, streams, strutils, tempfiles, unittest]

import io_mon
import expected_failure

const
  SpawnArg = "--spawn-importer"
  MarkerName = "iomon-dll-init-marker.txt"
  MarkerEnv = "IOMON_DLL_INIT_MARKER"

let BuiltShim = currentSourcePath.parentDir.parentDir.parentDir / "build" /
  "lib" / "librepro_monitor_shim.dll"

const dllSource = """
#include <windows.h>
static int g_value = -1;
__declspec(dllexport) int marker_value(void) { return g_value; }
BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
  (void)inst; (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("IOMON_DLL_INIT_MARKER", path, sizeof path);
    if (n > 0 && n < sizeof path) {
      HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                             OPEN_EXISTING, 0, NULL);
      if (h != INVALID_HANDLE_VALUE) {
        unsigned char b = 0; DWORD got = 0;
        if (ReadFile(h, &b, 1, &got, NULL) && got == 1) g_value = b;
        CloseHandle(h);
      }
    }
  }
  return TRUE;
}
"""

const importerSource = """
#include <stdio.h>
#include <windows.h>
__declspec(dllimport) int marker_value(void);
int main(int argc, char **argv) {
  int from_main = -1;
  if (argc > 1) {                      /* control: read the marker from main */
    HANDLE h = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
      unsigned char b = 0; DWORD got = 0;
      if (ReadFile(h, &b, 1, &got, NULL) && got == 1) from_main = b;
      CloseHandle(h);
    }
  }
  printf("dllmain=%d main=%d\n", marker_value(), from_main);
  return 0;
}
"""

# The monitored root: it starts the importer as its own child, so the importer
# is a grandchild of the launcher and is injected through the entry-point park.
if paramCount() >= 2 and paramStr(1) == SpawnArg:
  let args = if paramCount() >= 3: @[paramStr(3)] else: @[]
  let child = execProcess(paramStr(2), args = args,
    options = {poStdErrToStdOut})
  stdout.write(child)
  quit(0)

proc run(cmd: string; args: seq[string]; dir: string): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, workingDir = dir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc namesMarker(records: seq[MonitorRecord]): bool =
  records.anyIt((it.kind == mrFileOpen or it.kind == mrFileRead) and
    it.path.toLowerAscii.endsWith(MarkerName.toLowerAscii))

proc hasInputGap(records: seq[MonitorRecord]): bool =
  records.anyIt(it.kind == mrCapabilityGap and
    parseGapDetail(it.detail).inputChannel)

suite "Windows: reads made by a static import's DLL initialiser":
  let work = createTempDir("io-mon-", "-dllinit")
  require fileExists(BuiltShim)
  putEnv("REPRO_MONITOR_SHIM_LIB", BuiltShim)

  let cc = getEnv("CC", "gcc")
  writeFile(work / "marker_init.c", dllSource)
  writeFile(work / "importer.c", importerSource)
  let dll = run(cc, @["-shared", "-o", "marker_init.dll", "marker_init.c",
    "-Wl,--out-implib,libmarker_init.a"], work)
  checkpoint("dll: " & dll.output)
  require dll.code == 0
  let exe = run(cc, @["-o", "importer.exe", "importer.c", "-L.", "-lmarker_init"],
    work)
  checkpoint("importer: " & exe.output)
  require exe.code == 0
  let importer = work / "importer.exe"

  let marker = work / MarkerName
  writeFile(marker, "M")              # 'M' == 77

  proc capture(tag: string; initRead: bool): tuple[dep: MonitorDepFile; output: string] =
    if initRead: putEnv(MarkerEnv, marker) else: delEnv(MarkerEnv)
    var command = @[getAppFilename(), SpawnArg, importer]
    if not initRead: command.add marker
    let monitored = runMonitored(FsSnoopRequest(
      command: command, depFilePath: work / (tag & ".iomon"),
      captureChildStdio: true, captureStdioPath: work / (tag & ".out")))
    delEnv(MarkerEnv)
    doAssert monitored.exitCode == 0, tag & ": monitored root failed"
    let output = readFile(work / (tag & ".out")).strip()
    let dep = subsystemEvidence(monitored)
    echo "  ", tag, ": ", output, " completeness=", dep.completeness,
      " marker-recorded=", namesMarker(dep.records),
      " input-gap=", hasInputGap(dep.records)
    (dep, output)

  test "control: the marker read from main is recorded":
    let (dep, output) = capture("main-read", initRead = false)
    check "main=77" in output
    check namesMarker(dep.records)

  expectedFailure "the marker read by DllMain is recorded, or the capture says it is not covered":
    let (dep, output) = capture("dllmain-read", initRead = true)
    # Anti-vacuity: the initialiser really read the file.
    check "dllmain=77" in output
    checkFixed namesMarker(dep.records) or dep.completeness == mcIncomplete or
      hasInputGap(dep.records)

  try: removeDir(work)
  except OSError: discard

reportExpectedFailures()

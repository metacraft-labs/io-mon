# Every Linux capture of rustc is incomplete: its driver library's raw syscall sites are patched after start-up code has run

|             |                                                                                                                                                         |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | fixed, see "Resolution"                                                                                                                                 |
| Recorded    | 2026-12-28                                                                                                                                              |
| Severity    | high: a build engine that reuses only complete captures never reuses a rustc action                                                                     |
| Observed in | io-mon `agents` `1248b9e7bfe0` and `0bc2eb046223`, x86-64 Linux, glibc 2.42, nixpkgs' rustc 1.94.1. Not at `b6b4b79f9ea5` (see "Why the old one passed") |
| Area        | `src/io_mon/shim/linux_preload.nim`, `src/io_mon/hooks/linux_preload_runtime.nim`, `src/io_mon/hooks/linux_library_initializers.nim`                    |

**Before you move a consumer's io-mon pin past `b6b4b79f9ea5`:** if the consumer
builds Rust on Linux, move it to a revision that contains the fix, not to one in
between.

## Observed

`io-mon run -- rustc --emit=metadata --crate-type=lib c.rs`, with rustc from the
Nix store on the C runtime io-mon itself runs on, ends `mcIncomplete` with one
event loss, in every run (2 of 2 at each revision):

    library raw syscall sites patched after the library's initializers ran:
    18 site(s) were live unrecorded while 9 object(s) ran an initializer the
    toolchain did not supply or an IFUNC resolver; first: DT_INIT_ARRAY entry
    an unnamed function at 0x431c000 is not a toolchain initializer
    (.../lib/librustc_driver-eef3251e60620f6f.so) (startup)

All 18 sites are in `librustc_driver`: with that one file listed
(`--exempt-image`) the loss is gone, and with every other loaded library listed
instead it stays.

The rule itself works as designed (docs/contributors/architecture.md, Linux,
"Library initializers"). rustc's start-up closure holds nine libraries with
initializers of their own, among them `librustc_driver`, libLLVM and libstdc++,
and the shim cannot tell whether one of them reached a site.

## Listing the library is not a remedy

`--exempt-image` makes the capture complete by leaving the library's raw calls
untrapped. The 18 sites include `statx`, `readlinkat` and `getdents64`, whose
results can be inputs. A capture that lists `librustc_driver` can therefore be
`mcComplete` without an input rustc read. (Read from the disassembly; no capture
that lost such a record has been produced.)

## Why the old one passed

At `b6b4b79f9ea5` the scan skipped every image under `/nix/store`, so these
sites were never patched and never reported. Its rustc captures were graded
complete with the same calls unrecorded.

## Expected

- A capture of rustc is `mcComplete`, and the raw calls of its libraries are
  recorded.
- An initializer that does reach an unpatched site still makes the capture
  incomplete.

## Resolution

The shim is linked `-z initfirst`, so glibc initialises it before every other
start-up object and it patches the libraries' sites before any of their
initializers runs (docs/contributors/architecture.md, Linux, "Library
initializers", "The shim first"). It checks that it really was first, and keeps
the old rule when it was not: beside another object that asks for the first
place, when it is loaded late, or when it was linked by `zig cc`, which has no
such flag (`-d:ioMonLinkerLacksInitFirst`).

It also gives up the first place when the executable or another library stands
in for a libc function it calls, such as a hook library or a sanitizer: that
object is not set up yet, and would crash. The shim then waits for the
libraries' initializers and grades as before.

Running before the C runtime's own initializer had one trap. A `dlopen` of a
named object from there, even with `RTLD_NOLOAD`, makes glibc initialise libc
without an argument vector, once and for all: rustc captured complete, but
`program_invocation_name` stayed empty and libraries loaded later got a null
`argv` in their constructors. The shim makes no such call before the C runtime
is initialised.

Tests: `tests/linux/test_io_mon_linux_rustc_crates_under_shim.nim` now requires
`mcComplete`; `tests/linux/test_io_mon_first_initializer.nim` compares what a
program sees with and without the monitor;
`tests/linux/test_io_mon_library_initializer_reads.nim` holds both orders of
initialisation, the displaced shim included.

A program on a C runtime the launcher did not list still captures incomplete.
That is a separate rule with its own loss text ("C runtime object not on the
launcher's image list"), and this change does not affect it.

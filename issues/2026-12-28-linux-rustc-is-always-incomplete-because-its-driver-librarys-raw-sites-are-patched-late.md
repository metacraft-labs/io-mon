# Every Linux capture of rustc is incomplete: its driver library's raw syscall sites are patched after start-up code has run

|             |                                                                                                                                                         |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                                                    |
| Recorded    | 2026-12-28                                                                                                                                              |
| Severity    | high: a build engine that reuses only complete captures never reuses a rustc action                                                                     |
| Observed in | io-mon `agents` `1248b9e7bfe0` and `0bc2eb046223`, x86-64 Linux, glibc 2.42, nixpkgs' rustc 1.94.1. Not at `b6b4b79f9ea5` (see "Why the old one passed") |
| Area        | `src/io_mon/shim/linux_preload.nim`, `src/io_mon/hooks/linux_preload_runtime.nim`, `src/io_mon/hooks/linux_library_initializers.nim`                    |

**Before you move a consumer's io-mon pin past `b6b4b79f9ea5`:** if the consumer
builds Rust on Linux, wait until this issue is closed.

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

## Proposed

Run the shim before the other libraries' initializers instead of after them, so
that no site is live while one runs. The loader does this for a preload linked
`-z initfirst` (`DF_1_INITFIRST`): with that flag set on the built shim, glibc
2.42 initialised it ahead of every library. To settle first:

- The shim's constructor then also runs before the C runtime's own, so what it
  takes from libc (the environment, for one) must be shown to be ready.
- The loader honours one such object. When another preload also asks for it, the
  shim must notice that it did not run first and keep today's rule.
- IFUNC resolvers run during relocation, earlier still, and stay weighed as
  they are. None of rustc's libraries outside the C runtime has one.

Test: a real rustc under the shim, asserting `mcComplete`.
`tests/linux/test_io_mon_linux_rustc_crates_under_shim.nim` runs one today but
only prints the grade, which is why this was not caught.

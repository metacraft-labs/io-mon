# Image-exemption cases on a shared-device store expect an identified C runtime

|             |                                                                                                         |
| ----------- | ------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                    |
| Recorded    | 2026-12-16                                                                                              |
| Observed in | io-mon `f49e04f` and `04871c8` (`agents`) and SEC-835's land merge, Linux x86_64, `/nix/store` on btrfs |
| Area        | `tests/linux/test_io_mon_image_exemption_by_identity.nim`; the C runtime's identity on btrfs            |

## Observed

On a host whose `/nix/store` is on btrfs, with `IO_MON_REQUIRE_BTRFS=1`, the
file runs 25 OK and 5 FAILED, with and without SEC-835 and again at `04871c8`
(diffed, identical):

- "a library whose path names a listed file by the time of its scan is
  patched" (`recordedOrGraded`);
- "a list naming the launcher's file under another mount namespace is a
  loss" and "... under another path for the file is a loss" (`readRecorded`);
- in the btrfs suite, "the listed file through its listed path, in another
  mount namespace: patched" and "another subvolume's file with the listed
  maps identity, the listed file bind-mounted over it: patched"
  (`readRecorded`).

Each of the five runs its fixture in another mount namespace, or reaches the
C runtime under another path. Each capture is graded incomplete and carries
"C runtime could not be identified" and "C runtime object not on the
launcher's image list", and exempts nothing. On ZFS, where `/proc/self/maps`
and `stat` name the same device, all five pass.

Measured again on 2026-12-28 on a host with `/nix/store` on btrfs, before
the change that initialises the shim first (`1248b9e`) and with it: the first
three cases fail in both, with every capture graded incomplete. On ZFS, at
`99c61715`, the file runs 24 OK and none fails; the six cases of the btrfs
suite skip there.

## Why

btrfs shows another device in `/proc/self/maps` than `stat` does, and inode
numbers repeat across its subvolumes, so a listed entry on such a file system
matches a mapping only in the mount namespace the launcher recorded and at
the path it recorded (architecture.md, "THE MAPPED FILE"). In another
namespace, or under another path, the listed C runtime and loader therefore
match nothing, the C runtime is not identified, no site of the process is
patched, and the capture fails closed. The cases were written on a file system
where that restriction never applies, and expect the read recorded instead.

## Expected

The behaviour stays fail-closed, and the cases stop depending on the file
system:

- each of the five asserts what the process must do on either kind of file
  system: the read recorded, or the capture graded incomplete with the "C
  runtime could not be identified" loss, never a complete capture with the
  read unrecorded; the grade is asserted, not merely accepted;
- the shared-device rule is not loosened on the inode alone. Identifying the
  C runtime in another namespace or under another path needs a proof of its
  own: the mapped object's bytes checked against the listed file's recorded
  size and sha256, read from the mapping itself, as the IFUNC check does
  (architecture.md, "Library initializers"), through one identity function
  shared by the launcher's listing, the C runtime's identification and the
  late-site judgments.

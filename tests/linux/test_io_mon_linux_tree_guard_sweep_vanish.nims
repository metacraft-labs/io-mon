# Compile this ONE test with the Linux descendant-guard seams. They exist only
# under this define, so they are absent from every shipped artefact and from
# every other test binary; see the header of
# test_io_mon_linux_tree_guard_sweep_vanish.nim for why they are needed.
switch("define", "ioMonLinuxTreeGuardFaultTest")

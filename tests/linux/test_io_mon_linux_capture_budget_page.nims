# Compile this ONE test with the capture-budget page seams (names, owner,
# /dev/shm and a look between the halves of the host's write). They exist
# only under this define, so they are absent from every shipped artefact and
# from every other test binary; see the header of
# test_io_mon_linux_capture_budget_page.nim.
switch("define", "ioMonCaptureBudgetTest")

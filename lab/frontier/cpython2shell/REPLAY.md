# REPLAY — cpython2shell W395

All replays are author replays, not witness acceptance. No external system is
contacted: TLS bytes move in-process over `ssl.MemoryBIO`, and builds extract
only the tracked tarballs. The self-signed certificate/key fixture is generated
locally by `harness/run-all.sh` when absent and gitignored.

## Live tree (06:29Z)

`bash harness/build.sh` → `BUILD_ALL_OK` (3.14.7 + 3.14.8 ASan).
`bash harness/build-plain.sh` → `BUILD_PLAIN_OK`.
`bash harness/run-all.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`.

Key evidence: `evidence/vuln-asan-hrr` (UAF READ-8 at `_ssl.c:4680`, freed at
`_ssl.c:3356`), fixed/retained/no-HRR controls clean, natural stale slot zero,
`evidence/gdb-tauf` / `gdb-abcd` showing SNI-derived chosen values reaching
`Py_XINCREF` from `_servername_callback`.

## Clean archive

Pending: record the lane-only `git archive` digest, rebuild from the archive in
a fresh directory and replay after the stage commit. (This section is filled
in the following commit.)

## Preserved replay scope notes

- The host's Python 3.12.3 is only a qualitative probe; its struct layout
  differs, so its crash address is not chosen-pointer evidence.
- Pinned plain 3.14.7 without helper injection does not crash (stale slot is
  NULL); that negative result is part of the replay checks.
- The two shell `Segmentation fault` notices in the chosen-pointer cases are
  expected crashes, not failures; GDB batch exits 0 even when the inferior
  faults.

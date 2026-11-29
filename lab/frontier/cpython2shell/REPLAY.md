# REPLAY — cpython2shell W395

All replays are author replays, not witness acceptance. No external system is
contacted: TLS bytes move in-process over `ssl.MemoryBIO` or over an IPv4
loopback socket bound to 127.0.0.1, and builds extract only the tracked
tarballs. The self-signed certificate/key fixture is generated locally by
`harness/run-all.sh` when absent and gitignored.

## Live tree (06:29–06:35Z)

`bash harness/build.sh` → `BUILD_ALL_OK` (3.14.7 + 3.14.8 ASan).
`bash harness/build-plain.sh` → `BUILD_PLAIN_OK`.
`bash harness/run-all.sh` → `RUN_ALL_OK 64 PASS / 0 FAIL`.

Key evidence: `evidence/vuln-asan-hrr` and `evidence/vuln-asan-wire` (UAF
READ-8 at `_ssl.c:4680`, freed at `_ssl.c:3356`; the wire case faults in server
thread T1), fixed/retained/no-HRR controls clean in both harnesses, natural
stale slot zero, `evidence/gdb-tauf` / `gdb-abcd` showing SNI-derived chosen
values reaching `Py_XINCREF` from `_servername_callback`.

## Clean archive at `c8ebf613` (stage commit, before wire harness)

`git archive c8ebf613 lab/frontier/cpython2shell | sha256sum` =
`68d71f28c59345b58539dbcc67cb764021dbf061552d65bfb11bbe1ba3e32ab0`.
Extracted to `/tmp/w395-lane`; `bash harness/build.sh` → `BUILD_ALL_OK`,
`bash harness/build-plain.sh` → `BUILD_PLAIN_OK`, `bash harness/run-all.sh` →
`RUN_ALL_OK 47 PASS / 0 FAIL` at 06:41Z (9.3 min including both builds). The
first attempt failed before any build because the gitignored `build/` redirect
target did not exist in a clean extraction; the retry created it. That was
replay-scope setup, not a harness or CVE result. The wire-inclusive final
commit gets its own archive replay below.

## Clean archive at `872abad2` (final wire-inclusive commit)

`git archive 872abad2 lab/frontier/cpython2shell | sha256sum` =
`9ebbdfb351e9558f5248df87173e81c9f2baec8fea4e3d780cc03022414391d4`.
Extracted to `/tmp/w395-final`; `bash harness/build.sh` → `BUILD_ALL_OK`,
`bash harness/build-plain.sh` → `BUILD_PLAIN_OK`, `bash harness/run-all.sh` →
`RUN_ALL_OK 64 PASS / 0 FAIL` at 07:0xZ, including the real loopback wire
cases. One background attempt to run both builds was stopped after the ASan
builds completed, before the plain build started; rerunning the plain build
and replay in the same extracted archive succeeded. No harness failure was
involved; only the job transport was interrupted.

## Preserved replay scope notes

- The host's Python 3.12.3 is only a qualitative probe; its struct layout
  differs, so its crash address is not chosen-pointer evidence.
- Pinned plain 3.14.7 without helper injection does not crash (stale slot is
  NULL); that negative result is part of the replay checks.
- The two shell `Segmentation fault` notices in the chosen-pointer cases are
  expected crashes, not failures; GDB batch exits 0 even when the inferior
  faults.

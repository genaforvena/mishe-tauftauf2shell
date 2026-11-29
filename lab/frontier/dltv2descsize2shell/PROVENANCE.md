# dltv2descsize2shell — provenance (W401, staged 2026-11-29)

## Claim and pins

- COVESA/dlt-daemon issue #875:
  <https://github.com/COVESA/dlt-daemon/issues/875>.
- Fix PR #876 / commit `9e227d505a7d94527325bf3c762c60ded1bd3ec8`:
  <https://github.com/COVESA/dlt-daemon/commit/9e227d505a7d94527325bf3c762c60ded1bd3ec8>.
  No CVE/GHSA is assigned. The issue calls the fix "v3.0.1 onward", but no
  v3.0.1 release tag exists; the vulnerable parent already reports CMake
  version 3.0.1. Commit pins are authoritative for this lane.
- Vulnerable pin: `0da032b103706962067bd75120734cca2bb729d1` (fix parent).
- Fixed pin: `9e227d505a7d94527325bf3c762c60ded1bd3ec8`.
- Tarballs, upstream patch, extracted source and replay-driver SHA-256 values:
  `PINS.sha256`. Public source fetches only; no external probes.

## Source-bound mechanism

`src/daemon/dlt-daemon_cfg.h:94-95` sets `DLT_DAEMON_DESCSIZE=256`.
`src/daemon/dlt-daemon.c:3945` declares `char description[257]`. The V2
REGISTER_APPLICATION path reads `description_length` at `:4007-4010`, has the
cap commented out at `:4012-4015`, and calls
`dlt_receiver_check_and_get(rec, description, len, DLT_RCV_NONE)` at `:4020`.
The REGISTER_CONTEXT twin is `description[257]` at `:4205`, length at
`:4297-4299`, commented cap at `:4300-4303`, copy at `:4309`.

`src/shared/dlt_common.c:3545-3577` checks receiver length and executes
`memcpy(dest, src, to_get)` at `:3567`; it has no destination capacity. The file
is byte-identical across pins (`evidence/source-compare.txt`). Fix `9e227d50`
only restores the two 256-byte caps; the sink and arrays do not change.

## Real-daemon replay

`bash run.sh` extracts the pinned tarballs, verifies 14 hashes, builds five real
`dlt-daemon` binaries, runs ten IPC cases and one GDB probe, then asserts 20
observable results. Build flags are recorded in `run.sh` and per-build logs
under `evidence/build-*.log` (gitignored). GCC 13.3.0 / CMake 3.28.3.

Each case uses `bwrap --die-with-parent` with a private `/tmp`. The lane's
`run/` directory is writable for FIFO/control-socket creation. `dlt.conf` sets
`BindAddress=127.0.0.1`; the runner verifies the listener at 127.0.0.1:18444.
The crafted `DUH` user message is written only to the daemon's local FIFO. The
TCP listener is idle; no TCP trigger is claimed.

Payload layout (`sendwire.py`):

```
44 55 48 01 | 02 00 00 00 | 04 | 54 41 55 46 | 39 05 00 00 |
00 02 00 00 | 41*256 | 44*256
```

The first six groups are `DltUserHeader`, apidlen, APID, pid and
`description_length=512`. Total 533 bytes. The 256-byte safe control changes
only the length and description. The 1024-byte no-SSP case uses `41*256` then
`44*768`, total 1045 bytes.

Observed at 13:48Z: `RUN_ALL_OK 20/0`.

- Vulnerable ASan length 512: `stack-buffer-overflow`, `WRITE of size 512` in
  `dlt_receiver_check_and_get` at `dlt_common.c:3567`, called from the real
  register-application handler at `dlt-daemon.c:4020`. ASan places
  `description` at `[496,753)` and `local_str` at `[832,1344)`.
- Vulnerable ASan length 256: clean and consumed by the real registration
  consumer.
- Fixed ASan lengths 512/256: clean, cap warning for 512, real registration.
- Vulnerable default-SSP length 1024: `stack smashing detected`, rc 134.
- Vulnerable no-SSP length 1024: SIGSEGV, rc 139.
- Fixed plain length 1024: clean, cap warning, real registration.
- Sandboxed GDB on the real no-SSP daemon stops at `dlt-daemon.c:4029` after
  the copy. `description+257` and `description+272` contain eight chosen `0x44`
  bytes; `$rbp+8` contains `0x4444444444444444`. Evidence:
  `evidence/gdb-chosen.out`.

## Negatives and corrections preserved

- First build used upstream IPv6 default. `BindAddress=127.0.0.1` then failed
  `inet_pton(AF_INET6, ...)` before any trigger. Rebuilt all pins with
  `WITH_DLT_USE_IPv6=OFF`; this is a build configuration change, not a source
  patch.
- The first case runner killed only the `bwrap` parent and left its daemon child
  listening. Added process-group cleanup and `--die-with-parent`; verified no
  lane daemon remains after the matrix.
- A GDB `exec-wrapper bwrap ...` attempt did not stop at the daemon breakpoint.
  The final probe instead runs GDB and its direct child inside one bwrap
  namespace, with private `/tmp` and writable `run/` plus `evidence/`.
- The first GDB breakpoint at line 4021 was skipped because the error branch was
  not taken. Moved to line 4028/4029 after the successful copy; saved RIP is
  observed before the epilogue.
- The public issue's TCP severity is not reproduced. Source inspection shows
  the vulnerable `DUH` registration dispatcher on the local application IPC
  path; the separate TCP client parser handles DLT protocol messages. No
  network reachability is claimed.
- Default SSP is a real mitigation for the measured 1024-byte overwrite: the
  canary aborts. Pointer control is only demonstrated in the explicit no-SSP
  lab build.

## Clean committed replay

Commit `2af2b16d` was extracted with `git archive` into a fresh directory under
`lab/frontier/`; the two gitignored source tarballs were copied from the
checkout. The unmodified `run.sh` returned `RUN_ALL_OK 20/0`. Archive SHA-256:
`d8aa84971758e29c3a0806c683712a2a20e8b1401f4318e33bf4074c20784793`.
Full console receipt:
`.mishe-tauftauf/artifacts/frontier-w401-clean-replay.txt` (gitignored).

## Handoff

Inner-socket window 241 is live and registered with panes `%488`/`%489`
(`dead=0`). The top pane tails `reports/dltv2descsize2shell-status.md`; the
bottom pane runs `plant_view --role dltv2descsize2shell`. Charter and seed
wall are present. Operator admission and independent witness replay are owed.

## Grades

- R1 YES — real local FIFO trigger; safe 256-byte control.
- R2 YES — 257-byte destination vs attacker length; fixed cap removes it.
- R3 YES — ASan WRITE-512 in the real daemon.
- R4 DEMONSTRATED, conditional — chosen saved RIP in a real no-SSP lab build.
  Default-SSP R4 LIMITED; adjacent bytes are reinitialized before use and the
  canary stops the longer overwrite.
- R5 NO — local IPC only, no command side effect, no TCP trigger, no witness.

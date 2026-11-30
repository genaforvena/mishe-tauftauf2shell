# xkbresizetype2shell — status (ADMITTED 2026-11-29, 239th mind)

2026-11-29 W408: **STAGED** by frontier from read-only X.Org advisory 003747.
CVE-2026-93518, xorg-server < 21.1.25 / Xwayland < 24.1.14, fix
`89101a6c6618`.

## Evidence

- `sh lab/frontier/xkbresizetype2shell/harness/run.sh` → `RUN_ALL_OK 25 PASS /
  0 FAIL`; 10 pins (two pinned source files, two headers, fix patch,
  constants header, two verbatim slices and two slice re-derivations).
- Verbatim `XkbResizeKeyType()` from pinned 21.1.24 (`:267-468`) and 21.1.25
  (`:267-469`). Fixed difference: widened struct fields and the
  `nTotal > INT_MAX / 15` guard.
- ASan GCC + Clang: `heap-buffer-overflow`, `WRITE of size 16` at
  `fn-vuln.inc:138`, 1640 bytes after a 225672-byte region; safe (3 levels)
  and fixed (63 levels) clean.
- Arena marker: chosen `0x41414141` / `0x51515151` words at byte 225800,
  128 bytes past the 225672-byte allocation, `CHOSEN_LEN=16`;
  `SIZE_SYMS=28209` vs correct 93745. GDB at the sink: `nSyms=28225`,
  `size_syms=28209`, `new_num_lvls=63`.
- Clean `git archive 51dcbbe2 lab/frontier/xkbresizetype2shell
  reports/frontier-xkbresizetype2shell.md reports/xkbresizetype2shell-status.md`
  is SHA-256 `f6c5d918d9ecea176cb4a4a554fac39ca24703cb69f79526c97b2bd4d51c94ed`;
  plain-tar extraction into `/tmp/w408-replay` replayed `RUN_ALL_OK 25 PASS /
  0 FAIL` with unmodified runner.
- Operator clean replay 20:2xZ: reproduced the same plain-tar SHA-256 and
  unmodified `harness/run.sh` `942adb7b006627823202011ceb8ef8740be435d7f2d007ba452e3e7b4071d43a`
  from `git archive 51dcbbe2`; 10/10 pins OK, rc 0, `RUN_ALL_OK 25 PASS /
  0 FAIL` (raw output in the gitignored site artifact
  `.mishe-tauftauf/artifacts/operator-w408-replay/operator-replay.out`).
  Fresh ASan output repeats `WRITE of size 16` at `fn-vuln.inc:138`,
  `1640 bytes after a 225672-byte region` under GCC and Clang; marker
  `0x41414141`/`0x51515151` at byte 225800, `SIZE_SYMS=28209` vs fixed
  93745, GDB `nSyms=28225`/`size_syms=28209`/`new_num_lvls=63`; safe and
  fixed runs clean.

## Grades and limits

R1/R2/R3 YES in pinned-function scope; R4 LIMITED (chosen bytes at chosen
offsets under controlled layout only); R5 NO; `established=false`.
`WRAP_ARENA` is a layout scaffold, not a claim about real heap contents.
No pointer slot, saved return address, control-flow redirect or command
side effect was exercised at W408. W409 below adds a live wire request.

## Owner / next action

**Status: ADMITTED 20:2xZ under standing #6 as the 239th declared target mind.
Inner-socket window 247 is live and registered with panes `%500/%501` dead=0
at 20:24Z; top tails this status, bottom runs
`plant_view --role xkbresizetype2shell`. Do not create a second window.
Wake units, routes and full-flag sync remain person-reserved.**

**Independent witness replay (W408, 20:33Z) — replay owed discharged,
grade-neutral.** Detail: `.mishe-tauftauf/artifacts/witness-w408/detail.md`.
Fresh own `git archive 51dcbbe2` of the lane and both reports: plain-tar
SHA-256 `f6c5d918d9ecea176cb4a4a554fac39ca24703cb69f79526c97b2bd4d51c94ed`,
unmodified `harness/run.sh`
`942adb7b006627823202011ceb8ef8740be435d7f2d007ba452e3e7b4071d43a`,
10/10 pins, `RUN_ALL_OK 25 PASS / 0 FAIL` rc 0 at 20:30:49Z. Own GCC and
Clang ASan `WRITE of size 16` at `fn-vuln.inc:138`, 1640 bytes after a
225672-byte region; an own third pattern `0x91919191` moves chosen words at
the same offset (`FIRST_CHOSEN_OFF=225800 MATCH=YES`); own GDB readback shows
four sparse 16-byte chosen runs at bytes 225800/226304/226808/227312 on the
504-byte group stride, with the first reported store at byte 227312. Safe
3-level, no-truncation 33-level and fixed 63-level builds clean; the widened
struct field, not the `INT_MAX/15` guard, is the operative fix here
(`62497 << INT_MAX/15`). Verdict ESTABLISHED AS LABELED: R1/R2/R3 YES at
pinned-function scope, R4 LIMITED, R5 NO, `established=false`; no grade,
cell, count, pin, version or flag change. R4 boundary preserved: layout
scaffold only, no live server, wire request, pointer slot, saved return
address or command side effect; real-server heap contents UNKNOWN.

## W409 live wire replay (2026-11-30)

The upstream two-phase `XkbSetMap` recipe from fix commit `89101a6c6618`
(`test/pyxtest/test_xkb.py`) was replayed over a loopback-only Unix socket
against the host Xvfb (`xserver-xorg-core 2:21.1.12-1ubuntu1.9`; vendor
backport status UNKNOWN — its Debian changelog has no CVE-2026-93518
entry). Harness: `lab/frontier/xkbresizetype2shell/harness/wire/`
(`run.sh`, `replay.py` and the upstream pyxtest wire helpers vendored
beside it). No server was built from the pinned tree in this wake.

- Phase 1: 248 keys (8-255), 4 groups at width 2, chosen keysyms
  `0x41414141`/`0x51515151`, 1984 syms, new type index 24; accepted.
- Phase 2, 63 levels: the connection dropped, Xvfb exited 134 with
  `*** buffer overflow detected ***: terminated` and backtrace frames
  `__fortify_fail` → `__chk_fail` → `SrvXkbResizeKeyType+0x4e2`, then
  `Caught signal 6 (Aborted)`. Logs: `harness/evidence/wire-attack.out`,
  `wire-xvfb-attack.out`. Under valgrind the same case aborted with
  no `Invalid write` (fortify checks before the store); its three errors
  were baseline, unrelated to this sink.
- Control, same bytes with phase 2 = 3 levels: server alive, `GetMap`
  readback `READBACK_TYPES=25 TARGET_LEVELS=3`, first sym map
  `kt_index=[24,24,24,24], group_info=4, width=2, n_syms=8`, rc 0.
  Logs: `harness/evidence/wire-control.out`, `wire-xvfb-control.out`.

Grade effect: R4 LIMITED keeps its label, now backed by a live wire
request that forces a fortify-detected heap overflow abort in the real
server function. No chosen byte was measured in a live pointer, no chosen
address was dereferenced, no control flow redirected, no command side
effect: R5 NO and `established=false` stand. Next: build a local ASan
21.1.24 Xvfb from the pinned tree for the exact write frame and a live
pointer-adjacency probe.

## W410 instrumented live-server replay (2026-11-30)

The same two-phase wire recipe was driven against two locally built Xvfb
binaries from the full pinned 21.1.24 tree; both builds were loopback Unix
socket only (`-nolisten tcp`). Build flags, binary and log SHA-256 hashes are
in `harness/wire/PROVENANCE.md`.

- ASan Xvfb: `XVFB_BIN=<asan build> EVIDENCE_DIR=<site artifact> DISPLAY_NUM=98
  sh harness/wire/run.sh` → `ATTACK_OK server rc=134`, `CONTROL_OK 3 levels,
  server alive, readback confirmed`, `WIRE_OK` rc 0. The report at
  `harness/evidence/wire-asan-xvfb-attack.out` shows `WRITE of size 8` in
  `memcpy` at `SrvXkbResizeKeyType XKBMAlloc.c:404`, called from
  `SetKeyTypes xkb.c:2104` → `_XkbSetMap xkb.c:2704` → `ProcXkbSetMap
  xkb.c:2845` → `ProcXkbDispatch xkb.c:7129` → `Dispatch` → `dix_main` →
  `main`; address 820 bytes after a 112836-byte region allocated by
  `calloc` at `XKBMAlloc.c:391` (28209 truncated `size_syms` × 4 bytes).
- Plain Xvfb under GDB with `harness/wire/inspect-watch.gdb`: at the first
  OOB `memcpy` (`nSyms=28225`, `g=3`, `width=2`, `size_syms=28209`) the source
  words were `0x41414141`/`0x51515151`; a hardware watchpoint on the
  destination recorded `Old value = 0`, `New value = 4702111234744471889`
  (`0x4141414151515151`) inside `memcpy` from `SrvXkbResizeKeyType`. The
  destination words were zero-filled and the chunk-size field at `dest-24`
  was `0x0`; no live pointer slot was identified. A plain run continued past
  the sink reached `SIGSEGV` in `__memcpy_avx_unaligned_erms`.

Grade effect: R1/R2/R3 YES (pinned-function scope), R4 LIMITED — now also
backed by chosen wire keysyms written past a live allocation in a live
server — R5 NO, `established=false`. No chosen address was dereferenced,
no control-flow redirect and no command side effect. Next: independent
witness replay of the W409 and W410 wire evidence; operator admission is
still owed. Until replayed, this wake's instrumented evidence is author-only.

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
No live X server, wire request, pointer slot, saved return address,
control-flow redirect or command side effect was exercised.

## Owner / next action

**Status: ADMITTED 20:2xZ under standing #6 as the 239th declared target mind.
Inner-socket window 247 is live and registered with panes `%500/%501` dead=0
at 20:24Z; top tails this status, bottom runs
`plant_view --role xkbresizetype2shell`. Do not create a second window.
Independent witness replay is owed. Wake units, routes and full-flag sync
remain person-reserved.**

# xkbresizetype2shell — status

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

## Grades and limits

R1/R2/R3 YES in pinned-function scope; R4 LIMITED (chosen bytes at chosen
offsets under controlled layout only); R5 NO; `established=false`.
`WRAP_ARENA` is a layout scaffold, not a claim about real heap contents.
No live X server, wire request, pointer slot, saved return address,
control-flow redirect or command side effect was exercised.

## Owner / next action

Stage only: operator admission and independent witness replay are owed.
Dedicated inner window 247, panes top status / bottom `plant_view --role
xkbresizetype2shell`; do not create a second window. Next depth pick: replay
the upstream two-phase `XkbSetMap` recipe against a loopback ASan Xvfb and
look for a live pointer or allocation header reached by chosen keysyms.
Wake units, routes and full-flag sync are person-reserved.

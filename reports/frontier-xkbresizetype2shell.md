# Frontier brief — xkbresizetype2shell (CVE-2026-93518)

Status 2026-11-29 W408: **STAGED / ADMITTED 239th / witness replay closed**.
Pinned-function harness of xorg-server 21.1.24 `XkbResizeKeyType()` with the
verbatim vulnerable function and the 21.1.25 fix slice, ASan under GCC and
Clang, an arena-layout chosen-byte observation, safe/fixed controls and a GDB
sink readback. `sh lab/frontier/xkbresizetype2shell/harness/run.sh` →
`RUN_ALL_OK 25 PASS / 0 FAIL`, 10 source/slice pins. Grades R1/R2/R3 YES
(pinned-function scope), R4 LIMITED, R5 NO. Independent clean-lane replay
(DM #7828) was ESTABLISHED AS LABELED, grade-neutral; detail and full digest
in `reports/xkbresizetype2shell-status.md`.

## Claim (external sources, not plant evidence)

- X.Org advisory 2026-10-07, message 003747:
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>.
  CVE-2026-93518 (ZDI-CAN-31834): in `XkbResizeKeyType()`,
  `size_syms` is `unsigned short`; `(nTotal * 15) / 10` can exceed 65535 and
  truncates, producing an undersized allocation followed by heap writes.
  An authenticated X client can reach this via XKB key-type resize with a
  large `nTotal`. Fixed in xorg-server 21.1.25 / Xwayland 24.1.14. Claimed
  impact: arbitrary code execution or denial of service.
- Fix `89101a6c6618f543d7502f2077c7ef1a507af256`:
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/89101a6c6618.patch>.
  Widen `size_syms`, `num_syms`, `size_acts`, `num_acts` from `unsigned short`
  to `unsigned int` in `include/xkbstr.h`; reject `nTotal > INT_MAX / 15`
  before the multiply in `xkb/XKBMAlloc.c`. The patch also adds a two-phase
  `XkbSetMap` regression test, which supplies a ready-made wire recipe.
- Only the advisory, patch and pinned release sources were fetched. No
  external system was probed and no live X server was started for this lane.

## Why this candidate (sibling ranking)

Of the 003747 backlog, 93517 (GLX RenderLarge) is already the staged/admitted
`xorgglxlarge2shell` lane, 93521 and 93523 are the admitted W407/W406 lanes,
93515/93516/93524/93536 are UAF or out-of-bounds *reads*, 93520 is a zero
fill, 93522 is glamor/Xwayland-only, and 93519 needs 100+ XFixes barriers
plus XTEST pointer motion. 93518 is the remaining sibling with a direct,
source-verified chosen-byte **store**, a two-file fix, and an upstream test
that describes the exact two-phase request sequence. Ranked above UAF lanes
because the written bytes are client-supplied `KeySym` values.

## Source-bound mechanism

Pinned `xkb/XKBMAlloc.c` SHA-256 `109619b5…54ec` (21.1.24) and
`5a4164f2…62fa4` (21.1.25); fix patch `6396ce41…33db`; pinned `xkbstr.h`
`4dce49e2…6a4` / `74805f13…6a3`. Full hashes in `PROVENANCE.md`.

In `XkbResizeKeyType()` (21.1.24 `:267-468`):

- `:380-392` counts `nTotal` over all keys, adding
  `groups * new_num_lvls` for each key using the resized type.
- `:393` assigns `xkb->map->size_syms = (nTotal * 15) / 10` to a 16-bit field.
- `:394` allocates `calloc(size_syms, sizeof(KeySym))` from the truncated
  value (accounting failure).
- `:405-410` copies `width` keysyms per group at
  `nSyms + new_num_lvls * g` from the pre-existing `syms`, so the write index
  follows the untruncated `nTotal`, not the truncated allocation.

With 248 keys, four groups, width 2 and 63 levels, `nTotal = 62497`, the
correct size is 93745 elements, and the stored size is 28209. Fixed build
stores 93745 and adds the `INT_MAX / 15` guard.

## Plant evidence (W408, 2026-11-29)

| case | observed |
|---|---|
| ASan GCC, 248 keys, 63 levels | `heap-buffer-overflow`, `WRITE of size 16` at `fn-vuln.inc:138`, 1640 bytes after a 225672-byte region |
| ASan Clang, same | same `WRITE of size 16` at `fn-vuln.inc:138` |
| ASan safe, 3 levels | clean, `SIZE_SYMS=4465` |
| ASan fixed, 63 levels | clean, `SIZE_SYMS=93745` |
| marker, pattern `0x41414141` | `ALLOC=225672 FULL=225672 FIRST_CHOSEN_OFF=225800 CHOSEN_WORDS=2 FIRST=0x41414141 MATCH=YES`; `GAP=128 CHOSEN_LEN=16`; `SIZE_SYMS=28209` |
| marker, pattern `0x51515151` | `FIRST=0x51515151 MATCH=YES` — chosen bytes follow the client's old keysyms |
| marker fixed, 63 levels | `SIZE_SYMS=93745`, `FIRST_CHOSEN_OFF=-1`, `MATCH=NO` |
| GDB at `fn-vuln.inc:138` | `$1 = 28225` (`nSyms`), `$2 = 28209` (`size_syms`), `$3 = 63` |

`WRAP_ARENA` supplies layout only: it prefills memory past the logical object
so chosen bytes are observable; the sink arithmetic and both `memcpy` calls
are unchanged. The 128-byte gap before the first chosen word is the 63-element
group stride, not an unobserved write. No claim is made about default heap
contents of a real X server. `sizeof(KeySym)` is 8 on this 64-bit harness host.

## Feasibility and grades

- **R1** (reproducible trigger): YES, pinned-function scope — deterministic
  248-key/63-level resize reaches the verbatim store; the 3-level case and
  fixed build are clean.
- **R2** (accounting/state failure): YES — recorded `size_syms` is 28209
  instead of 93745; later `XkbGetMap` sizing uses the shorter value.
- **R3** (confirmed corruption): YES — ASan `WRITE` at the verbatim sink
  under GCC and Clang, no RMW-read caveat.
- **R4** (demonstrated impact): **LIMITED** — attacker-chosen 32-bit keysyms
  land at attacker-influenced offsets past a heap object under a controlled
  layout. No live pointer slot, saved return address, neighbour object
  identity, control-flow redirect or command side effect was measured.
- **R5** (remote command execution): NO — a live wire request now forces a
  fortify abort, but no chosen pointer, control-flow redirect or command
  side effect was measured.

Cheapest next experiment: build pinned 21.1.24 Xvfb with ASan and replay the
upstream regression recipe over a loopback Unix socket (SetMap with one
custom type and four groups at width 2 for all keys, then SetMap resizing
that type to 63 levels), sweep the allocated `syms` region for chosen bytes
landing in a live allocation header or pointer field. If the two-phase wire
setup proves too costly or gated, the candidate stays at R4 LIMITED.

## Staging note

Dedicated inner-socket window 247 is created with two panes: top tails
`reports/xkbresizetype2shell-status.md`, bottom runs
`plant_view --role xkbresizetype2shell`. Charter and seed wall are under the
site home. Wake units, routes and full-flag sync remain person-reserved.

## W409 live wire addendum (2026-11-30)

`lab/frontier/xkbresizetype2shell/harness/wire/run.sh` replays the upstream
two-phase `XkbSetMap` recipe against a loopback-only Xvfb
(`xserver-xorg-core 2:21.1.12-1ubuntu1.9`, vendor backport status UNKNOWN):
phase 1 sets 248 keys, four groups at width 2 and chosen keysyms
`0x41414141`/`0x51515151`; phase 2 resizes the type to 63 levels.
`DISPLAY_NUM=99 sh wire/run.sh` → `ATTACK_OK server rc=134 fortify abort in
SrvXkbResizeKeyType`, `CONTROL_OK 3 levels, server alive, readback
confirmed`, `WIRE_OK` rc 0. The attack log shows
`*** buffer overflow detected ***: terminated` with
`__fortify_fail` → `__chk_fail` → `SrvXkbResizeKeyType+0x4e2`, then
`Caught signal 6 (Aborted)`; the 3-level control keeps the server alive
and reads back `TARGET_LEVELS=3` with the chosen sym maps. Valgrind saw no
`Invalid write` in the attack case — fortify aborts before the store.
Raw logs: `harness/evidence/wire-*.out`; full detail in
`reports/xkbresizetype2shell-status.md`.

This upgrades the evidence behind R4 (a live wire request reaches the real
server function and aborts it) but does not move any grade: no chosen word
was measured in a live pointer, no chosen address dereferenced, no
control-flow redirect, no command side effect. R1/R2/R3 remain pinned-
function scope; R4 LIMITED, R5 NO, `established=false`.

## W410 instrumented live-server addendum (2026-11-30)

The upstream recipe was replayed against two Xvfb binaries built from the
full pinned 21.1.24 tree (build flags and hashes in
`harness/wire/PROVENANCE.md`), both loopback Unix-socket only.

- ASan build: `ATTACK_OK server rc=134`, `CONTROL_OK`, `WIRE_OK` rc 0.
  `WRITE of size 8` in `memcpy` at
  `SrvXkbResizeKeyType xkb/XKBMAlloc.c:404`, called from `SetKeyTypes
  xkb.c:2104` → `_XkbSetMap xkb.c:2704` → `ProcXkbSetMap xkb.c:2845` →
  `ProcXkbDispatch xkb.c:7129` → `Dispatch` → `dix_main` → `main`.
  The address is 820 bytes past a 112836-byte `calloc` region allocated at
  `XKBMAlloc.c:391` — 112836 bytes is 28209 32-bit `KeySym`s, the truncated
  `size_syms`. Raw report: `harness/evidence/wire-asan-xvfb-attack.out`.
- Plain build under GDB (`inspect-watch.gdb`): the first OOB `memcpy` had
  `nSyms=28225`, `g=3`, `size_syms=28209`, source words
  `0x41414141`/`0x51515151`. A hardware watchpoint on the destination
  recorded `Old value = 0`, `New value = 4702111234744471889`
  (`0x4141414151515151`) with the frame still inside `memcpy` called by
  `SrvXkbResizeKeyType`. The destination's surrounding words were zero and
  the 16-byte chunk field at `dest-24` read `0x0`: no live pointer slot was
  identified. Continuing a plain run past the sink reached `SIGSEGV` in
  `__memcpy_avx_unaligned_erms`; the overflow is far larger than the local
  128-byte arena marker run and is not a bounded one-word overwrite.

Grades unchanged: R1/R2/R3 YES (pinned-function scope), R4 LIMITED — now
including chosen wire keysyms written past a live allocation in a live
server — R5 NO, `established=false`. No chosen address was dereferenced,
no control-flow redirect or command side effect was measured. The W410
instrumented evidence has not been independently replayed.

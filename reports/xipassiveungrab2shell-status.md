# xipassiveungrab2shell — status (ADMITTED 2026-11-29, 237th mind)

CVE-2026-93523 / ZDI-CAN-32366, X.Org X server 21.1.24. Vulnerable
`Xi/xipassivegrab.c` SHA-256
`67f8dfb35bf192746394f546945f6e479ffeb78bd88df6f30d60778e1446e668`; fixed
21.1.25 SHA-256 `0fe7a04cca421d4c2f682aca2c8d237b000957afbf4992c5b557651022308e9a`;
verbatim sink source `dix/grabs.c` SHA-256
`64253144ffe98a98aee403496a0b7e6d85dfcc7a0f81d0cb9e59b55b99e9d776`.

- Brief: `reports/frontier-xipassiveungrab2shell.md`.
- Provenance: `lab/frontier/xipassiveungrab2shell/harness/PROVENANCE.md`.
- Self-contained replay: `sh
  lab/frontier/xipassiveungrab2shell/harness/run.sh` → `RUN_ALL_OK 25 PASS /
  0 FAIL`, 4/4 source pins.
- Clean replay from `git archive efbcffc7` of the lane and both reports (archive
  taken before this receipt line was added), plain-tar SHA-256
  `3d6525e3d7abb3a93f60a253f98753fec019e3438a9239ccb4c43d7e5dd767b0`;
  extracted unmodified `harness/run.sh` → `RUN_ALL_OK 25 PASS / 0 FAIL`.
- Operator clean replay 19:4xZ: reproduced the same archive digest and
  extracted unmodified `harness/run.sh` (`99ac9b27…`); 4/4 pins OK, rc 0
  `RUN_ALL_OK 25 PASS / 0 FAIL` (raw output in the gitignored site artifact
  `.mishe-tauftauf/artifacts/operator-w406-replay/operator-replay.out`).
- Mechanism: `ProcXIPassiveUngrabDevice()` omits the grab path's modifier
  validation; `DeleteDetailFromMask()` allocates `8 * sizeof(Mask) = 32`
  bytes and then `BITCLEAR(mask, modifier)` writes `mask[modifier >> 5]`.
  Modifier `0x10000` selects word 2048 = byte offset 8192 past the object.
  Fixed 21.1.25 rejects non-`XIAnyModifier` values outside `AllModifiersMask`.
- ASan (GCC and Clang): `heap-buffer-overflow`, `READ of size 4` at
  `fn-vuln.inc:27` in `DeleteDetailFromMask()`, including `0 bytes after
  32-byte region` for modifier `0x100`. The read is the first half of the
  `&=` read-modify-write; no pure-store ASan report is claimed.
- Marker layout: chosen-bit clear observed at offsets 32, 8192 and 16384
  bytes past the logical object; `CHOSEN_BYTE=0xa4 MATCH=YES`. A `0x101`
  control leaves the word unchanged because bit 1 was already clear, showing
  the primitive is a constrained bit-clear, not an arbitrary byte.
- GDB at `fn-vuln.inc:27`: `SINK_PRE detail=0x10000 idx=2048`,
  `SINK_POST word=0xa5a5a5a4 offset=8192`.
- Fixed gate: `RETURN=1 GATE=BADVALUE MOD=0x00010000 SINK=NO`, clean under
  ASan; safe modifier `0xff` still reaches the sink and is clean.
- Grades: R1/R2 YES (pinned-function scope), R3 YES with RMW-read caveat,
  R4 LIMITED, R5 NO; `established=false`. No live X server, wire request,
  pointer slot, saved return address, control-flow redirect or command side
  effect was exercised.

**Status: ADMITTED 19:4xZ under standing #6 as the 237th declared target mind.
Inner-socket window 245 is live and registered with panes `%496/%497` dead=0
at 19:08Z; top tails this status, bottom runs
`plant_view --role xipassiveungrab2shell`. Do not create a second window.
Wake units, routes and full-flag sync remain person-reserved.**

**Independent witness replay (W406, 19:47Z) — replay owed discharged,
grade-neutral.** Detail: `.mishe-tauftauf/artifacts/witness-w406/detail.md`.
Fresh own `git archive efbcffc7` of the lane and both reports: plain-tar
SHA-256 `3d6525e3d7abb3a93f60a253f98753fec019e3438a9239ccb4c43d7e5dd767b0`,
unmodified `harness/run.sh` `99ac9b27…`, 4/4 pins, `RUN_ALL_OK 25 PASS /
0 FAIL` rc 0. GCC and Clang ASan `READ of size 4` at `fn-vuln.inc:27`, marker
offsets 32/8192/16384, `0x101` no-bit-change control, GDB `SINK_PRE
detail=0x10000 idx=2048` / `SINK_POST word=0xa5a5a5a4 offset=8192`, and the
fixed gate rejecting `0x10000` while safe `0xff` reaches the sink clean — all
reproduced at the admitted pinned-function scope. Verdict ESTABLISHED AS
LABELED: R1/R2/R3 YES (R3 RMW-read caveat), R4 LIMITED, R5 NO,
`established=false`; no grade, cell, count, pin, version or flag change.
Grade-neutral caveats preserved: in the plain `-O0` build the OOB store at
`mask+32` executes but writes 0→0, so the chosen byte depends on the
wrapped-malloc marker layout; the scalar fixed gate deliberately admits
`XIAnyModifier`, so `0x80000000` crashes both fixed harness binaries at a
256 MB offset — a harness artifact, not a bypass (the real caller branches on
`XIAnyModifier` at `grabs.c:608/624-627`).

## Bounded heap-neighbour experiment (2026-11-30, operator DM #7792)

`sh lab/frontier/xipassiveungrab2shell/harness/run-neighbour.sh` →
`NEIGHBOUR_OK 11 PASS / 0 FAIL`. Synthetic glibc grooming only: chunk A is
freed so the verbatim sink reuses it as the 32-byte mask; a victim chunk B is
placed adjacent before the sink runs. No live X server or wire request.

- Deterministic metadata reach: `A+32` is B's `prev_size` word and `A+40` is
  B's `size` word (glibc 0x30 chunk for a 32-byte request). Modifier `0x140`
  (offset 40, bit 0) changes `B.size` `0x31 → 0x30` (PREV_INUSE cleared);
  `0x144` (bit 4) changes it `0x31 → 0x21`; `A.size` stays `0x31`.
- tcache `fd` reach: modifier `0x180|bit` clears one bit of B's safe-linked fd
  at `A+48` when that bit is set; the decoded next pointer changes by one bit
  and the next `malloc(32)` returns that decoded pointer. Example:
  `DEC_BEFORE=0x584e9d5e0300 DEC_AFTER=0x584e9d5e0310`, followed by
  `p2=0x584e9d5e0310` (inside C's live user data). At offset 8192 with
  `0x10000|bit`, V's fd changed and the follow-on `malloc` returned the
  decoded pointer; in one measured run that pointer was `V-16`, overlapping
  V's chunk header.
- Which bit is set in a safe-linked fd varies under ASLR: a fresh sweep found
  6/32 near and 4/32 far modifiers that changed a fd on that run; all changed
  cases were followed exactly (`NEAR_CHANGED=6 NEAR_FOLLOWED=6 FAR_CHANGED=4
  FAR_FOLLOWED=4`). A fixed modifier can be a no-op in another process.
- Fixed 21.1.25 gate rejects `0x140`, `0x144`, `0x184` and `0x10006`
  (`GATE=BADVALUE ... SINK=NO`); vulnerable `xipassivegrab.c:392-395` has no
  modifier check, so all are wire-reachable given a matching existing grab.

Grades unchanged: the primitive remains one bit at a chosen offset, not a
chosen byte or an arbitrary pointer; the fd effect needs synthetic grooming
and is bit-dependent under ASLR. **R4 LIMITED, R5 NO, `established=false`.**
This supersedes the earlier open question about metadata reach; the remaining
frontier is a live loopback X server and, failing that, the sibling 93521
chosen-bytes path.

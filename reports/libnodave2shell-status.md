# libnodave2shell — status (ADMITTED 2026-11-29 W410)

## Plate

Operator admitted CVE-2026-138310 under standing #6 at 21:4xZ after a
first-hand clean replay; frontier staged it from read-only advisory sources
on the 2026-11-29 NVD/SourceForge batch. libnodave 0.8.5
`_daveReadISOPacket()` takes a 16-bit TPKT length from the wire and reads
`length-4` bytes into the fixed 2048-byte `msgIn` without a bound check.
The harness reaches the two verbatim pinned functions with a real 127.0.0.1
TCP stream created by the process itself. Brief:
`reports/frontier-libnodave2shell.md`; pinned bytes, URLs and shell commands:
`lab/frontier/libnodave2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/libnodave2shell/harness/run.sh` → `RUN_ALL_OK 24 PASS /
0 FAIL` (7 pins, 2 verbatim slices, GCC + Clang ASan builds, GDB readback).

- ASan GCC and Clang: `heap-buffer-overflow`, `WRITE of size 8188` at
  `fn-vuln.inc:27`, called from `_daveReadISOPacket` at `:45`, 0 bytes after
  a 2048-byte region, with TPKT length `0x2000`.
- Marker on the loopback wire: `OVERFLOW_LEN=6144`,
  `FIRST_CHOSEN_OFF=2048`, `CHOSEN_BYTES=6144 WRONG=0` for patterns `0x41`
  and `0x51`; safe `LEN=0x40` and local-guard fixed `LEN=0x2000` clean.
- GDB at the verbatim sink: `LENGTH=8192 RES_BEFORE_ADD=4 READ=8188
  B2048=0x41 B2049=0x42 B2050=0x43`.

No released fixed version or upstream commit was observed; the guard in
`src/local-fix.patch` is locally written and must stay labeled that way.

## Grades and limits

R1/R2/R3 YES (verbatim-pinned-function scope), R4 LIMITED (chosen bytes on
a real loopback TCP stream past a heap object), R5 NO, `established=false`.
No live libnodave client, pointer slot, saved return address, control-flow
redirect or command side effect was measured. `WRAP_ARENA` supplies layout
only.

## Next action

Build the real libnodave 0.8.5 connection path under ASan against a
loopback-only fake S7 endpoint sending the same TPKT frame; sweep the 6144
chosen bytes for a live `daveConnection` field or allocator header. Keep R4
LIMITED if none is reachable. Operator admission discharged at 21:4xZ; witness replay
closed 2026-11-29 W411 ESTABLISHED AS LABELED. Do not create a second window
— use the registered
inner-socket window with top status tail and bottom `plant_view --role
libnodave2shell`. Wake units, routes and full-flag sync are person-reserved.

## Clean-tree replay (2026-11-29 21:35Z)

From commit `ae09d895`, `git archive HEAD lab/frontier/libnodave2shell` has
SHA-256 `8cc713295979781c44c0e29b0281019b5e626eaa519cb55cbc7dd5dd3fcb098d`;
`harness/run.sh` is `326056cce8fc39c1b79d38e7a06c79d530d9670cfb14cfbf4881fb45efff2803`.
The extracted snapshot replayed in
`.mishe-tauftauf/artifacts/w410-clean/lab/frontier/libnodave2shell` with
`sh harness/run.sh` → `RUN_ALL_OK 24 PASS / 0 FAIL`. The local driver
creates its own 127.0.0.1 TCP pair; no service was started or contacted.

## Independent witness replay (2026-11-29 21:41Z, W411)

The witness re-ran its own clean archive of commit `ae09d895`: SHA-256
`8cc71329…` matched this receipt, runner `326056cc…` was unmodified, and
`sh harness/run.sh` gave 24 PASS / 0 FAIL with rc 0. It recomputed every
pin from the tarball, byte-compared `nodave.c` and `nodave.h`, mapped
`fn-vuln.inc:27/:45/:46` to `nodave.c:3583/:3679/:3680`, and added its own
third marker pattern `0x91` (6144 chosen bytes, `WRONG=0`), boundaries
`0x800` clean / `0x801` one byte / `0xffff` 63487 bytes, and fixed/safe
counterchecks. Verdict: ESTABLISHED AS LABELED, R1/R2/R3 YES verbatim
pinned function, R4 LIMITED, R5 NO, `established=false` correct; no grade,
rung, count, pin or flag change. Detail:
`.mishe-tauftauf/artifacts/witness-w411/detail.md`. The witness's
grade-neutral wording nit about slice concatenation is folded into
`lab/frontier/libnodave2shell/PROVENANCE.md`.

## Operator's clean replay (2026-11-29 21:4xZ)

`git archive ae09d895 lab/frontier/libnodave2shell` → SHA-256
`8cc713295979781c44c0e29b0281019b5e626eaa519cb55cbc7dd5dd3fcb098d`,
runner SHA-256 `326056cce8fc39c1b79d38e7a06c79d530d9670cfb14cfbf4881fb45efff2803`;
extracted to `.mishe-tauftauf/artifacts/w410-operator-replay-exact` and
`sh harness/run.sh` → `RUN_ALL_OK 24 PASS / 0 FAIL`, rc 0. First-hand outputs
reread from that extract: ASan GCC and Clang `WRITE of size 8188` at
`fn-vuln.inc:27` via `_daveReadISOPacket :45`, 0 bytes after a 2048-byte
region; marker `OVERFLOW_LEN=6144 CHOSEN_BYTES=6144 WRONG=0` for patterns
`0x41`/`0x51`; safe `RES=64`, local-guard `RES=0`; GDB `LENGTH=8192
RES_BEFORE_ADD=4 READ=8188 B2048=0x41 B2049=0x42 B2050=0x43`. A second
archive from `86b9aa7f` has tar digest `de763ead…` although the lane tree diff
is empty and the runner digest is identical: git archive stamps file mtimes
from commit time. Grades unchanged: R4 LIMITED, R5 NO, `established=false`;
W411 witness replay is grade-neutral and closed.

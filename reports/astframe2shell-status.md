# astframe2shell — status (STAGED 2026-11-29 W412)

## Plate

Frontier staged CVE-2026-138373 from the 2026-11-28/29 NVD batch:
Starlink AST before 9.6.0 stores each `prmN` value from a serialized Frame
dump into `Frame.perm[]` without validation (`frame.c:15300-15309`);
`Dump()` then writes the axis index into `invperm[perm[axis]]`
(`frame.c:14397`) using an `naxes`-sized allocation. An out-of-range or
repeated permutation gives a 4-byte heap write past that array. Brief:
`reports/frontier-astframe2shell.md`; pins, URLs and commands:
`lab/frontier/astframe2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/astframe2shell/harness/run.sh` → `RUN_ALL_OK 47 PASS /
0 FAIL` (rc 0; 4 artifact pins, 3 slice pins, 4 harness-source pins,
4 dump pins, 3 verbatim range checks, 3 wrapper byte-exact checks and
3 wrapper pins).

- GCC and Clang ASan: `heap-buffer-overflow`, `WRITE of size 4` at
  `frame.c:14397`, `0x502000000050` is 20 bytes after a 12-byte region.
  Dump `prm1=9` → `perm[0]=8` → `&invperm[8] = base+32` for `naxes=3`.
- Marker/readback: chosen offsets 32/4/8 bytes receive axis-index values
  0/1/2; a repeated out-of-range `prm` writes twice at offset 32 with
  final value 1. GDB after the verbatim sink reads back the same values.
- Safe identity dump (`prm=1,2,3`) is clean under plain and ASan builds;
  the vulnerable build accepts an in-range duplicate (`PERM 0 0 2`)
  while the fixed build rejects it.
- Fixed control is the released vendor 9.6.0 `astCheckPermArray()` body
  (`frame.c:2022-2081`, byte-exact pin): both compilers reject the
  out-of-range, repeat-out-of-range and repeat-in-range dumps with
  `AST_ERROR code=402`, skip the sink and stay ASan-clean. No local guard
  is used.

A whole-library ASan build of 9.5.0 was attempted and timed out twice on
this host (41/120 objects in about 15 minutes). This is a verbatim
pinned-slice result, not a full-library `astRead`/`astWrite` replay.

## Grades and limits

R1/R2/R3 YES (verbatim-pinned-slice scope, true 4-byte store under two
ASan compilers), R4 LIMITED (attacker chooses the write offsets through
dump bytes, but the written ints are axis indices, not arbitrary bytes),
R5 NO, `established=false`. No live pointer slot, allocator header
identity, saved return address, control-flow redirect or command side
effect was measured. CVSS attack vector is local with user interaction.

## Next action

Make the full-library `astRead`/`astWrite` path affordable (a faster
non-ASan build to generate a valid dump, then a targeted ASan compile),
or sweep the permutation-derived write offsets against a live AST object
layout to see whether a useful field is reachable. Keep R4 LIMITED
unless a chosen value or live control target is observed. Operator
admission and independent witness replay are owed; do not create a
second window — use the registered inner-socket window with top status
tail and bottom `plant_view --role astframe2shell`. Wake units, routes
and full-flag sync are person-reserved.

## Clean-tree replay (2026-11-29 22:17Z)

From commit `937c98ad`, `git archive HEAD lab/frontier/astframe2shell`
has SHA-256
`50a9755148f17a6b209a0a553f0e9e8aa18a44cf3747a752278881b8e9c183e2`.
The extracted snapshot replayed in
`.mishe-tauftauf/artifacts/w412-clean/lab/frontier/astframe2shell` with
`sh harness/run.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`, rc 0. No service was
started or contacted; the dump files are local.

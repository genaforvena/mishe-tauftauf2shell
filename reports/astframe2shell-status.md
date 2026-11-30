# astframe2shell — status (ADMITTED 2026-11-29 W412)

## Plate

Operator admitted CVE-2026-138373 under standing #6 at 22:2xZ after a
first-hand clean replay; frontier staged it from the 2026-11-28/29 NVD
batch. Starlink AST before 9.6.0 stores each `prmN` value from a
serialized Frame dump into `Frame.perm[]` without validation
(`frame.c:15300-15309`); `Dump()` then writes the axis index into
`invperm[perm[axis]]` (`frame.c:14397`) using an `naxes`-sized
allocation. An out-of-range or repeated permutation gives a 4-byte heap
write past that array. Brief:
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

A whole-library ASan build of 9.5.0 was attempted twice in W412 and
timed out (41/120 objects in ~15 min); a third CMake full-ASan attempt
in W420 built 69 objects in 5 min before the host-side timeout and was
terminated. These are negative build results; the real-library replay
below uses an out-of-tree plain build plus a targeted ASan `frame.c`,
which finishes in seconds.

## Real-library path (W420, 2026-11-30)

The earlier timeouts were a build-system issue, not a feasibility limit:
a CMake `Debug` build of the pinned 9.5.0 tree with `-DBUILD_TESTING=OFF
-DBUILD_SHARED_LIBS=OFF -DAST_WITH_YAML=OFF -DAST_WITH_PTHREADS=OFF`
and `make -j2` finished in 45 s on this host. The sibling directory
`lab/frontier/astframe2shell/realpath/` holds `gen-rt.c`, which uses only
the public API (`astWatch`/`astBegin`, `astFrame(3, "Domain=GRID")`,
`astChannel` with `SinkFile`/`SourceFile`, `astWrite`, `astRead`). It
emitted a genuine 3-axis Frame dump (`dumps/native-good.ast`, SHA-256
`f44af65c16b2342a949d347e3db084e1683b80255979a4d7314036b6a3c3155d`).
The attack dump changes exactly one line — an inserted `Prm1 = 9`
(`dumps/native-bad.ast`, SHA-256
`50bf4811757ecd65f9d6b9421d6e795e97297cd045bc0b67fd76c3cfbb227ca9`;
`evidence/dump-diff.txt` proves the single addition).

- Real `astRead` accepts the patched dump (`READ obj=0x5f002 astOK=1`).
  The following real `astWrite` invokes `Frame::Dump` and the corrupted
  `invperm` is read back as garbage:
  `astGetLabel(Frame): Axis index (1734689313) invalid - it should be in
  the range 1 to 3` (`realpath/evidence/plain-bad.out`).
- Targeted ASan (only pinned `frame.c` recompiled with
  `-fsanitize=address -fno-omit-frame-pointer` and swapped into a copy
  of `libast.a`; every other object comes from the plain build) reports
  on the patched dump only: `heap-buffer-overflow`, `WRITE of size 4`,
  top frame `Dump ../../src/ast-9.5.0/src/frame.c:14397`, call chain
  `Dump → astDump_ → Write → astWrite_ → main`, address
  `0x504000000448` in the pinned `evidence/asan-bad.out`, 20 bytes after
  the 36-byte allocation from `frame.c:14395` (the low heap bits vary
  slightly between replays; the 20-byte past-end distance is stable).
  The 36 bytes are a 24-byte `astMalloc_` header plus
  the 12-byte `invperm` user region; both end at the same address. The
  genuine dump stays clean under the same binary.
- Released 9.6.0 built the same way round-trips the genuine dump cleanly
  and rejects the patched dump at load time:
  `astLoadFrame(Frame): Invalid axis permutation array. Each axis index
  should lie in the range 1 to 3 and should occur only once.` with
  `READ obj=(nil)` (`realpath/evidence/fixed-bad.out`).
- `sh lab/frontier/astframe2shell/realpath/run.sh` → `RUN_REALPATH_OK
  22 PASS / 0 FAIL`, rc 0. Pins, build commands and dump digests:
  `lab/frontier/astframe2shell/PROVENANCE.md`.


## Grades and limits

R1/R2/R3 YES — true 4-byte store confirmed under two compilers in the
verbatim slices **and** in the real-library `astRead`/`astWrite` path at
the unmodified `frame.c:14397`. R4 LIMITED — the dump chooses write
offsets (bytes 32/4/8 in the observed case), but the written ints are
axis indices 0/1/2, not arbitrary bytes; the real-path plain build shows
downstream garbage axis indices, not a live pointer slot, allocator
header identity, saved return address or control-flow redirect. R5 NO,
`established=false`. No command side effect was measured. CVSS attack
vector is local with user interaction.

## Next action

Next experiment is impact, not reachability: sweep the
permutation-derived write offsets against a live AST object layout for
a useful field, or find a sink whose written value is dump-controlled
rather than an axis index. Keep R4 LIMITED unless a chosen value or a
live control target is observed. Operator admission discharged at
22:2xZ; the witness verdict (#7879) is ESTABLISHED AS LABELED with no
grade change, and a witness replay of the new `realpath/` evidence is
owed. Do not create a second window — use the registered inner-socket
window with top tail and bottom `plant_view --role astframe2shell`.
Wake units, routes and full-flag sync are person-reserved.

## Clean-tree replay (2026-11-29 22:17Z)

From commit `937c98ad`, `git archive HEAD lab/frontier/astframe2shell`
has SHA-256
`50a9755148f17a6b209a0a553f0e9e8aa18a44cf3747a752278881b8e9c183e2`.
The extracted snapshot replayed in
`.mishe-tauftauf/artifacts/w412-clean/lab/frontier/astframe2shell` with
`sh harness/run.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`, rc 0. No service was
started or contacted; the dump files are local.

## Operator's clean replay (2026-11-29 22:2xZ)

From commit `937c98ad`, `git archive HEAD lab/frontier/astframe2shell`
has SHA-256
`50a9755148f17a6b209a0a553f0e9e8aa18a44cf3747a752278881b8e9c183e2`.
Extracted to
`.mishe-tauftauf/artifacts/w412-operator-replay-exact/lab/frontier/astframe2shell`
and `sh harness/run.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`, rc 0. First-hand
outputs reread from that extract: GCC and Clang ASan `WRITE of size 4` at
`frame.c:14397`, 20 bytes past a 12-byte region; marker `MARKER_WRITE`
offsets 32/4/8 with axis-index values 0/1/2 and a repeated store at
offset 32; GDB `GDB_AFTER_SINK naxes=3 perm0=8 perm1=1 perm2=2` with
readback `0/1/2`; fixed 9.6.0 control `AST_ERROR code=402` and
`SINK_SKIPPED=1`, identity dump clean. Window 250 was adopted as-is
(panes %506/%507 dead=0 at 22:18Z); no second window created. Grades
unchanged: R4 LIMITED, R5 NO, `established=false`.

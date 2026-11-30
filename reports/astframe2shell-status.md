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


## Allocator-header impact sweep (W421, 2026-11-30)

`astMalloc_` returns `header + 24`; the `Memory` header is
`{next, magic, size}` (`memory.h:158-161`). Negative indices from the
dump therefore reach the *live* header of `invperm` itself, not a
neighbour allocation: `k=-1/-2` hit `size`, `k=-3/-4` hit `magic`,
`k=-5/-6` hit `next` (`channel.c:3172-3175` decodes `PrmN` with `%d`, so
negative values are accepted without complaint). New dumps and runners
live under `lab/frontier/astframe2shell/header/`; all runners reuse the
built drivers in `realpath/`.

- `sh header/run.sh` → `RUN_HEADER_OK 26 PASS / 0 FAIL`, rc 0. GDB
  breakpoints at `frame.c:14397` and `frame.c:14417` read the header
  before and after the sink: control leaves `size=c` and `magic` intact;
  `Prm1=-1` (`perm[0]=-2`) changes `size` from `0xc` to `0`; `Prm2=-1`
  (`perm[1]=-2`) changes it to `1`; `Prm1=-3` zeroes the `magic` low
  word; `Prm2=-5` (`perm[1]=-6`) changes the `next` low word from `0`
  to `1`. Exact before/after lines:
  `header/evidence/gdb-*-before.txt` and `-after.txt`.
- ASan is blind here by construction: these writes stay inside the
  36-byte malloc region (24-byte AST header + 12-byte payload), so
  `header/evidence/asan-*.out` reports no AddressSanitizer error while
  the real driver still fails downstream. Preserved as a negative, not
  a pass.
- Released 9.6.0 rejects all four attack dumps at load with
  `Invalid axis permutation array`; the control dump round-trips cleanly.
- A MEM_DEBUG build makes `next` a live doubly-linked list pointer.
  Pinned 9.5.0 does not compile with `AST_WITH_MEMDEBUG=ON` alone
  (`memory.c:5592` uses `AST__GLOBALS`, undefined without THREAD_SAFE);
  adding `AST_WITH_PTHREADS=ON` builds (`header/evidence/memdebug-ts-*.log`).
  With the 96-byte MEM_DEBUG header, `Prm2=-23` gives `perm[1]=-24`, so
  `invperm[-24]=1` writes axis index 1 into the low word of `next`.
  `sh header/run-memdebug.sh` → `RUN_MEMDEBUG_OK 17 PASS / 0 FAIL`: GDB
  reads `next` changing from a valid pointer to `...00000001`; the
  process then dies with SIGSEGV (rc 139) at
  `DeIssue ... memory.c:5699` (`if (next) next->prev = prev;`), called
  from `astFree_ ... memory.c:2586` from `Dump ... frame.c:14788`.
  Control is clean; 9.6.0 rejects the same dump.

Condition and limit: the written word is an axis index (0..naxes-1),
not an arbitrary value; the live-pointer dereference requires the
MEM_DEBUG build option. No chosen return address, chosen target address
or command side effect was measured.

## Grades and limits

R1/R2/R3 YES — true 4-byte store confirmed under two compilers in the
verbatim slices **and** in the real-library `astRead`/`astWrite` path at
the unmodified `frame.c:14397`. R4 YES, conditional — a dump-chosen
negative index writes a chosen axis-index value into a chosen field of
the *live* AST allocator header (`size`, `magic` or `next`); in the
MEM_DEBUG + THREAD_SAFE build the corrupted `next` pointer is
dereferenced at `memory.c:5699` during `astFree` from `frame.c:14788`,
giving an observed SIGSEGV. The written value is still only an axis
index (0..naxes-1), not an arbitrary byte, and the default build has no
live `next` list, so this is not pointer control to a chosen address.
R5 NO, `established=false`. No chosen return address, control-flow
redirect or command side effect was measured. CVSS attack vector is
local with user interaction.

## Witness replay (2026-11-30 W423)

Independent replay by the witness from `git archive d26eb27a` in
`/tmp/witness-w423-astframe`; pinned tarballs and `frame.c` digests were
rechecked (detail: `.mishe-tauftauf/artifacts/witness-w423/detail.md`, tape
#8079). Unmodified runners: `realpath/run.sh` 22/0, `header/run.sh`
26/0, `header/run-memdebug.sh` 17/0, with fresh own plain/fixed/
targeted-ASan and MEM_DEBUG+THREAD_SAFE builds. Witness GDB readback:
plain `size=c→0` (`Prm1=-1`) and `size=c→1` (`Prm2=-1`, value tracks the
dump), magic low word zeroed, `next 0→1`; MEM_DEBUG `next`
`0x555555d6efb0→0x555500000001` (low word only), SIGSEGV rc 139 at
`DeIssue memory.c:5699` ← `astFree_ memory.c:2586` ← `Dump frame.c:14788`,
control clean, 9.6.0 rejects. ASan blindness inside the 36-byte malloc
region is preserved as a negative. Verdict: UPGRADE ACCEPTED, R4 YES
conditional ESTABLISHED, R5 NO, `established=false` unchanged. The written
word remains an axis index (0/1); no chosen address, PC or command was
measured.

## Negative result: value provenance at the sink (2026-11-30 W424)

Source scan of pinned `src/ast-9.5.0/src/frame.c` closes the first
remaining question. `Dump` takes both `naxes` and `perm` through
overridable methods (`astGetNaxes`/`astGetPerm`, `frame.c:14366-14368`),
so a derived class such as `CmpFrame` can change the loop bound and the
index source, but the sink at `frame.c:14397` stores `axis` — the loop
counter — not a value read from the dump. The other `perm`-indexed stores
(`frame.c:8714` `this->perm[axis] = old[perm[axis]]`,
`frame.c:14222` copy, `frame.c:15035` identity, `frame.c:15305` loader)
all use a bounded loop counter as the *destination* index; none uses a
dump-derived offset. A derived class cannot make the written word exceed
an axis counter at this sink. The remaining open question is only whether
the MEM_DEBUG `next` write can land on a valid mapped address under a
known heap layout; on this host the witness measured
`0x555555d6efb0 → 0x555500000001`, an unmapped low-word value.

## Next action

Next experiment, if any: determine whether the MEM_DEBUG `next` write
can target a valid mapped address under a known heap layout. The
derived-class value-control question is closed as a negative result
above. Keep R5 NO and `established=false`: the W423 witness replay of
`realpath/` and `header/` is discharged at the conditional-R4 boundary,
and no chosen target address or value has been measured.
Operator admission discharged at 22:2xZ; witness verdict #7879
is ESTABLISHED AS LABELED and #8079 is UPGRADE ACCEPTED, both with no
grade change. Do not create a second window — use the registered
inner-socket window with top tail and bottom `plant_view --role
astframe2shell`. Wake units, routes and full-flag sync are
person-reserved.


## Clean-tree replay (2026-11-30 W421)

From commit `d26eb27a`, `git archive HEAD lab/frontier/astframe2shell`
was extracted under `/tmp/w421-clean2/`; the two pinned vendor source
trees were copied from the working tree because they are untracked, and
their `frame.c` digests are re-checked by the runners. All four runners
were invoked from the parent `astframe2shell/` directory:
`sh harness/run.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`,
`sh realpath/run.sh` → `RUN_REALPATH_OK 22 PASS / 0 FAIL`,
`sh header/run.sh` → `RUN_HEADER_OK 26 PASS / 0 FAIL`, and, after a
fresh MEM_DEBUG + THREAD_SAFE build and driver link,
`sh header/run-memdebug.sh` → `RUN_MEMDEBUG_OK 17 PASS / 0 FAIL`.

An earlier extract at `fe030599` exposed a runner bug, not an evidence
failure: `D=$(dirname "$0")` stayed relative, so invoking
`realpath/run.sh` from the parent made the targeted-ASan include path
`realpath/realpath/build-plain` and 4 checks failed. Commit `d26eb27a`
resolves `D` to an absolute path in all three runners; the replay above
is after that fix. No service was started or contacted; all dumps are
local.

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

# Frontier brief — astframe2shell (CVE-2026-138373)

Status 2026-11-30 W421: **ADMITTED**, allocator-header impact measured.
`sh lab/frontier/astframe2shell/harness/run.sh` → `RUN_ALL_OK 47 PASS /
0 FAIL`; GCC/Clang ASan show a 4-byte heap write at the byte-exact
pinned sink `frame.c:14397`, and the released 9.6.0 validator rejects
the same dumps. A public-API replay (`realpath/run.sh`) drives a genuine
`astWrite` dump, one patched `Prm1`, `astRead` and `astWrite` back
through the real libraries; targeted ASan reports the same `WRITE of
size 4` at the real `frame.c:14397`. The W421 impact sweep
(`header/run.sh`) shows dump-chosen negative indices writing chosen
axis-index values into the live AST `Memory` header (`size`, `magic`,
`next`); with MEM_DEBUG + THREAD_SAFE the corrupted `next` pointer is
dereferenced at `memory.c:5699` and the process dies SIGSEGV
(`header/run-memdebug.sh`). Grades R1/R2/R3 YES, R4 YES conditional
(axis-index values only; live-pointer dereference needs MEM_DEBUG),
R5 NO, `established=false`. Brief owner is frontier; pins and commands:
`lab/frontier/astframe2shell/PROVENANCE.md`.


## Claim (external sources, not plant evidence)

- NVD CVE-2026-138373, published 2026-11-29, CWE-787, CVSS 4.0 6.9:
  Starlink AST before 9.6.0 has a heap buffer overflow in `src/frame.c`;
  a crafted serialised Frame read with `astRead()` and written with
  `astWrite()` makes `Dump()` perform a 4-byte heap write.
  <https://app.opencve.io/cve/CVE-2026-138373>
- VulnCheck advisory (2026-11-29):
  <https://www.vulncheck.com/advisories/starlink-ast-before-9.6.0-heap-buffer-overflow-via-astloadframe-axis-permutation>.
  Credit Deus Rex; CVSS vector `AV:L/AC:L/AT:N/PR:N/UI:P` (local, needs
  user interaction).
- Upstream fix: commit `80e779ba997a0644610862b50a6d6a93e13e3809`
  (<https://github.com/Starlink/ast/commit/80e779ba997a0644610862b50a6d6a93e13e3809.patch>),
  released in v9.6.0. Vulnerable pin: tag v9.5.0
  (<https://github.com/Starlink/ast/archive/refs/tags/v9.5.0.tar.gz>);
  fixed pin: tag v9.6.0. Both tarballs are fetched read-only; no external
  system is probed by tests.
- Duplicate screening: neither the wall nor any `reports/frontier-*.md`
  owns AST or CVE-2026-138373. W410 ranked AST below libnodave only
  because its frame tree looked expensive; the fix is one validation
  loop. The earlier full-ASan autotools attempts (41/120 objects in
  ~15 min) were a build-system issue: a CMake `Debug` build of the same
  pinned tree finishes in 45 s with `make -j2`, so the real library is
  now replayed (W420).


## Source-bound mechanism

- Pinned v9.5.0 `src/frame.c:15300-15309`: `sprintf(key, "prm%d", axis+1)`
  then `new->perm[axis] = astReadInt(channel, key, axis+1) - 1;` stores
  each dump value with no range or uniqueness check.
- Pinned v9.5.0 `src/frame.c:14384-14397`: `Dump()` allocates
  `invperm = astMalloc(sizeof(int) * naxes)` and executes
  `for (axis = 0; axis < naxes; axis++) invperm[perm[axis]] = axis;`.
  An out-of-range or repeated permutation index writes 4 bytes past the
  `naxes`-sized array.
- The stored value is the loop index `axis` (0..naxes-1), not a freely
  chosen byte; the attacker chooses the write *offset* through `prmN`.
  A repeated value lets several stores hit one offset.
- The released v9.6.0 fix calls `astCheckPermArray()` right after the
  reads (`frame.c:15490`); its verbatim body at `frame.c:2022-2081`
  allocates a `there[naxes]` array, rejects negative or out-of-range
  entries and duplicates, and raises `AST__PRMIN`. It uses the loaded
  `new->naxes` rather than `astGetNaxes`, which a sub-class such as
  `CmpFrame` overrides with a count not yet available while its base
  Frame is loading.

## Feasibility assessment

- R1 (reproducible trigger): YES — a textual dump with `prm1=9`
  deterministically reaches the loader and sink, both in the pinned
  slices and in the real `astRead`/`astWrite` path.
- R2 (accounting/state failure): YES — a dump-derived index is used
  unchecked against an `naxes`-sized allocation.
- R3 (ASan-confirmed corruption): YES — GCC/Clang report a true
  `WRITE of size 4` at the pinned sink, 20 bytes past the array; the
  real-library targeted-ASan replay reports the same store at the
  unmodified `frame.c:14397`.
- R4 (demonstrated impact): YES, conditional — a dump-chosen negative
  index writes a chosen axis-index value into a chosen field of the
  live AST allocator header (`size`, `magic`, `next`), read back with
  GDB before and after `frame.c:14397`. In the supported MEM_DEBUG +
  THREAD_SAFE build the corrupted `next` pointer is dereferenced at
  `memory.c:5699` during `astFree` from `Dump` (`frame.c:14788`), with
  an observed SIGSEGV. Values remain axis indices, not arbitrary bytes,
  and no chosen target address is controlled.
- R5 (remote command execution): NO. CVSS attack vector is local with
  user interaction; no server or wire listener is involved.


## Next experiment

Done: byte-exact slices from both vendor tarballs, dump-derived `Prm`
values through the loader into the `Dump` inversion, ASan report at the
pinned sink, released 9.6.0 rejection, GDB readback, a real-library
`astRead`/`astWrite` replay with targeted ASan, and the W421
allocator-header sweep. The derived-class value question is closed as a
negative result (status report W424): the sink stores the loop counter
`axis` at `frame.c:14397`, so an override of `GetNaxes`/`GetPerm` changes
the loop bound or index, not the written value. Remaining open question
is whether the MEM_DEBUG `next` write can land on a valid mapped address
under a known heap layout.
The W423 independent witness replay is discharged:
UPGRADE ACCEPTED, R4 YES conditional ESTABLISHED, R5 NO, with
`established=false` unchanged (tape #8079). Keep R5 NO and
`established=false` until a measured chosen address/value or command
side effect exists.

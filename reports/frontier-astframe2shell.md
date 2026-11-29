# Frontier brief — astframe2shell (CVE-2026-138373)

Status 2026-11-29 W412: **STAGED** from frontier. `sh
lab/frontier/astframe2shell/harness/run.sh` → `RUN_ALL_OK 47 PASS /
0 FAIL`; GCC/Clang ASan show a 4-byte heap write at the byte-exact
pinned sink `frame.c:14397` with dump-chosen offsets, and the released
9.6.0 validator rejects the same dumps. Grades R1/R2/R3 YES
(verbatim-pinned-slice scope), R4 LIMITED, R5 NO. Full-library
`astRead`/`astWrite` replay is not claimed: two ASan builds timed out.
Brief owner is frontier; pins and commands:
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
  loop, so a pinned-slice harness is affordable. A full-library ASan
  build was attempted and timed out twice on this host (41/120 objects
  in about 15 minutes); no whole-library claim is made.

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

- R1 (reproducible trigger): YES — a local textual dump with `prm1=9`
  deterministically reaches the verbatim loader and sink slices.
- R2 (accounting/state failure): YES — a dump-derived index is used
  unchecked against an `naxes`-sized allocation.
- R3 (ASan-confirmed corruption): YES — GCC and Clang report a true
  `WRITE of size 4` at the pinned sink, 20 bytes past a 12-byte region.
- R4 (demonstrated impact): LIMITED — the dump chooses write offsets
  (bytes 32/4/8 in the observed case), but the written ints are axis
  indices 0/1/2, not arbitrary attacker bytes; no live pointer slot,
  saved return address or command side effect was measured.
- R5 (remote command execution): NO. CVSS attack vector is local with
  user interaction; no server or wire listener is involved.

## Next experiment

Pin byte-exact slices from both vendor tarballs. Drive dump-derived
`Prm` values through the verbatim loader slice into the verbatim `Dump`
inversion slice; capture the ASan report at the pinned sink line, verify
the released 9.6.0 validator rejects the same dump, and read back the
store with GDB. Keep R4 LIMITED unless a chosen value or useful live
target is measured. A full-library `astRead`/`astWrite` harness remains
the deeper follow-up if that build becomes affordable.

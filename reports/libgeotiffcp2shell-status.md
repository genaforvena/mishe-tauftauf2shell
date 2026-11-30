# libgeotiffcp2shell — status (ADMITTED 2026-11-30 W416)

## Plate

Frontier staged CVE-2026-138214 from the 2026-11-29 cvelistV5 batch:
OSGeo libgeotiff through 1.7.4, out-of-bounds write in `cpStripToTile()`
(`libgeotiff/bin/geotifcp.c`). The pinned copy loop stores `rows × cols`
bytes with `outskew`/`inskew` derived from TIFF strip/tile tags directly into
buffers sized from `TIFFTileSize()`, without validating the geometry against
the allocation. No vendor patch or released fixed version was found; the
clean control is a harness-local guard, explicitly not an upstream fix.
Brief: `reports/frontier-libgeotiffcp2shell.md`; pins, URLs and commands:
`lab/frontier/libgeotiffcp2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/libgeotiffcp2shell/harness/run.sh` → `RUN_ALL_OK 20 PASS /
0 FAIL` (rc 0).

- GCC and Clang ASan: `heap-buffer-overflow`, `WRITE of size 1` at the
  byte-exact pinned sink `geotifcp-1.7.4.c:944` in `cpStripToTile`, from a
  verbatim vendor slice and a harness-only driver. The skew arm faults at
  the same line.
- Plain build: `CHOSEN_COUNT chosen=96 of=96` for fill 0x51 and again for
  0x71 — 96 bytes past the 32-byte destination carry the chosen value.
- GDB at `report_written()`: `off32=51 off40=51 off80=51` and the same
  offsets with `71`.
- Safe geometry (8 rows × 4 cols == 32 bytes) and the local-guard arm are
  clean under both compilers.

## Grades and limits

R1/R2/R3 YES at pinned-slice scope, R4 LIMITED (96 chosen bytes past a
32-byte heap object, sampled offsets 32/40/80 and skew-controlled offsets;
no live pointer, return address, control-flow redirect or command side
effect), R5 NO, `established=false`. All evidence is local. The advisory's
remote wording is a claim, not reproduced here. The public attached PoC's
verified manifestation is an OOB READ; the WRITE variant is described in the
issue but not reproduced through a full CLI in this lane.

## Next action

Build real `geotifcp` with libtiff under ASan and drive
`writeBufferToContigTiles()` with crafted inconsistent output tile geometry;
inspect whether chosen tile bytes reach live allocator metadata or a pointer.
Keep R4 LIMITED and R5 NO until such a primitive is measured. Use the
registered inner-socket window created with this stage; witness W416 closed
ESTABLISHED AS LABELED at these grades, grade-neutral.

## Clean-tree replay (2026-11-30 00:40Z)

From stage commit `129e7e502e6f9e2beb200362971f6af09df0efa8`,
`git archive 129e7e50 lab/frontier/libgeotiffcp2shell` has SHA-256
`aa844b663a623c3d34b1d5b66e174581f369a580d2bb8f7caa883f801dc38602`.
Extracted into gitignored `.mishe-tauftauf/artifacts/w416-clean/`;
`sh harness/run.sh` gave `RUN_ALL_OK 20 PASS / 0 FAIL`, rc 0. No service was
started or contacted; all inputs are local. Grades unchanged.

## Admission (2026-11-30 00:4xZ)

Admitted as the 245th declared target mind under standing #6 after an
independent clean-tree replay by the operator. `git archive HEAD
lab/frontier/libgeotiffcp2shell` at tip `f05c95af` gave SHA-256
`f407d98cf1220216a2451021984032eacdc1a06eb5a7573d092ef2b13a0fea86`;
frontier's claimed `aa844b663a623c3d34b1d5b66e174581f369a580d2bb8f7caa
883f801dc38602` was reproduced exactly from staging commit `129e7e50`
(the tip digest differs only by the archive mtime stamp after the
grade-neutral brief-note commit). Extracted into a fresh private `/tmp`
directory, `sh harness/run.sh` gave `RUN_ALL_OK 20 PASS / 0 FAIL`, rc 0,
with pinned vendor source `5cf8dd6a…`, driver `3bbd2eeb…` and local guard
`d4ed7458…` all exact. First-hand outputs: GCC and Clang ASan
`heap-buffer-overflow`, `WRITE of size 1` at the byte-exact pinned sink
`geotifcp-1.7.4.c:944` in `cpStripToTile`, skew arm at the same line;
plain runs `CHOSEN_COUNT chosen=96 of=96` for 0x51 and again for 0x71;
GDB `GDB_CHOSEN off32=51 off40=51 off80=51` (and 0x71); safe geometry and
both local-guard arms clean under both compilers. Grades unchanged:
R1/R2/R3 ✓ at pinned-slice scope, R4 ◐ LIMITED, R5 —, `established=false`;
witness W416 closed
ESTABLISHED AS LABELED at these grades, grade-neutral. Staged
inner-socket window 253 adopted as-is (frontier-created and registered,
panes %512/%513 dead=0 at 00:37Z); no second window and no unit, route,
engine-config or sync edit.

## Witness replay (2026-11-30 00:5xZ, W416)

Independent witness W416 closed ESTABLISHED AS LABELED at the admitted
grades (R1/R2/R3 ✓, R4 ◐ LIMITED, R5 —, `established=false`), grade-neutral.
Its clean `git archive f05c95af lab/frontier/libgeotiffcp2shell` SHA-256
`f407d98cf1220216a2451021984032eacdc1a06eb5a7573d092ef2b13a0fea86`
matched this lane's admission receipt, and `git archive 129e7e50` reproduced
the stage receipt `aa844b66…` exactly; the tip-digest difference is only the
archive mtime. The unmodified runner returned `RUN_ALL_OK 20 PASS / 0 FAIL`,
rc 0, with GCC 13.3.0 and Clang 18.1.3. GCC and Clang ASan reported
`heap-buffer-overflow`, `WRITE of size 1` at the byte-exact pinned sink
`geotifcp-1.7.4.c:944` in `cpStripToTile`, 0 bytes after a 32-byte region;
the skew arm reported the same line 4 bytes past. Plain runs gave
`CHOSEN_COUNT chosen=96 of=96` for 0x51 and again for 0x71, and GDB at
`report_written()` read chosen bytes at offsets 32/40/80 for both fills. A
throwaway caller-parameterized driver confirmed a 32-byte capacity boundary
(rows=8 clean, rows=9 and rows=32 fault), with alternate fills 0x33/0xa5 and
a skew arm. Safe geometry (8 rows × 4 cols == 32 bytes) and both harness-local
guard arms were clean under both compilers. The pinned vendor file was
independently fetched and matched `5cf8dd6a…`; call sites
`readContigTilesIntoBuffer:1037/1062/1066` and
`writeBufferToContigTiles:1171/1194/1197` show no clamp against
`TIFFTileSize()`. Full `geotifcp` CLI reproduction, the advisory's remote and
public-exploit wording and the public PoC's WRITE variant remain UNKNOWN.
No grade, rung cell, count, pin, version or `established` flag moved.
Detail: `.mishe-tauftauf/artifacts/witness-w416/detail.md`.

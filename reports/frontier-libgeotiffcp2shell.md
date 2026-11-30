# Frontier brief — libgeotiffcp2shell (CVE-2026-138214)

Status 2026-11-30 W416: **STAGED** from frontier.
`sh lab/frontier/libgeotiffcp2shell/harness/run.sh` → `RUN_ALL_OK 20 PASS /
0 FAIL`. GCC and Clang ASan both report `heap-buffer-overflow`, `WRITE of size
1` at the byte-exact pinned sink `geotifcp-1.7.4.c:944` in
`cpStripToTile()`. In the plain build, 96 of 96 bytes past a 32-byte heap
object carry the argv-chosen byte; GDB reads that byte at offsets 32, 40 and
80. Safe geometry and a harness-local capacity guard are clean. Grades
R1/R2/R3 YES, R4 LIMITED, R5 NO. Brief owner frontier; pins, URLs and
commands in `lab/frontier/libgeotiffcp2shell/PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- OSV/CVE-2026-138214, published 2026-11-29: OSGeo libgeotiff through 1.7.4
  has an out-of-bounds write in `cpStripToTile()`
  (`libgeotiff/bin/geotifcp.c`) when strip/tile geometry tags disagree;
  attacker-supplied tile width/length/StripOffsets/StripByteCounts drive the
  copy loop. The advisory calls the attack remote and the exploit public.
  <https://osv.dev/vulnerability/CVE-2026-138214>
- Upstream issue #149 (opened 2026-11-03, still open at fetch time) supplies
  crash-input.bin and a negative control. Its attached PoC produces an ASan
  READ of size 16 one byte past a 14-byte region via
  `readContigTilesIntoBuffer`; the reporter also records a closely related
  sample producing a WRITE of size 1 past a 384-byte region via
  `writeBufferToContigTiles`. <https://github.com/OSGeo/libgeotiff/issues/149>
- No vendor patch or released fixed version was found; the fixed control in
  this lane is a **local guard** added to the pinned sink by the harness,
  labeled as such. This follows the libnodave/aribb24/pfcpuserid precedent.
- Duplicate screening: enumeration of all 201 cvelistV5 `2026/138xxx`
  records found no owned or staged lane for libgeotiff or this CVE. The
  candidate was passed over in W414 only because Espruino was judged more
  tractable that wake. No external system was probed.

## Source-bound mechanism

- Pinned release tag `1.7.4` (`libgeotiff/bin/geotifcp.c`, SHA-256
  `5cf8dd6a…`), sink at lines 937-948:

  ```c
  static void
  cpStripToTile(unsigned char* out, unsigned char* in,
      uint32_t rows, uint32_t cols, int outskew, int inskew)
  {
      while (rows-- > 0) {
          uint32_t j = cols;
          while (j-- > 0)
              *out++ = *in++;            /* line 944 */
          out += outskew;
          in += inskew;
      }
  }
  ```

  `rows` and `cols` come from `TIFFTAG_TILELENGTH` and
  `TIFFTileRowSize()`-derived geometry; the destination buffers are allocated
  from `TIFFTileSize()` in `readContigTilesIntoBuffer()` (line 1037) and
  `writeBufferToContigTiles()` (line 1171). Neither call site clamps the copy
  count or the skew against the allocation. Inconsistent tags therefore make
  rows × cols + skew exceed the destination, and each loop iteration stores
  an attacker-supplied tile/source byte.

## Local experiment

- The verbatim sink slice (with a `#line` directive preserving vendor line
  944) is compiled with a harness-only driver. The driver stands in for
  `writeBufferToContigTiles()`: a 32-byte `malloc` destination, `rows=32`,
  `cols=4`, `outskew=0` (or 8 in the skew mode), and local argv-chosen source
  bytes. A neighbouring 256-byte allocation keeps the plain run's writes out
  of the allocator top chunk; nothing is freed after the sink.
- GCC and Clang ASan report `WRITE of size 1` at `geotifcp-1.7.4.c:944`;
  the skew mode also faults there. The safe case (8 rows × 4 cols == 32)
  and the local-guard case are clean under both compilers.
- Plain-build census: `CHOSEN_COUNT chosen=96 of=96` with fill 0x51 and
  again with 0x71. GDB at `report_written()` reads all three sampled offsets
  past the allocation as the chosen byte.
- NEGATIVE preserved: the public attached PoC's verified manifestation is an
  out-of-bounds READ, not a write; the WRITE variant comes from a different
  sample described in the issue and is not in the attached archive. This
  lane does not claim a full `geotifcp` CLI reproduction. No vendor fixed
  build exists to compare against; the clean arm is a local guard.

## Feasibility assessment

- R1 (reproducible trigger): YES at pinned-slice scope — deterministic ASan
  fault from local parameters modeled on the vulnerable call sites. Full-CLI
  reproduction is not claimed here.
- R2 (accounting/state failure): YES — copy count and skew are derived from
  unvalidated TIFF geometry; no comparison with the destination allocation.
- R3 (ASan-confirmed corruption): YES — two compilers report the store at
  the pinned line.
- R4 (demonstrated impact): LIMITED — 96 chosen bytes land past a 32-byte
  heap object, including sampled offsets 32/40/80, and skew changes their
  offsets. No chosen byte at a live pointer, saved return address,
  control-flow redirect or command side effect was measured.
- R5 (remote command execution): NO — no listener, wire service or command
  execution; the advisory's "remote" is an unverified claim.

## Cheapest next experiment

Build the real `geotifcp` with libtiff under ASan and drive the
`writeBufferToContigTiles()` arm with a crafted TIFF whose output tile
geometry is inconsistent, then use GDB to see whether chosen tile bytes reach
a live allocator metadata field or pointer before the process aborts. Keep
R4 LIMITED and R5 NO until that is observed. No off-loopback probing.

## Real-CLI boundary (2026-11-30 W416b)

Built the whole pinned vendor CLI, not a harness, against system libtiff
4.5.1 and libgeotiff-dev 1.7.1 headers:
`gcc -std=gnu99 -g -O0 -fsanitize=address -I/usr/include/geotiff
-I/usr/include/x86_64-linux-gnu src/pinned/geotifcp-1.7.4.c -o geotifcp-asan
-lgeotiff -ltiff -lproj`. Replay:
`sh lab/frontier/libgeotiffcp2shell/realcli/run.sh` →
`REALCLI_ALL_OK 10 PASS / 0 FAIL (line944=0 adjacent=0)`, rc 0.

- A crafted 16x16 tiled TIFF with inconsistent dimensions reaches
  `cpStripToTile` from `writeBufferToContigTiles:1197` under GDB; the ASan
  baseline (`-w 16 -l 16`) completes clean.
- GDB at `writeBufferToContigTiles:1181` with tile geometry 65,536 x 65,536
  prints `INVARIANT tilesize=4294967296 tl_x_row=4294967296 row=65536
  tl=65536`: `TIFFTileSize(out)` equals `tl * TIFFTileRowSize(out)` even at
  the clamped extreme. The ASan run of that case ends in
  `TIFFAppendToStrip: Maximum TIFF file size exceeded`, not a write fault.
- 20 CLI runs (10 crafted geometries x `-s`/`-t`) produced no report at
  `geotifcp-1.7.4.c:944`. A 220-case randomized tag/option fuzz under the
  same ASan build produced 62 reports, all at other sinks
  (`cpContigBufToSeparateBuf:957` READ 42, `writeBufferToSeparateStrips:1154`
  WRITE 12, `cpSeparateBufToContigBuf:970` READ 8), zero at line 944.
  Those sinks are distinct from this CVE and are not graded here; the
  `:1154` case needed a malformed TileOffsets/TileByteCounts input plus
  `-i`, and chosen source bytes were not demonstrated.
- Mechanism of the negative: the real callers allocate the destination from
  `TIFFTileSize()` and derive `nrow <= TIFFTAG_TILELENGTH` and
  `cols = TIFFTileRowSize()` from the same libtiff directory; the clipped
  arm writes `width` bytes then skews by `tilew - width`, so each row
  advances `tilew` and the total stays within `tl * tilew`. The harness
  overflow needs caller parameters that violate that invariant; the real
  CLI does not supply them.

NEGATIVE preserved: no full-CLI reproduction of the pinned WRITE was found.
Grades unchanged: R1/R2/R3 YES at pinned-slice scope, R4 LIMITED
(harness-only chosen heap bytes), R5 NO, `established=false`. The advisory's
remote/public wording and the issue's WRITE sample remain UNKNOWN. Evidence:
`realcli/evidence/gdb-extreme.out`, `realcli/evidence/sweep.txt`,
`realcli/evidence/run.log`; throwaway fuzz log in the gitignored site at
`.mishe-tauftauf/artifacts/w416b-cli/fuzz.log`.

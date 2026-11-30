# PROVENANCE — libgeotiffcp2shell (CVE-2026-138214)

## Vendor bytes and advisory (read-only provisioning, fetched 2026-11-30)

- OSV: <https://osv.dev/vulnerability/CVE-2026-138214> — OSGeo libgeotiff
  through 1.7.4, out-of-bounds write in `cpStripToTile()`
  (`libgeotiff/bin/geotifcp.c`), published 2026-11-29, CWE-787.
- Upstream issue #149: <https://github.com/OSGeo/libgeotiff/issues/149> —
  public crash-input.bin / negative-control.zip, ASan report at
  `geotifcp.c:944` via `readContigTilesIntoBuffer`; the reporter also records
  a related sample with a WRITE of size 1 past a 384-byte region via
  `writeBufferToContigTiles`. Issue open at fetch time; no vendor patch or
  released fixed version was found. The control is therefore a harness-local
  guard, explicitly not an upstream fix.
- Public PoC archive referenced by the issue:
  <https://github.com/user-attachments/files/34296977/poc.zip>. It was not
  needed for the pinned-slice replay and was not fetched or executed here.

| fetched artifact | local file | SHA-256 |
| --- | --- | --- |
| `geotifcp.c` at release tag `1.7.4` | `src/pinned/geotifcp-1.7.4.c` | `5cf8dd6abbc072fef9f6ba78883b1886c7ebac1574e11a9f0d9429afc57fcf01` |

The tag name is `1.7.4` (not `v1.7.4`); file path inside the repository is
`libgeotiff/bin/geotifcp.c`. The pinned sink is lines 937-948; the store is at
line 944, `*out++ = *in++;`.


`harness/run.sh` regenerates the slice from the pinned file on each run and
verifies every SHA-256 pin.

| slice / source | range | SHA-256 |
| --- | --- | --- |
| `slices/sink.inc` | `geotifcp-1.7.4.c:937-948` | `1fda7acfce0dd6e00e66625252fa628d62200a41cffa38649801e11afd0f11ed` |
| `driver.c` | harness-only driver | `3bbd2eeb33c555a518ecc8a38b88756bdbc676e70d26b6eb9de9dd2c2f1704f6` |
| `sink-guard.inc` | local-guard control slice | `d4ed74584c082401e0d6ab62be9064ea7f0149a66ee6e2198a3011c65aca746c` |

The `#line 937 "geotifcp-1.7.4.c"` directive keeps ASan line numbers aligned
with the pinned vendor file. `driver.c` supplies only `uint32_t`, `malloc`,
`memset` and globals; the sink itself is the vendor bytes. The driver stands
in for `writeBufferToContigTiles()`: a 32-byte destination `malloc` stands in
for `TIFFTileSize(out)`, `rows=32` for `TIFFTAG_TILELENGTH`, `cols=4` for
`TIFFTileRowSize(out)`; the `skew` mode uses `outskew=8`. A neighbouring
256-byte allocation keeps the plain build's overwritten bytes out of the
allocator's top chunk; no heap object is freed after the sink.

`GUARDED` builds the local guard, a one-line capacity check added to the
verbatim sink using harness globals. It is **not** a vendor patch: no upstream
fix exists at this time. `ASAN_BUILD` suppresses plain-only reads past the
allocation so safe/guard controls stay ASan-clean.

## Command and observed output

```
sh lab/frontier/libgeotiffcp2shell/harness/run.sh
```

`RUN_ALL_OK 20 PASS / 0 FAIL`, rc 0. GCC and Clang ASan both report
`heap-buffer-overflow`, `WRITE of size 1` at byte-exact
`geotifcp-1.7.4.c:944` in `cpStripToTile`. Safe input (8 rows) and the local
guard are clean under both compilers. Plain build census: 96 of 96 bytes
past the 32-byte allocation carry argv-chosen values (0x51 or 0x71); GDB
reads `off32/off40/off80` as the chosen byte in both runs.

No network, no service, no off-loopback probe; advisory and source fetches
were read-only provisioning. The public advisory's "remote" wording is a
claim: this lane exercises local supplied bytes through a pinned slice, not a
live wire service.

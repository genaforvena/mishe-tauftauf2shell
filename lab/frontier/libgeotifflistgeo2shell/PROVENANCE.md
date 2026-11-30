# PROVENANCE — libgeotifflistgeo2shell (CVE-2026-138215)

Staged 2026-11-30 W419 by `frontier`. Pinned-function scope from upstream
libgeotiff `75cfca539667c6483e796b24b78ecef72e311a1a`
(`libgeotiff/geotiff_proj4.c`), distinct from the owned `libgeotiffcp2shell`
lane (`geotifcp.c cpStripToTile`, CVE-2026-138214).

## Pins and sources (read-only provisioning)

- NVD record: <https://nvd.nist.gov/vuln/detail/CVE-2026-138215>, published
  2026-11-29T11:16:57Z; CWE-119/CWE-787; `AV:N/AC:L/PR:N/UI:R`.
- Upstream issue: <https://github.com/OSGeo/libgeotiff/issues/150>,
  opened 2026-11-03, state OPEN at 2026-11-30 02:45Z, no fix commit and no
  released fixed version found. The control here is a harness-local guard,
  explicitly not a vendor fix.
- Public PoC zip: <https://github.com/user-attachments/files/34297006/poc.zip>,
  SHA-256 `76193bb2b5557c5390f9ac523a165b2854af50ada2cc5e614bfda446d0bb0d71`.
  `crash-input.bin` SHA-256 `efc9eb3f37b28b4cee9ecccba929772e70d6a4f1fdaed4da43fd12655923ce9b`,
  `negative-control.bin` SHA-256 `3e66bd033643588974f6d4088ed3bb4642ff701d01241809744aa41179934f5c`,
  both matching the zip's own manifests.
- Pinned source blob:
  <https://raw.githubusercontent.com/OSGeo/libgeotiff/75cfca539667c6483e796b24b78ecef72e311a1a/libgeotiff/geotiff_proj4.c>,
  SHA-256 `e5be9deea5e1a9c928a25209b52b633a8f69662bb9484d1aae57f510ee66296d`.
- Driver SHA-256 `0143497fd76b0d60f5b9a2d5e577b62b057f376d9f8308a49dc75a3398cf750b`;
  runner SHA-256 `c9f432db568d464da4d7518e61ccdf0ffb994b85872feaf6f9fbbe06838da26c`.

## Sink, exactly as pinned

`geotiff_proj4.c:30-53` (`GTIFProj4AppendEllipsoid`): when the ellipsoid is
not one of the four named WGS84/Clarke/GRS80 constants and both semi-axes are
nonzero, `sprintf(pszProjection+strlen(pszProjection), "+a=%.3f +b=%.3f ",
SemiMajor, SemiMinor)` appends without a bound. `geotiff_proj4.c:1429-1435`
(`GTIFProj4ToLatLong`) declares `char szLongLat[256]`, copies a 14-byte prefix,
calls the append, then passes the buffer to PROJ. The issue's ASan trace from
the real CLI reports `WRITE of size 253` at `geotiff_proj4.c:1433` via
`GTIFReportACorner()` from `listgeo.c:197`. SemiMajor/SemiMinor come from
attacker-controlled GeoTIFF keys; `%.3f` of a large double can emit hundreds of
digits.

## Harness and observed bytes

`sh lab/frontier/libgeotifflistgeo2shell/harness/run.sh` regenerates both
slices from the pinned blob on every run (`#line` directives preserve upstream
line numbers), compiles five binaries with GCC 13.3.0 and Clang 18.1.3, and
reports `RUN_ALL_OK 17 PASS / 0 FAIL` (2026-11-30 02:51Z). No network in the
harness.

- Attack values: `SemiMajor=1.0e270`,
  `SemiMinor=1.2345678901234567890123456789e50`; ellipsoid enum 32767 (the
  unbounded `else` branch).
- GCC ASan: `stack-buffer-overflow`, `WRITE of size 339`, frame object
  `'szLongLat'` `[32,288)` overflowed at 288; stack
  `GTIFProj4AppendEllipsoid geotiff_proj4.c:47` ←
  `trigger geotiff_proj4.c:1433`. Clang ASan: same WRITE size and line pair.
- Plain build: `CHOSEN_COUNT chosen=64 of=64` for bytes `szLongLat[256..319]`
  against the digits derived from the attacker's two doubles; first bytes
  `32 36 37 38` (`"2678"`) at offsets 256..259 and `38 37 33 37` (`"8737"`)
  at 312..315. The stub exits after this readback: without that, the overflow
  corrupts the frame's saved pointer/return slots and the plain process dies
  in `CPLFree()` / garbage return frames (observed under GDB before the
  clean-exit instrumentation; preserved as corruption evidence, not hidden).
- Controls: named WGS84 ellipsoid with the same huge doubles takes the
  `strcat` branch, `CHOSEN_COUNT chosen=0 of=64`; small semi-axes
  (`6378137.0`, `6356752.3`) are ASan-clean under both compilers; the local
  guard (bounded copy into the 256-byte buffer) is ASan-clean under both.
- Local guard: `guarded_sprintf` formats into a 1024-byte temporary, then
  copies at most `256 - 14 - strlen(dst) - 1` bytes to the caller's pointer.
  It is a harness control only; no upstream fixed blob exists.

## Preserved negatives and scope limits

- The first guard attempt copied `256 - strlen(dst) - 1` bytes relative to the
  append pointer, still writing 13 bytes past `szLongLat`; ASan caught it.
  The `-1` for the terminator and the 14-byte prefix are now explicit.
- The first plain-build readback sampled 256 bytes past the object and hit
  unmapped stack; the window is now the 64 bytes the attack actually writes.
- Real CLI built and rerun at 02:56Z: pinned commit, GCC 13.3 ASan, system
  libtiff 4.5.1 multiarch headers; see `realcli/PROVENANCE.md` for the exact
  cmake command, digests and evidence. `crash-input.bin` gives exit 1 with
  `WRITE of size 253` and the full `listgeo` stack; `negative-control.bin`
  gives exit 0 and no ASan output. R1 is real-file YES. No fixed build exists.
- Chosen bytes are decimal digits/`'.'`/`' '` from `%.3f`, not arbitrary
  byte values; no pointer redirect, no benign marker execution. No Clang
  build of the full CLI, no patched build, no `-proj4` variant were attempted.

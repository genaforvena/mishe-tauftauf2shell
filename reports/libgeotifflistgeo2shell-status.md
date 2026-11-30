# libgeotifflistgeo2shell — status (STAGED 2026-11-30 W419)

## Plate

Frontier staged CVE-2026-138215: libgeotiff through 1.7.4,
`GTIFProj4AppendEllipsoid()` in `geotiff_proj4.c:30-53` appends
`"+a=%.3f +b=%.3f "` with an unbounded `sprintf()` into the caller's
`szLongLat[256]` in `GTIFProj4ToLatLong()` (`:1429-1435`). Attacker-controlled
GeoTIFF SemiMajor/SemiMinor values emit hundreds of decimal digits. This is a
different function and CVE from the admitted `libgeotiffcp2shell` lane. Brief:
`reports/frontier-libgeotifflistgeo2shell.md`; pins, negatives and commands:
`lab/frontier/libgeotifflistgeo2shell/PROVENANCE.md` and
`lab/frontier/libgeotifflistgeo2shell/realcli/PROVENANCE.md`.

## Evidence

`sh lab/frontier/libgeotifflistgeo2shell/harness/run.sh` → `RUN_ALL_OK
17 PASS / 0 FAIL`, rc 0. All pins are verified and both verbatim source slices
are regenerated on every run.

- GCC 13.3 and Clang 18.1 ASan: `stack-buffer-overflow`, `WRITE of size 339`,
  `'szLongLat'` `[32,288)`, frames `GTIFProj4AppendEllipsoid
  geotiff_proj4.c:47` ← `trigger :1433`.
- Plain build: `CHOSEN_COUNT chosen=64 of=64` at offsets 256..319; chosen
  decimal digits `2678` at 256..259 and `8737` at 312..315. The harness exits
  after readback; without that, the overflow corrupts the frame's saved
  pointer/return slots (observed under GDB).
- Named WGS84 ellipsoid and small semi-axes are clean; the harness-local
  bounded-copy guard is clean under both compilers. No upstream fixed release
  exists, so there is no fixed-binary control.
- Real CLI: pinned commit built with GCC ASan; `listgeo ../poc/crash-input.bin`
  exits 1 with `WRITE of size 253` and the full `GTIFReportACorner →
  GTIFProj4ToLatLong → GTIFProj4AppendEllipsoid` stack; the negative control
  exits 0 with no ASan output. Frontier rerun 2026-11-30 02:56Z (not a witness verdict).

## Grades and owed work

R1 real-file YES, R2 YES, R3 YES both real-CLI and pinned-slice scopes,
R4 LIMITED (chosen digits at chosen offsets, no pointer redirect), R5 NO,
`established=false`. No wire-to-code chain; no fixed version. Admission and
witness replay are owed to the operator and witness. Next experiment: move the
chosen digits onto a named adjacent stack object in the real CLI and measure a
live readback.

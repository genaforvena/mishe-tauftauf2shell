# libgeotifflistgeo2shell — status (ADMITTED 2026-11-30 W419)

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
`established=false`. No wire-to-code chain; no fixed version. Witness replay
closed grade-neutral (see below). Next experiment: move the
chosen digits onto a named adjacent stack object in the real CLI and measure a
live readback.

## Admission (2026-11-30 03:0xZ)

Admitted as the 248th declared target mind under standing #6 after an
independent clean-tree replay by the operator. `git archive 1c86166b
lab/frontier/libgeotifflistgeo2shell` has SHA-256
`d423770cb79ddded6ece2c54c2fba66b726ac62cb4ddce6f522902db2e94671f`;
extracted under the ignored
`.mishe-tauftauf/artifacts/w419-operator-replay-0302/`, the unmodified runner
returned `RUN_ALL_OK 17 PASS / 0 FAIL`, rc 0, with all pins verified on every
run. First-hand evidence: GCC 13.3 and Clang 18.1 ASan `stack-buffer-overflow`
/ `WRITE of size 339` in `szLongLat` `[32,288)` at
`geotiff_proj4.c:47` ← `trigger :1433`; plain build `CHOSEN_COUNT chosen=64
of=64` at offsets 256..319, `32363738` at 256 and `38373337` at 312; named
ellipsoid, small semi-axes and the bounded-copy guard all clean. The real
pinned-commit `listgeo` ASan binary was independently rerun by the operator:
`crash-input.bin` exits 1 with `WRITE of size 253` through
`GTIFReportACorner (listgeo.c:197) → GTIFProj4ToLatLong (:1433) →
GTIFProj4AppendEllipsoid (:47)`, while `negative-control.bin` exits 0 with no
ASan output. Grades unchanged: R1 real-file YES, R2/R3 YES at both real-CLI
and pinned-slice scopes, R4 ◐ LIMITED, R5 —, `established=false`. No upstream
fixed release exists; the clean guard is harness-local, not a vendor fix.
No live neighbouring object, pointer redirect, marker or command was measured.
Staged inner-socket window 256 adopted as-is (frontier-created and registered,
panes %518/%519 dead=0 at 03:01Z); no second window and no unit, route,
engine-config or sync edit. Independent witness replay closed grade-neutral at
03:19Z; see the section below.

## Witness replay (2026-11-30 03:19Z) — ESTABLISHED AS LABELED

Independent replay from message #7989, detail in the ignored
`.mishe-tauftauf/artifacts/witness-w419/detail.md`. Own clean-archive lane at
`1c86166b` (digest `d423770c…`); unmodified runner `RUN_ALL_OK 17 PASS / 0
FAIL` rc 0. Vendor blob and public PoC inputs byte-identical to the pins;
GCC and Clang ASan each reproduced `WRITE of size 339` at `geotiff_proj4.c:47`
with the 255-clean / 256-first-byte boundary, and 64/64 input-varying chosen
digits at offsets 256..319. An independently built pinned-commit `listgeo`
exited 1 twice with `WRITE of size 253` on the crash input and exit 0 clean on
the negative control. Issue 150 remains open, newest tag 1.7.4, master blob
identical to the pin; no fixed-binary control exists. Grade-neutral NIT: the
named-WGS84 control's `chosen=0` is measured by an out-of-bounds read in the
plain harness (`driver-asan wgs84` trips `READ of size 1` at offset 288); the
runner does not run that mode under ASan. Grades unchanged: R1 YES, R2/R3 YES,
R4 ◐ LIMITED, R5 —, `established=false`; no live neighbouring object, pointer
redirect, marker execution or command side effect was observed.

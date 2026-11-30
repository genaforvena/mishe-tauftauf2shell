# Frontier brief — libgeotifflistgeo2shell (CVE-2026-138215)

Status 2026-11-30 W419: **STAGED** from frontier at pinned-function scope.
`sh lab/frontier/libgeotifflistgeo2shell/harness/run.sh` → `RUN_ALL_OK
17 PASS / 0 FAIL`. A byte-exact slice of libgeotiff's
`GTIFProj4AppendEllipsoid()` appends `"+a=%.3f +b=%.3f "` with an unbounded
`sprintf()` into the caller's `szLongLat[256]`; attacker-controlled ellipsoid
doubles emit hundreds of decimal digits. GCC and Clang ASan report a stack
`WRITE of size 339` past a 256-byte stack object; the real `listgeo` CLI at
the pinned commit reports `WRITE of size 253` on the public crash input.
The plain harness reads 64 attacker-derived bytes at chosen offsets 256..319.
Grades: R1 real-file YES, R2 YES, R3 YES both scopes, R4 LIMITED, R5 NO,
`established=false`. Pins, hashes and negatives are in
`lab/frontier/libgeotifflistgeo2shell/PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- NVD CVE-2026-138215, published 2026-11-29: libgeotiff up to 1.7.4,
  `GTIFProj4ToLatLong()` in `geotiff_proj4.c`, attacker-controlled
  SemiMajor/SemiMinor produce an out-of-bounds write; remotely initiated via
  a crafted GeoTIFF; exploit public; CWE-119/CWE-787.
  <https://nvd.nist.gov/vuln/detail/CVE-2026-138215>
- Upstream issue 150: <https://github.com/OSGeo/libgeotiff/issues/150>,
  ASan `WRITE of size 253` at `geotiff_proj4.c:1433` from `listgeo` on
  `crash-input.bin`; issue open at 2026-11-30, no upstream fix commit or
  released fixed version found. Control here is a harness-local guard.
- Public PoC zip <https://github.com/user-attachments/files/34297006/poc.zip>
  (sha256 `76193bb2…0bb0d71`), crash input sha256 `efc9eb3f…da43fd12655923ce9b`,
  negative control sha256 `3e66bd03…b4642ff701d01241809744aa41179934f5c`.
- Sink pin: commit `75cfca539667c6483e796b24b78ecef72e311a1a`,
  `libgeotiff/geotiff_proj4.c:30-53` and `:1429-1435`. This is a different
  function and CVE from the owned `libgeotiffcp2shell` lane
  (`geotifcp.c cpStripToTile`, CVE-2026-138214).

## Candidate ranking (fresh NVD publication window 2026-11-27..30)

A bounded NVD CVE 2.0 query fetched 597 records; keyword/CWE filtering left
56 memory-safety claims, checked against owned lanes. No external system was
probed. The cvelistV5 `138xxx` bucket was also enumerated: the only records
absent from NVD were 138359-138361 (two SQL injections and one D-Link
binary). GHSA's newest stream was web-app DoS/RCE, not memory corruption.

1. **libgeotiff CVE-2026-138215 — selected.** Public pinned source, public
   crash input, small C sink, unbounded `sprintf` with attacker-derived
   digits, distinct from the admitted geotifcp lane.
2. **Samba CVE-2026-125633 — deferred.** Network RPC HINFO type confusion,
   but the advisory claims process exit / growing backoff; no public fix
   commit was found in the Samba mirror, so the store is not source-bound.
3. **llama.cpp CVE-2026-138092 — deferred.** Fix `0978a6e9…` replaces
   `abs(INT_MIN)` UB with signed-safe bounds checks; no chosen-byte store.
   Also overlaps the owned llama.cpp mind.
4. **D-Link CVE-2026-138361 / TRENDnet CVE-2026-138003 — deferred.** Remote
   stack overflows in closed binaries with no source or fixed pin.
5. **NFS2ROOT CVE-2026-99362 — not reworked.** Already a negative screen per
   the operator wall; public kernel exploit claim without an owned lab path.
   zlib CVE-2026-85091 and Assimp CVE-2026-138382 already have their own lanes.

## Source-bound mechanism

Pinned `geotiff_proj4.c:30-53`:

```c
if (psDefn->Ellipsoid == Ellipse_WGS_84) strcat(pszProjection, "+ellps=WGS84 ");
...                                    /* three other named ellipsoids */
else {
    if (psDefn->SemiMajor != 0.0 && psDefn->SemiMinor != 0.0) {
        sprintf(pszProjection+strlen(pszProjection),  /* no bound */
                "+a=%.3f +b=%.3f ",
                psDefn->SemiMajor, psDefn->SemiMinor);
    }
}
```

Pinned call site `:1429-1435` in `GTIFProj4ToLatLong()`:

```c
PJ_CONTEXT* ctx = proj_context_create();
char szLongLat[256];
strcpy(szLongLat, "+proj=longlat ");
GTIFProj4AppendEllipsoid(psDefn, szLongLat);
PJ *psPJ = proj_create_crs_to_crs(ctx, pszProjection, szLongLat, NULL);
```

The issue names the real path `listgeo.c:197 GTIFReportACorner()` →
`GTIFProj4ToLatLong()`. `%.3f` of `1e270` prints 271 digits plus `".000"`;
the caller appends a second large `%.3f`, so the total exceeds 256.

## Local experiment

- The runner pins the source blob, PoC inputs and driver by SHA-256,
  regenerates the two verbatim slices with upstream `#line` markers, and
  compiles five binaries with GCC 13.3.0 and Clang 18.1.3. No network in the
  harness.
- Attack: `Ellipsoid=32767` (unbounded branch), `SemiMajor=1.0e270`,
  `SemiMinor=1.2345678901234567890123456789e50`.
- GCC and Clang ASan: `stack-buffer-overflow`, `WRITE of size 339`, object
  `'szLongLat'` `[32,288)`, frames `GTIFProj4AppendEllipsoid
  geotiff_proj4.c:47` ← `trigger geotiff_proj4.c:1433`.
- Plain: `CHOSEN_COUNT chosen=64 of=64` at offsets 256..319; `0x32 0x36 0x37
  0x38` (`"2678"`) at 256..259, `0x38 0x37 0x33 0x37` (`"8737"`) at
  312..315. The stub exits after readback because the overflow otherwise
  corrupts the frame's saved pointer/return slots; that plain crash was
  observed under GDB and is preserved in PROVENANCE.
- Controls: named WGS84 ellipsoid takes the `strcat` branch
  (`CHOSEN_COUNT chosen=0 of=64`); small semi-axes clean under both ASan
  runtimes; harness-local bounded-copy guard clean under both.
- NEGATIVE: the guard's first capacity calculation omitted the 14-byte
  prefix, so it still wrote 13 bytes past the object; fixed and re-run. The
  256-byte plain readback window hit unmapped stack; reduced to the 64 bytes
  actually written. No upstream fixed release, so no fixed-binary control.

- Real CLI (frontier rerun at 02:56Z, not a witness verdict): pinned commit
  built with GCC 13.3 ASan via the recorded cmake command in
  `realcli/PROVENANCE.md`; `ASAN_OPTIONS=detect_leaks=0
  ./build-asan/bin/listgeo ../poc/crash-input.bin` exits 1 with `WRITE of
  size 253`, frames `GTIFProj4AppendEllipsoid geotiff_proj4.c:47` ←
  `GTIFProj4ToLatLong :1433` ← `GTIFReportACorner listgeo.c:197` ←
  `main listgeo.c:141`. The negative control exits 0 with no ASan output.
  No fixed build was attempted (no upstream fix exists).

## Feasibility assessment

- R1 (reproducible trigger): YES at real-file scope — a pinned-commit
  `listgeo` ASan build on `crash-input.bin` aborts with `WRITE of size 253`
  (exit 1), and the negative control exits 0 with no ASan output. Evidence:
  `lab/frontier/libgeotifflistgeo2shell/realcli/evidence/`.
- R2 (accounting/state failure): YES — the 256-byte destination is used as
  if unbounded; `strlen` of the destination is the only offset computation.
- R3 (ASan-confirmed corruption): YES at both real-CLI and pinned-slice scopes.
- R4 (demonstrated impact): **LIMITED** — 64 chosen decimal digits at chosen
  offsets 256..319 and frame corruption past that are observed. Chosen bytes
  are restricted to `%.3f` output; no live neighbouring object, pointer
  field, control-flow redirect or benign marker execution was measured.
- R5 (remote command execution): NO. No wire-to-code chain.

## Cheapest next experiment

Craft a GeoTIFF whose SemiMajor/SemiMinor digits place a chosen sequence over
a named adjacent stack object in the real `listgeo` frame, and read that
object's value back in a plain build; compare with the ASan trace and the
negative control. No network is needed. Do not claim R4 beyond chosen-byte
control or R5 until a pointer redirect is observed.

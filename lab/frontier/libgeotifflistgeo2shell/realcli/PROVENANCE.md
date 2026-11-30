# REAL-CLI provenance: CVE-2026-138215 (libgeotiff `listgeo`)

Result: **REAL_R1=yes** — an honest, unmodified `listgeo` binary built from the
pinned libgeotiff commit under GCC AddressSanitizer reproduces the
`szLongLat[256]` stack-buffer-overflow when fed `poc/crash-input.bin`.
Exit status **1** (ASan abort). The negative control exits **0** with no ASan
diagnostic.

All paths below are relative to
`lab/frontier/libgeotifflistgeo2shell/realcli/` unless stated otherwise.
Referenced PoCs are the pre-existing files in `../poc/`.

## Environment and source pin

- Date of run: 2026-11-30.
- Compiler: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` (`gcc -dumpfullversion`: `13.3.0`).
- CMake: `cmake version 3.28.3`.
- Sanitizer runtime loaded by the produced binary: `libasan.so.8` (verified with `ldd build-asan/bin/listgeo | grep -i asan`).
- PROJ development package found by CMake: `9.4.0` (`pkg-config --modversion proj`).
- TIFF: system `libtiff-dev 4.5.1+git230720-4ubuntu2.6`; CMake found
  `/usr/lib/x86_64-linux-gnu/libtiff.so` (4.5.1). The header is at the multiarch
  path `/usr/include/x86_64-linux-gnu/tiffio.h`. **No libtiff source build was
  needed or performed.**
- Git source: `https://github.com/OSGeo/libgeotiff.git`, checked out at
  `75cfca539667c6483e796b24b78ecef72e311a1a`
  (commit date 2026-08-11, subject "Merge pull request #147 from
  NathanGray-ChurchillNavigation/fix-clang-cl-dw4-define").
- Tree object: `d055dab4d9734808a3f67e7040fa29fa1552d381`.

SHA-256 digests of pinned inputs/sources/artifact:

```
e5be9deea5e1a9c928a25209b52b633a8f69662bb9484d1aae57f510ee66296d  src-libgeotiff/libgeotiff/geotiff_proj4.c
83b8c33b1cba2814e53ca1d7fc32f6c900923686b5a9566920ac363215434ea7  src-libgeotiff/libgeotiff/bin/listgeo.c
4f6f1ae48806e8c28d83754e746a462e6cfc71bfe0adc5809a1f20970107a336  src-libgeotiff/libgeotiff/CMakeLists.txt
efc9eb3f37b28b4cee9ecccba929772e70d6a4f1fdaed4da43fd12655923ce9b  ../poc/crash-input.bin
3e66bd033643588974f6d4088ed3bb4642ff701d01241809744aa41179934f5c  ../poc/negative-control.bin
33e4610764b098097f765aa123b98a994532a16397edf22a579a2bf3b1273073  build-asan/bin/listgeo
```

`geotiff_proj4.c` matches the harness's pinned blob digest
`e5be9deea5e1a9c928a25209b52b633a8f69662bb9484d1aae57f510ee66296d`
(see `harness/run.sh`), i.e. the real CLI source is byte-identical to the
source slice used by the harness.

## Exact commands executed

Working directory for all commands:
`/home/mesh-home/mishe-tauftauf2shell/lab/frontier/libgeotifflistgeo2shell/realcli`
(the directory did not exist initially and was created by the first command).

```sh
mkdir -p /home/mesh-home/mishe-tauftauf2shell/lab/frontier/libgeotifflistgeo2shell/realcli
cd /home/mesh-home/mishe-tauftauf2shell/lab/frontier/libgeotifflistgeo2shell/realcli
git clone --quiet https://github.com/OSGeo/libgeotiff.git src-libgeotiff
cd src-libgeotiff
git checkout --quiet 75cfca539667c6483e796b24b78ecef72e311a1a
git rev-parse HEAD
git log -1 --format='%H %ad %s' --date=iso
cd ..
mkdir -p build-asan evidence
cmake -S src-libgeotiff/libgeotiff -B build-asan \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=gcc \
  -DCMAKE_C_FLAGS='-g -O0 -fno-omit-frame-pointer -fsanitize=address' \
  -DCMAKE_EXE_LINKER_FLAGS='-fsanitize=address' \
  -DCMAKE_SHARED_LINKER_FLAGS='-fsanitize=address' \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_MAN=OFF -DBUILD_DOC=OFF \
  -DWITH_ZLIB=OFF -DWITH_JPEG=OFF -DWITH_TOWGS84=ON \
  2>&1 | tee evidence/cmake-configure.log
cmake --build build-asan --target listgeo -j4 2>&1 | tee evidence/build-asan.log
ldd build-asan/bin/listgeo | grep -i asan

ASAN_OPTIONS=detect_leaks=0 ./build-asan/bin/listgeo ../poc/crash-input.bin \
  > evidence/listgeo-crash.out 2> evidence/listgeo-crash.err
echo "crash_exit=$?" | tee evidence/listgeo-crash.exit     # crash_exit=1

ASAN_OPTIONS=detect_leaks=0 ./build-asan/bin/listgeo ../poc/negative-control.bin \
  > evidence/listgeo-control.out 2> evidence/listgeo-control.err
echo "control_exit=$?" | tee evidence/listgeo-control.exit # control_exit=0

gcc --version | head -1
gcc -dumpfullversion
sha256sum src-libgeotiff/libgeotiff/geotiff_proj4.c \
  src-libgeotiff/libgeotiff/bin/listgeo.c \
  src-libgeotiff/libgeotiff/CMakeLists.txt \
  ../poc/crash-input.bin ../poc/negative-control.bin \
  build-asan/bin/listgeo
```

No source, compiler-flag, or input modification was made: the binary is built
directly from the checked-out tree, with no patches and no harness driver.

## Evidence

- Configure log: `evidence/cmake-configure.log` (exit 0; TIFF 4.5.1 found).
- Build log: `evidence/build-asan.log` (exit 0; "Built target listgeo").
- Crash stdout: `evidence/listgeo-crash.out` (empty).
- Crash stderr / ASan report: `evidence/listgeo-crash.err`.
- Crash exit status: `evidence/listgeo-crash.exit` (`crash_exit=1`).
- Replay (same command, second run) stdout/stderr: `evidence/listgeo-crash-replay.out` (empty) and `evidence/listgeo-crash-replay.err`; exit status re-checked as 1 (`replay_exit=1`), with the same ASan `WRITE of size 253`, `geotiff_proj4.c:47`/`:1433`, and `szLongLat` overflow lines.
- Control stdout: `evidence/listgeo-control.out` (normal metadata/corners output).
- Control stderr: `evidence/listgeo-control.err` (only a benign TIFF tag warning).
- Control exit status: `evidence/listgeo-control.exit` (`control_exit=0`).

Key ASan lines from `evidence/listgeo-crash.err`:

```
==337504==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7681f3200560 at pc 0x7681f6eced69 bp 0x7ffdacc46e10 sp 0x7ffdacc465a0
WRITE of size 253 at 0x7681f3200560 thread T0
    #0 ... in vsprintf ...sanitizer_common_interceptors.inc:1671
    #1 ... in sprintf ...sanitizer_common_interceptors.inc:1714
    #2 ... in GTIFProj4AppendEllipsoid .../libgeotiff/geotiff_proj4.c:47
    #3 ... in GTIFProj4ToLatLong .../libgeotiff/geotiff_proj4.c:1433
    #4 ... in GTIFReportACorner .../libgeotiff/bin/listgeo.c:197
    #5 ... in GTIFPrintCorners .../libgeotiff/bin/listgeo.c:244
    #6 ... in main .../libgeotiff/bin/listgeo.c:141
...
    [96, 352) 'szLongLat' (line 1431) <== Memory access at offset 352 overflows this variable
...
==337504==ABORTING
```

Control run produced no `AddressSanitizer` output and printed normal corner
coordinates, e.g.:

```
Upper Left    (  827294.141,  523985.644)  (  2d59' 3.48"E, 46d58'37.71"N)
...
```

## NEGATIVE results / failed attempts (recorded, not hidden)

1. `ls .../libgeotifflistgeo2shell/realcli/` before creation failed with
   `No such file or directory`. Resolved by creating `realcli/` with `mkdir -p`;
   this was a path-setup issue, not a build failure.
2. The task context stated "no `/usr/include/tiffio.h`". True for that exact
   path, but a `find` showed the multiarch header
   `/usr/include/x86_64-linux-gnu/tiffio.h` installed by `libtiff-dev`.
   NEGATIVE: building libtiff from the local source trees was attempted
   **zero** times because it was unnecessary; CMake used system libtiff 4.5.1.
3. `pkg-config --modversion proj geotiff libtiff-4 zlib` exited non-zero with
   `Package geotiff was not found in the pkg-config search path`. This is not a
   build dependency of an in-tree libgeotiff build. Resolved by checking the
   needed dependencies individually (`pkg-config --modversion proj` -> `9.4.0`);
   CMake configure then succeeded on the first attempt.
4. An early digest check used the wrong relative path
   `../src/geotiff_proj4.c` from inside `src-libgeotiff/` and failed with
   `No such file or directory`. Corrected to
   `src-libgeotiff/libgeotiff/geotiff_proj4.c`; its digest matches the harness
   pin. No source file was changed as a result.
5. NEGATIVE: no Clang build, no patched/guarded build, and no `-proj4` variant
   were run — not needed; the plain default invocation reproduced the bug.
6. NEGATIVE: no files outside `realcli/` were edited and no `git commit` was
   made. The clone's working tree is clean at the pinned commit.

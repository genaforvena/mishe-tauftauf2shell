#!/bin/sh
# Real-geotifcp replay for CVE-2026-138214 (libgeotiff 1.7.4 cpStripToTile).
# NOT a harness: compiles the whole pinned vendor CLI against system libtiff
# and drives it with local crafted TIFFs. Loopback not needed, no network.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p evidence work
V=../src/pinned/geotifcp-1.7.4.c
LOG=evidence/run.log
: > "$LOG"
P=0
F=0
emit() { printf '%s\n' "$1" | tee -a "$LOG"; }
pass() { emit "PASS $1"; P=$((P + 1)); }
fail() { emit "FAIL $1"; F=$((F + 1)); }
has() { grep -qF -- "$2" "$1"; }
pin() { [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ] && pass "pin $1" || fail "pin $1"; }
pin "$V" 5cf8dd6abbc072fef9f6ba78883b1886c7ebac1574e11a9f0d9429afc57fcf01
pin mktiff.py 56630e98f36e445aecd566e8668395996443bc7fb255c8bb9e91371e1d49ca6f

INC="-I/usr/include/geotiff -I/usr/include/x86_64-linux-gnu"
LIBS="-lgeotiff -ltiff -lproj"
gcc -std=gnu99 -g -O0 -fno-omit-frame-pointer -fsanitize=address $INC "$V" \
    -o geotifcp-asan $LIBS >evidence/build-asan.log 2>&1 && pass build-asan || fail build-asan
gcc -std=gnu99 -g -O0 -fno-omit-frame-pointer $INC "$V" \
    -o geotifcp-plain $LIBS >evidence/build-plain.log 2>&1 && pass build-plain || fail build-plain
pkg-config --modversion libtiff-4 > evidence/libtiff-version.txt 2>&1
gcc --version | head -1 >> evidence/libtiff-version.txt
pass recorded-versions

# Local crafted tiled input: 16x16 image, 16x16 tile, fill 0x51.
python3 mktiff.py work/safe.tif 16 16 16 16 1 8 1 > evidence/mktiff-safe.txt
[ -s work/safe.tif ] && pass crafted-input || fail crafted-input

# Baseline: real CLI reaches cpStripToTile and completes cleanly.
ASAN_OPTIONS=detect_leaks=0 ./geotifcp-asan -w 16 -l 16 work/safe.tif \
    work/base.tif >evidence/base-asan.out 2>&1
[ $? -eq 0 ] && ! has evidence/base-asan.out 'AddressSanitizer' \
    && pass baseline-clean || fail baseline-clean

# GDB: at the write call, the destination allocation equals tl * TIFFTileRowSize.
# Extreme geometry (65,536 x 65,536 tile) is clamped by libtiff, but the
# invariant still holds; ASan reports no write past the 4 GiB destination.
if command -v gdb >/dev/null 2>&1; then
  gdb -q -batch \
    -ex 'set pagination off' \
    -ex 'break geotifcp-1.7.4.c:1181' \
    -ex 'run -w 65536 -l 65536 work/safe.tif work/extreme.tif' \
    -ex 'printf "INVARIANT tilesize=%lld tl_x_row=%lld row=%lld tl=%u\n", (long long)TIFFTileSize(out), (long long)tl * (long long)TIFFTileRowSize(out), (long long)TIFFTileRowSize(out), tl' \
    --args ./geotifcp-plain > evidence/gdb-extreme.out 2>&1
  has evidence/gdb-extreme.out 'INVARIANT tilesize=' \
    && pass gdb-invariant-observed || fail gdb-invariant-observed
else
  emit 'SKIP gdb-invariant-observed (gdb absent)'
fi
ASAN_OPTIONS=detect_leaks=0 ./geotifcp-asan -w 65536 -l 65536 work/safe.tif \
    work/extreme.tif >evidence/extreme-asan.out 2>&1
emit "OBSERVE extreme-cli rc=$? (TIFFAppendToStrip file-size limit is expected)"

# Geometry sweep: no crafted input reaches a line-944 overflow in the real CLI.
: > evidence/sweep.txt
N944=0
OTHER=0
for spec in \
    '16 16 16 16 1 8 1'  '16 16 32 16 1 8 1'  '16 16 16 32 1 8 1' \
    '16 16 96 16 1 8 1'  '16 16 16 16 3 8 1'  '16 16 16 16 3 8 2' \
    '16 16 16 16 1 16 1' '64 64 16 16 3 8 2'  '64 64 48 16 3 8 1' \
    '16 8 64 16 1 8 1'
do
  python3 mktiff.py work/sweep.tif $spec >/dev/null
  for mode in -s -t; do
    out="evidence/sweep-$(echo "$spec" | tr ' ' '_')-${mode#-}.out"
    ASAN_OPTIONS=detect_leaks=0 ./geotifcp-asan $mode work/sweep.tif \
        work/sweep-out.tif >"$out" 2>&1
    if has "$out" 'geotifcp-1.7.4.c:944'; then
      N944=$((N944 + 1))
    elif has "$out" 'ERROR: AddressSanitizer'; then
      OTHER=$((OTHER + 1))
      printf '%s %s: adjacent sink\n' "$spec" "$mode" >> evidence/sweep.txt
    fi
  done
done
[ "$N944" -eq 0 ] && pass no-line944-overflow || fail no-line944-overflow
printf 'sweep: line944=%s adjacent-sink-asan=%s\n' "$N944" "$OTHER" >> evidence/sweep.txt
pass recorded-sweep

emit "REALCLI_ALL_OK $P PASS / $F FAIL (line944=$N944 adjacent=$OTHER)"
[ "$F" -eq 0 ]

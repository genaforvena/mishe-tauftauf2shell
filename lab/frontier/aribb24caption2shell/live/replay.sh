#!/bin/sh
# Replay the crafted PES through FFmpeg's real libaribb24 decoder.
# Prebuilt binaries live in ffmpeg/ (ASan) and plain/ffmpeg/ (default glibc);
# PROVENANCE.md records the exact configure/build commands to recreate them.
set -eu
D=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
IN="$D/../consumer"
OUT="$D/evidence"
mkdir -p "$OUT"



[ -x "$D/ffmpeg/decoder-replay" ] || { echo "build ASan decoder first" >&2; exit 2; }
[ -x "$D/plain/ffmpeg/decoder-replay" ] || { echo "build plain decoder first" >&2; exit 2; }

# Real decoder + ASan allocator: chosen-byte store, safe control clean.
set +e
ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 "$D/ffmpeg/decoder-replay" "$IN/attack.bin" >"$OUT/decoder-asan-attack.out" 2>&1
a=$?
ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 "$D/ffmpeg/decoder-replay" "$IN/safe.bin" >"$OUT/decoder-asan-safe.out" 2>&1
s=$?
set -e
[ "$a" -eq 1 ] && [ "$s" -eq 0 ] || { echo "FAIL asan rc attack=$a safe=$s" >&2; exit 1; }
grep -q 'WRITE of size 64' "$OUT/decoder-asan-attack.out"
grep -q '0 bytes after 17-byte region' "$OUT/decoder-asan-attack.out"
grep -q 'libaribb24_decode src/libavcodec/libaribb24.c:308' "$OUT/decoder-asan-attack.out"
grep -q 'DECODER_REPLAY ret=25 got=1' "$OUT/decoder-asan-safe.out"

# Real decoder + default glibc: natural-flow abort, safe control clean.
set +e
"$D/plain/ffmpeg/decoder-replay" "$IN/attack.bin" >"$OUT/decoder-plain-attack.out" 2>&1
p=$?
"$D/plain/ffmpeg/decoder-replay" "$IN/safe.bin" >"$OUT/decoder-plain-safe.out" 2>&1
q=$?
set -e
[ "$p" -eq 134 ] && [ "$q" -eq 0 ] || { echo "FAIL plain rc attack=$p safe=$q" >&2; exit 1; }
grep -q 'double free or corruption (out)' "$OUT/decoder-plain-attack.out"
grep -q 'DECODER_REPLAY ret=25 got=1' "$OUT/decoder-plain-safe.out"

gdb -q -batch -ex run -ex bt --args "$D/plain/ffmpeg/decoder-replay" \
    "$IN/attack.bin" >"$OUT/gdb-decoder-plain-attack.out" 2>&1
grep -q 'size=4918848066104279616' "$OUT/gdb-decoder-plain-attack.out"
grep -q 'double free or corruption (out)' "$OUT/gdb-decoder-plain-attack.out"

echo "DECODER_REPLAY_ALL_OK asan_rc=$a/$s plain_rc=$p/$q"

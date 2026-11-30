#!/bin/sh
# Offline rebuild. Pinned blobs are local; no network and no wall edits.
set -eu
cd "$(dirname "$0")"
rm -rf inc work bin
mkdir -p inc work bin

# Pinned headers under their upstream filenames, byte-for-byte.
cp src/s7_types.h.pinned       inc/s7_types.h
cp src/s7_isotcp.h.pinned      inc/s7_isotcp.h
cp src/snap_msgsock.h.pinned   inc/snap_msgsock.h
cp src/snap_platform.h.pinned  inc/snap_platform.h
cp src/snap_sysutils.h.pinned  inc/snap_sysutils.h
cp src/snap_threads.h.pinned   inc/snap_threads.h

python3 genfn.py > work/gen.out
cat work/gen.out
sha256sum work/vuln-fn.inc work/fixed-fn.inc work/derived-clamp.patch > work/generated.sha256
cat work/generated.sha256

CFLAGS='-std=c++11 -fsanitize=address -fno-omit-frame-pointer -g -O0 -Iinc'
for cc in g++ clang++; do
  tag=$(printf '%s' "$cc" | tr '+' 'p')
  cp work/vuln-fn.inc inc/variant-fn.inc
  $cc $CFLAGS harness.cpp -o "bin/vuln-$tag"
  cp work/fixed-fn.inc inc/variant-fn.inc
  $cc $CFLAGS harness.cpp -o "bin/fixed-$tag"
done
echo BUILD_OK gcc=bin/vuln-gpp,bin/fixed-gpp clang=bin/vuln-clangpp,bin/fixed-clangpp

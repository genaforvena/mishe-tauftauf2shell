#!/bin/sh
# Offline build of the optional real-loopback wire probe from the pinned
# tarball (already present in this stage). No network, no off-loopback traffic.
set -eu
cd "$(dirname "$0")"
mkdir -p work/upstream
U=work/upstream/snap7-30f37da3114024a71ba93f7fd855c680b97a406f
if [ ! -f "$U/src/core/s7_server.cpp" ]; then
  tar -xzf snap7-30f37da.tar.gz -C work/upstream
fi
g++ -std=c++11 -fsanitize=address -fno-omit-frame-pointer -g -O0 \
  -I"$U/src/core" -I"$U/src/sys" wire-probe.cpp \
  "$U"/src/core/*.cpp "$U"/src/sys/*.cpp -lpthread -o work/wire-probe
sha256sum "$U/src/core/s7_server.cpp" > work/wire-source.sha256
echo WIRE_BUILD_OK

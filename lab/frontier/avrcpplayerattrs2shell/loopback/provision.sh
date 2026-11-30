#!/bin/sh
# Provision the scratch BlueZ tree from the pinned, untracked source copy.
# The pinned bytes are identified by ../src/PINS.sha256; nothing writes there.
set -eu
cd "$(dirname "$0")"
SRC=../src/bluez-5.87
test -f "$SRC/configure.ac" || {
	echo "missing pinned source tree $SRC" >&2
	exit 2
}

rm -rf bluez
cp -a "$SRC" bluez
cd bluez
./bootstrap
./configure --disable-obex --disable-tools --disable-monitor --disable-client \
  --disable-systemd --disable-udev --disable-cups --disable-network \
  --disable-hid --disable-hog --disable-bap --disable-bass --disable-mcp \
  --disable-ccp --disable-vcp --disable-micp --disable-csip --disable-tmap \
  --disable-gmap --disable-asha --disable-hfp --disable-datafiles \
  --disable-manpages --enable-asan --enable-testing >/dev/null
make -j4 unit/avctp.o src/libshared-glib.la lib/libbluetooth-internal.la \
  >/dev/null
echo "PROVISION_OK $(pwd)"

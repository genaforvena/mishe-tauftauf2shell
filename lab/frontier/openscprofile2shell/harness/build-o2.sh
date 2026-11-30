#!/bin/sh
# Build the vulnerable tree at -O2 (upstream autoconf default optimization)
# for the W406 saved-RIP redirect replay. Requires the pinned source tree.
set -eu
cd "$(dirname "$0")/.."
V=src/opensc-0.26.0
[ -f "$V/src/pkcs15init/profile.c" ] || { echo "missing $V (see PROVENANCE.md)"; exit 2; }
mkdir -p work/build-o2 evidence
CFLAGS='-g -O2 -fno-stack-protector -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0'
(
  cd work/build-o2
  ../../"$V"/configure --disable-pcsc --disable-cryptotokenkit \
    --disable-openct --enable-ctapi --disable-notify \
    CFLAGS="$CFLAGS" > ../../evidence/configure-o2.log 2>&1
  make -j2 CFLAGS="$CFLAGS -Wno-error=maybe-uninitialized" \
    > ../../evidence/build-o2.log 2>&1
)
gcc -g -O2 -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
  -fno-stack-protector -DHAVE_CONFIG_H \
  -DSC_PKCS15_PROFILE_DIRECTORY='"/tmp"' \
  -DPROFILE_SOURCE="\"../../$V/src/pkcs15init/profile.c\"" \
  -Iwork/build-o2 -I"$V/src" harness/profile_driver.c \
  -o work/profile-vuln-o2 \
  work/build-o2/src/pkcs15init/.libs/libpkcs15init.a \
  work/build-o2/src/libopensc/.libs/libopensc.a \
  work/build-o2/src/scconf/.libs/libscconf.a \
  work/build-o2/src/common/.libs/libcompat.a \
  work/build-o2/src/ui/.libs/libstrings.a \
  -lz -ldl -lcrypto -lpthread -fno-stack-protector
printf 'O2_BUILD_OK\n'

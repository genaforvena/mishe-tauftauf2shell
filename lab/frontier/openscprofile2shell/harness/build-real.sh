#!/bin/sh
# Optional full-parser build. Requires the two pinned source trees under src/.
set -eu
cd "$(dirname "$0")/.."
V=src/opensc-0.26.0
F=src/OpenSC-0358817ec74aeca654f83e7709c7720b14c5db59
[ -f "$V/src/pkcs15init/profile.c" ] || { echo "missing $V (see PROVENANCE.md)"; exit 2; }
[ -f "$F/src/pkcs15init/profile.c" ] || { echo "missing $F (see PROVENANCE.md)"; exit 2; }
mkdir -p work evidence

build_tree () {
  name=$1; source=$2; cflags=$3; ldflags=$4
  mkdir -p "work/build-$name"
  (
    cd "work/build-$name"
    ../../"$source"/configure --disable-pcsc --disable-cryptotokenkit \
      --disable-openct --enable-ctapi --disable-notify \
      CFLAGS="$cflags" LDFLAGS="$ldflags" > "../../evidence/configure-$name.log" 2>&1
    make -j2 CFLAGS="$cflags -Wno-error=maybe-uninitialized" > "../../evidence/build-$name.log" 2>&1
  )
}
ASAN='-g -O1 -fsanitize=address -fno-omit-frame-pointer'
PLAIN='-g -O1 -fno-stack-protector -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0'
build_tree vuln "$V" "$ASAN" '-fsanitize=address'
build_tree fixed "$F" "$ASAN" '-fsanitize=address'
build_tree plain "$V" "$PLAIN" ''

compile_driver () {
  out=$1; build=$2; source=$3; extra=$4
  gcc -g -O1 -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
    $extra -DHAVE_CONFIG_H -DSC_PKCS15_PROFILE_DIRECTORY='"/tmp"' \
    -DPROFILE_SOURCE="\"../../$source/src/pkcs15init/profile.c\"" \
    -I"work/build-$build" -I"$source/src" harness/profile_driver.c \
    -o "work/$out" \
    "work/build-$build/src/pkcs15init/.libs/libpkcs15init.a" \
    "work/build-$build/src/libopensc/.libs/libopensc.a" \
    "work/build-$build/src/scconf/.libs/libscconf.a" \
    "work/build-$build/src/common/.libs/libcompat.a" \
    "work/build-$build/src/ui/.libs/libstrings.a" \
    -lz -ldl -lcrypto -lpthread $extra
}
compile_driver profile-vuln-asan vuln "$V" '-fsanitize=address'
compile_driver profile-fixed-asan fixed "$F" '-fsanitize=address'
compile_driver profile-vuln-asan-recover vuln "$V" '-fsanitize=address -fsanitize-recover=address'
compile_driver profile-vuln-plain plain "$V" '-fno-stack-protector'
printf 'REAL_BUILD_OK\n'

#!/usr/bin/env bash
# Builds the pinned bgpq4 versions used by run-all.sh. Idempotent.
set -e
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
sha256sum -c PINS.sha256
mkdir -p build

build_one() {
    # tarball variant dir cflags
    local tar=$1 variant=$2 dir=$3 cflags=$4
    if test -x "$dir/bgpq4"; then
        echo "SKIP $variant ($dir/bgpq4 exists)"
        return
    fi
    mkdir -p "$(dirname "$dir")"
    tar xzf "$tar" -C "$(dirname "$dir")"
    local src="$dir"
    test -d "$src" || src="$(dirname "$dir")/$(basename "$tar" .tar.gz)"
    (cd "$src" && sh bootstrap > bootstrap.log 2>&1 &&
        CFLAGS="$cflags" LDFLAGS="$cflags" ./configure --disable-shared > configure.log 2>&1 &&
        make -j2 CFLAGS="$cflags" > make.log 2>&1)
    echo "BUILT $variant $src/bgpq4"
}

asan='-O1 -g -fsanitize=address -fno-omit-frame-pointer -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE'
plain='-O0 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE'
fortify='-O1 -g -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE'

build_one src/bgpq4-1.16.tar.gz vuln-asan build/bgpq4-1.16 "$asan"
build_one src/bgpq4-1.17.tar.gz fixed-asan build/bgpq4-1.17 "$asan"
build_one src/bgpq4-1.16.tar.gz vuln-nofortify build/nofortify/bgpq4-1.16 "$plain"
build_one src/bgpq4-1.16.tar.gz vuln-fortify build/fortify/bgpq4-1.16 "$fortify"
echo BUILD_ALL_OK

#!/usr/bin/env bash
# Builds the three pinned Gammu variants used by run-all.sh. Idempotent.
# All sources are the untouched pinned tarballs in ../src.
set -e
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
sha256sum -c PINS.sha256

vuln_src=gammu-883554058310be3a28d7234e7f08c04488b93cef
fixed_src=gammu-1.45.2

build_one() {
    # variant source_subdir tarball extra_cmake_flags...
    local variant=$1 src=$2 tarball=$3
    shift 3
    local b="build/$variant" source_dir="$here/build/$src"
    if test ! -d "$source_dir"; then
        mkdir -p build
        tar xzf "src/$tarball" -C build
    fi
    if test -x "$b/gammu/gammu"; then
        echo "SKIP $variant ($b/gammu/gammu exists)"
        return
    fi
    mkdir -p "$b"
    (cd "$b" && cmake -DCMAKE_BUILD_TYPE=Debug "$@" "$source_dir" > configure.log 2>&1 &&
        cmake --build . -j2 --target gammu > build.log 2>&1)
    echo "BUILT $variant $b/gammu/gammu"
}

common='-DWITH_BLUETOOTH=OFF -DWITH_USB=OFF -DWITH_IRDA=OFF -DWITH_MySQL=OFF -DWITH_PostgreSQL=OFF -DWITH_ODBC=OFF -DWITH_CURL=OFF -DWITH_GNU_GETTEXT=OFF'

asan_cflags='-O1 -g -fsanitize=address -fno-omit-frame-pointer'
build_one vuln-asan "$vuln_src" gammu-vuln-88355405.tar.gz \
    -DCMAKE_C_FLAGS="$asan_cflags" -DCMAKE_EXE_LINKER_FLAGS='-fsanitize=address' $common
build_one fixed-asan "$fixed_src" gammu-1.45.2.tar.gz \
    -DCMAKE_C_FLAGS="$asan_cflags" -DCMAKE_EXE_LINKER_FLAGS='-fsanitize=address' $common
build_one vuln-plain "$vuln_src" gammu-vuln-88355405.tar.gz \
    -DCMAKE_C_FLAGS='-O0 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-stack-protector' \
    $common
echo BUILD_ALL_OK

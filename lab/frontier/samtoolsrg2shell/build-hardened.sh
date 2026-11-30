#!/bin/sh
# Rebuild pinned vulnerable/fixed samtools with distro-default hardening and
# optimization (-O2, PIE, stack protector strong, FORTIFY, RELRO/NOW).
# Uses only the immutable archives already pinned in pins/; no network I/O.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
JOBS=${JOBS:-4}
CFLAGS_HARD='-O2 -g -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Wformat -Werror=format-security -Wdate-time'
LDFLAGS_LIB_HARD='-Wl,-z,relro,-z,now'
LDFLAGS_EXE_HARD='-pie -Wl,-z,relro,-z,now'
mkdir -p runs-hard
rm -rf work-hard
mkdir work-hard
tar -xzf pins/htslib.tar.gz -C work-hard
tar -xzf pins/htscodecs.tar.gz -C work-hard
tar -xzf pins/samtools-vuln.tar.gz -C work-hard
tar -xzf pins/samtools-fixed.tar.gz -C work-hard
printf '#define HTSCODECS_VERSION_TEXT "1.6.7"\n' \
    >work-hard/htslib/htscodecs/htscodecs/version.h
(
    cd work-hard/htslib
    autoreconf -i >../htslib-hard-autoreconf.log 2>&1
    ./configure --disable-libcurl --disable-bz2 --disable-lzma \
        --prefix="$ROOT/work-hard/htslib-hard" \
        CFLAGS="$CFLAGS_HARD" LDFLAGS="$LDFLAGS_LIB_HARD" \
        >../htslib-hard-configure.log 2>&1
    make -j"$JOBS" >../htslib-hard-make.log 2>&1
    make install >../htslib-hard-install.log 2>&1
)
for variant in vuln fixed; do
    (
        cd "work-hard/samtools-$variant"
        autoheader >"../samtools-$variant-hard-autoheader.log" 2>&1
        autoconf -Wno-syntax >"../samtools-$variant-hard-autoconf.log" 2>&1
        ./configure --without-curses --with-htslib="$ROOT/work-hard/htslib-hard" \
            CFLAGS="$CFLAGS_HARD" LDFLAGS="$LDFLAGS_EXE_HARD" \
            >"../samtools-$variant-hard-configure.log" 2>&1
        make -j"$JOBS" samtools >"../samtools-$variant-hard-make.log" 2>&1
        cp samtools "$ROOT/runs-hard/samtools-$variant-hard"
    )
done
sha256sum runs-hard/samtools-vuln-hard runs-hard/samtools-fixed-hard \
    >runs-hard/BINARY_SHA256.txt
printf 'BUILD_HARDENED_OK 2 binaries\n'

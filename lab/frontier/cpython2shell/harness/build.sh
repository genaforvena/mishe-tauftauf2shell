#!/usr/bin/env bash
# Idempotent ASan build of pinned CPython 3.14.7 (vulnerable) and 3.14.8 (fixed).
# Sources come only from the tracked tarballs in ../src; no network at build time.
set -euo pipefail
lane=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$lane/build"
for v in 3.14.7 3.14.8; do
    d="$lane/build/Python-$v"
    if [ ! -f "$d/configure" ]; then
        tar -xzf "$lane/src/Python-$v.tgz" -C "$lane/build"
    fi
    (
        cd "$d"
        ./configure --with-address-sanitizer --disable-test-modules \
            > configure.log 2>&1
        make -j2 > make.log 2>&1
        ./python -c 'import ssl, sys; print(sys.version.split()[0], ssl.OPENSSL_VERSION)'
    )
    echo "BUILD_OK $v"
done
echo BUILD_ALL_OK

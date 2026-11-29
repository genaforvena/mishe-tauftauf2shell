#!/usr/bin/env bash
# Plain (non-ASan) pinned 3.14.7 build used only for the chosen-slot dump.
set -euo pipefail
lane=$(cd "$(dirname "$0")/.." && pwd)
d="$lane/build/plain-3.14.7"
mkdir -p "$d"
if [ ! -f "$d/configure" ]; then
    tar -xzf "$lane/src/Python-3.14.7.tgz" -C "$d" --strip-components=1
fi
(
    cd "$d"
    ./configure --disable-test-modules > configure.log 2>&1
    make -j2 > make.log 2>&1
    ./python -c 'import ssl, sys; print("PLAIN", sys.version.split()[0], ssl.OPENSSL_VERSION)'
)
echo BUILD_PLAIN_OK

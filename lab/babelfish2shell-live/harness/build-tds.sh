#!/usr/bin/env bash
# Build the real BABEL_4_8_0 babelfishpg_tds wire-protocol extension and a
# lab-only rendezvous stub against the ASan PostgreSQL fork build.
set -euo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
export ASAN_OPTIONS='detect_leaks=0'
export PG_SRC="$ROOT/src/pg-babel-4.8"
export PG_CONFIG="$ROOT/install-asan/bin/pg_config"
export CPPFLAGS='-I/usr/include/libxml2'
"$PG_CONFIG" --version
cd "$ROOT/src/ext-4.8/contrib/babelfishpg_tds"
make -j2 PG_CONFIG="$PG_CONFIG" > "$ROOT/make-tds-asan.log" 2>&1
make PG_CONFIG="$PG_CONFIG" install >> "$ROOT/make-tds-asan.log" 2>&1
cd "$ROOT/harness"
gcc -shared -fPIC -fsanitize=address -fno-omit-frame-pointer -g -O1 \
    -I"$($PG_CONFIG --includedir-server)" \
    tds_stub.c -o "$ROOT/install-asan/lib/tds_stub.so"
echo TDS_BUILD_OK
cp "$ROOT/install-asan/lib/postgresql/babelfishpg_tds.so" "$ROOT/install-asan/lib/babelfishpg_tds.so"
ls -l "$ROOT/install-asan/lib/babelfishpg_tds.so" "$ROOT/install-asan/lib/tds_stub.so"

#!/usr/bin/env bash
# Real BABEL_4_8_0 babelfishpg_tds against the non-ASan fork, with debug info
# so gdb can stop inside ParsePreLoginRequest and inspect real neighbours.
set -euo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
PG_CONFIG="$ROOT/install-noasan/bin/pg_config"
export PG_SRC="$ROOT/src/pg-babel-4.8-noasan"
export CPPFLAGS='-I/usr/include/libxml2'
"$PG_CONFIG" --version
cd "$ROOT/src/ext-4.8/contrib/babelfishpg_tds"
# The same directory previously built ASan objects; make does not track CFLAGS.
make clean PG_CONFIG="$PG_CONFIG" > "$ROOT/make-tds-noasan-clean.log" 2>&1 || true
make -j2 PG_CONFIG="$PG_CONFIG" CFLAGS='-O0 -g -fno-omit-frame-pointer' \
  > "$ROOT/make-tds-noasan.log" 2>&1
make PG_CONFIG="$PG_CONFIG" CFLAGS='-O0 -g -fno-omit-frame-pointer' install \
  >> "$ROOT/make-tds-noasan.log" 2>&1
cd "$ROOT/harness"
gcc -shared -fPIC -fno-omit-frame-pointer -g -O0 \
    -I"$($PG_CONFIG --includedir-server)" \
    tds_stub.c -o "$ROOT/install-noasan/lib/tds_stub.so"
cp "$ROOT/install-noasan/lib/postgresql/babelfishpg_tds.so" \
   "$ROOT/install-noasan/lib/babelfishpg_tds.so"
echo TDS_NOASAN_BUILD_OK
ls -l "$ROOT/install-noasan/lib/babelfishpg_tds.so" "$ROOT/install-noasan/lib/tds_stub.so"

#!/usr/bin/env bash
# Build the W3 instrumented copy of the real BABEL_4_8_0 TDS parser against
# the non-ASan fork. Instrumentation is fd-2 writes only, no allocation change.
set -euo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
PG_CONFIG="$ROOT/install-noasan/bin/pg_config"
export PG_SRC="$ROOT/src/pg-babel-4.8-noasan"
export CPPFLAGS='-I/usr/include/libxml2'
cd "$ROOT/src/ext-4.8-w3/contrib/babelfishpg_tds"
make clean PG_CONFIG="$PG_CONFIG" > "$ROOT/make-tds-w3-clean.log" 2>&1 || true
make -j2 PG_CONFIG="$PG_CONFIG" CFLAGS='-O0 -g -fno-omit-frame-pointer' \
  > "$ROOT/make-tds-w3.log" 2>&1
make PG_CONFIG="$PG_CONFIG" CFLAGS='-O0 -g -fno-omit-frame-pointer' install \
  >> "$ROOT/make-tds-w3.log" 2>&1
cp "$ROOT/install-noasan/lib/postgresql/babelfishpg_tds.so" \
   "$ROOT/install-noasan/lib/postgresql/babelfishpg_tds-w3.so"
echo W3_TDS_BUILD_OK

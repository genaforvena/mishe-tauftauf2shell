#!/usr/bin/env bash
# Build the ab820bdd-fixed parser copy as a separate loadable library.
set -euo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
export ASAN_OPTIONS='detect_leaks=0'
export PG_SRC="$ROOT/src/pg-babel-4.8"
export CPPFLAGS='-I/usr/include/libxml2'
export PG_CONFIG="$ROOT/install-asan/bin/pg_config"
cd "$ROOT/src/ext-4.8-fixed/contrib/babelfishpg_tds"
make -j2 PG_CONFIG="$PG_CONFIG" > "$ROOT/make-tds-fixed.log" 2>&1
cp babelfishpg_tds.so "$ROOT/install-asan/lib/babelfishpg_tds_fixed.so"
echo FIXED_BUILD_OK

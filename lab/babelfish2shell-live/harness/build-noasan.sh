#!/usr/bin/env bash
# Non-ASan, assert-enabled build of the vulnerable BABEL_4_8_0 PostgreSQL fork
# for live gdb inspection. Clean git archive avoids stale ASan objects and the
# VPATH generated-file problem. Provisioning/build only; no external probes.
set -euo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
SRC="$ROOT/src/pg-babel-4.8"
COPY="$ROOT/src/pg-babel-4.8-noasan"
PREFIX="$ROOT/install-noasan"
if [ ! -f "$COPY/configure" ]; then
  mkdir -p "$COPY"
  git -C "$SRC" archive HEAD | tar -x -C "$COPY"
fi
cd "$COPY"
if [ ! -f src/Makefile.global ]; then
  ./configure --prefix="$PREFIX" --enable-debug --enable-cassert --with-libxml \
    CFLAGS='-O0 -g -fno-omit-frame-pointer' \
    > "$ROOT/configure-noasan.log" 2>&1
fi
make -j2 > "$ROOT/make-noasan.log" 2>&1
make install >> "$ROOT/make-noasan.log" 2>&1
echo PG_NOASAN_BUILD_OK
"$PREFIX/bin/pg_config" --version

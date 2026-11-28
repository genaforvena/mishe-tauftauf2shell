#!/usr/bin/env bash
# Start the non-ASan vulnerable BABEL_4_8_0 TDS endpoint under gdb, send a
# loopback-only crafted PRELOGIN, and preserve the debugger dump. No off-loopback
# traffic and no host-guard changes.
set -uo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
BIN="$ROOT/install-noasan/bin"
DATA="$ROOT/data-noasan"
SOCK="$ROOT/sock-noasan"
LOG="$ROOT/postgres-noasan.log"
mkdir -p "$SOCK" "$ROOT/harness/evidence"
if [ ! -f "$DATA/PG_VERSION" ]; then
  "$BIN/initdb" -D "$DATA" --auth-host=trust --auth-local=trust --no-instructions \
    > "$ROOT/initdb-noasan.log" 2>&1 || exit 1
fi
if [ ! -f "$DATA/w3-config-done" ]; then
  {
    echo "listen_addresses = '127.0.0.1'"
    echo "port = 15434"
    echo "unix_socket_directories = '$SOCK'"
    echo "babelfishpg_tds.listen_addresses = '127.0.0.1'"
    echo "babelfishpg_tds.port = 11434"
    echo "log_min_messages = debug1"
    echo "log_line_prefix = '%m [%p] '"
    echo "fsync = off"
    echo "full_page_writes = off"
  } >> "$DATA/postgresql.conf"
  touch "$DATA/w3-config-done"
fi
: > "$LOG"
GDB_CMD="${GDB_CMD:-$ROOT/harness/gdb-layout.cmd}"
SENDER="${SENDER:-$ROOT/harness/send_prelogin.py}"
SENDER_ARGS="${SENDER_ARGS:-127.0.0.1 11434 --mode custom --length 4096 --marker-offset 1064 --marker-hex deadbeefcafebabe}"
( sleep 8; python3 "$SENDER" $SENDER_ARGS \
    > "$ROOT/harness/evidence/attack-noasan.txt" 2>&1 ) &
timeout 90 gdb -q -batch -x "$GDB_CMD" "$BIN/postgres" > "$ROOT/harness/evidence/gdb-noasan-stdout.txt" 2>&1
echo "GDB_RC=$?"
"$BIN/pg_ctl" -D "$DATA" -m immediate -w stop >/dev/null 2>&1 || true
echo "SENDER_EVIDENCE=$ROOT/harness/evidence/attack-noasan.txt"
echo "DBG_EVIDENCE=$ROOT/harness/evidence/gdb-noasan-layout.txt"

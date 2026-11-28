#!/usr/bin/env bash
# Live non-ASan BABEL_4_8_0 endpoint with the W3-instrumented real parser.
# Loopback only; backend stderr carries the parser's post-copy memory dump.
set -uo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
BIN="$ROOT/install-noasan/bin"
DATA="$ROOT/data-w3"
SOCK="$ROOT/sock-w3"
LOG="$ROOT/postgres-w3.log"
EVID="$ROOT/harness/evidence"
SENDER="${SENDER:-send_prelogin.py}"
SENDER_ARGS="${SENDER_ARGS:---mode custom --length 4096 --marker-offset 1064 --marker-hex deadbeefcafebabe}"
mkdir -p "$SOCK" "$EVID"
if [ ! -f "$DATA/PG_VERSION" ]; then
  "$BIN/initdb" -D "$DATA" --auth-host=trust --auth-local=trust --no-instructions \
    > "$ROOT/initdb-w3.log" 2>&1 || exit 1
fi
if [ ! -f "$DATA/w3-done" ]; then
  {
    echo "listen_addresses = '127.0.0.1'"
    echo "port = 15436"
    echo "unix_socket_directories = '$SOCK'"
    echo "shared_preload_libraries = 'tds_stub,babelfishpg_tds'"
    echo "babelfishpg_tds.listen_addresses = '127.0.0.1'"
    echo "babelfishpg_tds.port = 11436"
    echo "log_min_messages = debug1"
    echo "log_line_prefix = '%m [%p] '"
    echo "fsync = off"
    echo "full_page_writes = off"
  } >> "$DATA/postgresql.conf"
  touch "$DATA/w3-done"
fi
: > "$LOG"
"$BIN/pg_ctl" -D "$DATA" -l "$LOG" -w start > "$ROOT/w3-start.log" 2>&1 || {
  cat "$ROOT/w3-start.log"; exit 1;
}
echo PG_STARTED_W3
python3 "$ROOT/harness/$SENDER" 127.0.0.1 11436 $SENDER_ARGS \
  > "$EVID/w3-attack.txt" 2>&1
echo "ATTACK_RC=$?"
python3 "$ROOT/harness/send_prelogin.py" 127.0.0.1 11436 --mode safe \
  > "$EVID/w3-safe.txt" 2>&1
echo "SAFE_RC=$?"
"$BIN/pg_ctl" -D "$DATA" -m immediate -w stop >/dev/null 2>&1
echo PG_STOPPED_W3

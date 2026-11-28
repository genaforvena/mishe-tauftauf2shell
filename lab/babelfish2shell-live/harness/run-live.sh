#!/usr/bin/env bash
# Start the ASan patched-PostgreSQL + real BABEL_4_8_0 TDS extension on
# 127.0.0.1 only, send a crafted unauthenticated prelogin, and preserve logs.
set -uo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
BIN="$ROOT/install-asan/bin"
TDS_LIB="${TDS_LIB:-babelfishpg_tds}"
LENGTH="${LENGTH:-4096}"
MARKER_OFFSET="${MARKER_OFFSET:-1064}"
DATA="$ROOT/data-asan"
SOCK="$ROOT/sock-asan"
LOG="$ROOT/postgres-asan.log"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:halt_on_error=1:abort_on_error=0:print_stacktrace=1}"
mkdir -p "$SOCK" "$ROOT/harness/evidence"
if [ ! -f "$DATA/PG_VERSION" ]; then
  "$BIN/initdb" -D "$DATA" --auth-host=trust --auth-local=trust --no-instructions > "$ROOT/initdb-asan.log" 2>&1 || exit 1
fi
if [ ! -f "$DATA/w2-config-done" ]; then
  {
    echo "listen_addresses = '127.0.0.1'"
    echo "port = 15433"
    echo "unix_socket_directories = '$SOCK'"
    echo "babelfishpg_tds.listen_addresses = '127.0.0.1'"
    echo "babelfishpg_tds.port = 11433"
    echo "log_min_messages = debug1"
    echo "log_line_prefix = '%m [%p] '"
    echo "fsync = off"
    echo "full_page_writes = off"
  } >> "$DATA/postgresql.conf"
  touch "$DATA/w2-config-done"
fi
: > "$LOG"
"$BIN/pg_ctl" -D "$DATA" -l "$LOG" -w \
  -o "-c shared_preload_libraries=tds_stub,$TDS_LIB" start || exit 1
echo "PG_STARTED lib=$TDS_LIB"
python3 "$ROOT/harness/send_prelogin.py" 127.0.0.1 11433 --mode custom \
  --length "$LENGTH" --marker-offset "$MARKER_OFFSET" --marker-hex deadbeefcafebabe \
  > "$ROOT/harness/evidence/attack-live.txt" 2>&1
echo "ATTACK_RC=$? (see harness/evidence/attack-live.txt)"
python3 "$ROOT/harness/send_prelogin.py" 127.0.0.1 11433 --mode safe \
  > "$ROOT/harness/evidence/safe-live.txt" 2>&1
echo "SAFE_RC=$? (see harness/evidence/safe-live.txt)"
"$BIN/pg_ctl" -D "$DATA" -m immediate -w stop >/dev/null 2>&1
echo "PG_STOPPED"

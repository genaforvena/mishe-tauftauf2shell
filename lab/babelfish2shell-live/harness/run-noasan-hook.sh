#!/usr/bin/env bash
# Non-ASan vulnerable BABEL_4_8_0 endpoint with a lab-only memcpy hook.
# Loopback only; preserves the real post-copy bytes and any chosen-destination
# write. No host guard or ptrace changes.
set -uo pipefail
ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live
BIN="$ROOT/install-noasan/bin"
DATA="$ROOT/data-hook"
SOCK="$ROOT/sock-hook"
LOG="$ROOT/postgres-hook.log"
EVID="$ROOT/harness/evidence"
mkdir -p "$SOCK" "$EVID"
: > "$EVID/mdbg-hook.log"
gcc -shared -fPIC -fno-omit-frame-pointer -g -O0 "$ROOT/harness/mdbg_hook.c" \
    -ldl -o "$ROOT/harness/mdbg_hook.so" || exit 1
if [ ! -f "$DATA/PG_VERSION" ]; then
  "$BIN/initdb" -D "$DATA" --auth-host=trust --auth-local=trust --no-instructions \
    > "$ROOT/initdb-hook.log" 2>&1 || exit 1
fi
if [ ! -f "$DATA/w3-hook-done" ]; then
  {
    echo "listen_addresses = '127.0.0.1'"
    echo "port = 15435"
    echo "unix_socket_directories = '$SOCK'"
    echo "shared_preload_libraries = 'tds_stub,babelfishpg_tds'"
    echo "babelfishpg_tds.listen_addresses = '127.0.0.1'"
    echo "babelfishpg_tds.port = 11435"
    echo "log_min_messages = debug1"
    echo "log_line_prefix = '%m [%p] '"
    echo "fsync = off"
    echo "full_page_writes = off"
  } >> "$DATA/postgresql.conf"
  touch "$DATA/w3-hook-done"
fi
: > "$LOG"
LD_PRELOAD="$ROOT/harness/mdbg_hook.so" \
  "$BIN/pg_ctl" -D "$DATA" -l "$LOG" -w start > "$ROOT/hook-start.log" 2>&1 || {
    cat "$ROOT/hook-start.log"; exit 1;
  }
echo PG_STARTED_HOOK
python3 "$ROOT/harness/send_prelogin.py" 127.0.0.1 11435 --mode custom \
  --length 4096 --marker-offset "${MARKER_OFFSET:-1064}" \
  --marker-hex "${MARKER_HEX:-deadbeefcafebabe}" \
  > "$EVID/attack-hook.txt" 2>&1
echo "ATTACK_RC=$?"
python3 "$ROOT/harness/send_prelogin.py" 127.0.0.1 11435 --mode safe \
  > "$EVID/safe-hook.txt" 2>&1
echo "SAFE_RC=$?"
"$BIN/pg_ctl" -D "$DATA" -m immediate -w stop >/dev/null 2>&1
echo PG_STOPPED_HOOK

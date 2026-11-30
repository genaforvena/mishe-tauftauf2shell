#!/bin/sh
# Replay: real upstream unit/avctp.c transport over an AF_UNIX loopback pair,
# whole pinned v5.87 avrcp.c verbatim, crafted ListPlayerAttributes response.
# No Bluetooth adapter, HCI, BR/EDR, D-Bus or bluetoothd process.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence

BLUEZ=bluez
CFLAGS="-std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -fsanitize=address -DBLUETOOTH_PLUGIN_BUILTIN -DVERSION=\"5.87\" \
  -I$BLUEZ -I$BLUEZ/src -I$BLUEZ/profiles/audio -I$BLUEZ/src/shared \
  -I$BLUEZ/lib -I$BLUEZ/gdbus -I$BLUEZ/unit \
  $(pkg-config --cflags glib-2.0 dbus-1)"
LIBS="$BLUEZ/src/.libs/libshared-glib.a $BLUEZ/lib/.libs/libbluetooth-internal.a \
  $(pkg-config --libs glib-2.0 dbus-1 gio-2.0) -lrt -lpthread -ldl"

PIN=""; if setarch -R /bin/true 2>/dev/null; then PIN="setarch -R"; fi

# shellcheck disable=SC2086
gcc $CFLAGS -c ../src/avrcp-v587.c -o avrcp-loop.o
sh make-stubs.sh avrcp-loop.o "$BLUEZ/unit/avctp.o" stubs-loop.c
# shellcheck disable=SC2086
gcc $CFLAGS -c driver.c -o driver.o
# shellcheck disable=SC2086
gcc -fsanitize=address -o loopback-driver driver.o \
  "$BLUEZ/unit/avctp.o" stubs-loop.c $LIBS

: > evidence/sweep.out
for n in 4 8 32 64 128 255; do
  for rep in 1 2 3; do
    set +e
    # shellcheck disable=SC2086
    $PIN ./loopback-driver "$n" > "evidence/.raw-$n-$rep" 2>&1
    rc=$?
    sed -E 's/==[0-9]+==/==PID==/g' "evidence/.raw-$n-$rep" \
      > "evidence/wire-$n-$rep.out"
    rm -f "evidence/.raw-$n-$rep"
    set -e
    printf 'n=%-3s rep=%s rc=%s sinks=%s outbound=%s\n' \
      "$n" "$rep" "$rc" \
      "$(grep -c 'PARSER_PATH_DONE' "evidence/wire-$n-$rep.out" || true)" \
      "$(grep -m1 'WIRE_OUT len=' "evidence/wire-$n-$rep.out" || true)" \
      >> evidence/sweep.out
  done
done

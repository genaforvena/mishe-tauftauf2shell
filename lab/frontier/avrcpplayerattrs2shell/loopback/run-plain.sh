#!/bin/sh
# Plain (no ASan instrumentation) variant: lets the parser return so the
# outbound request written by avrcp_get_current_player_value can be captured
# on the loopback socket. Transport and parser bytes are the same as run.sh.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence

BLUEZ=bluez
CFLAGS="-std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -DBLUETOOTH_PLUGIN_BUILTIN -DVERSION=\"5.87\" \
  -I$BLUEZ -I$BLUEZ/src -I$BLUEZ/profiles/audio -I$BLUEZ/src/shared \
  -I$BLUEZ/lib -I$BLUEZ/gdbus -I$BLUEZ/unit \
  $(pkg-config --cflags glib-2.0 dbus-1)"
LIBS="$(pkg-config --libs glib-2.0 dbus-1 gio-2.0) -lrt -lpthread -ldl"

cat > util-plain.c <<'EOF'
#include <stdlib.h>
#include <string.h>
void *util_memdup(const void *src, size_t size)
{
	void *dst = malloc(size ? size : 1);
	if (dst)
		memcpy(dst, src, size);
	return dst;
}
void strtoutf8(void) { }
unsigned int timeout_add_seconds(void) { return 0; }
void timeout_remove(void) { }
EOF

# shellcheck disable=SC2086
gcc $CFLAGS -c "$BLUEZ/unit/avctp.c" -o unit-plain.o
# shellcheck disable=SC2086
gcc $CFLAGS -c driver.c -o driver-plain.o
# shellcheck disable=SC2086
gcc -o loopback-plain driver-plain.o unit-plain.o stubs-loop.c util-plain.c $LIBS

PIN=""; if setarch -R /bin/true 2>/dev/null; then PIN="setarch -R"; fi

: > evidence/plain-sweep.out
for n in 4 5 8 16 32 64 96 128 192 255; do
  for rep in 1 2 3; do
    set +e
    # shellcheck disable=SC2086
    $PIN ./loopback-plain "$n" > "evidence/.raw-plain-$n-$rep" 2>&1
    rc=$?
    sed -E -e 's/==[0-9]+==/==PID==/g' \
      -e 's/[0-9a-f]{8}000000e02657555555/VVVVVVVV000000e02657555555/g' \
      "evidence/.raw-plain-$n-$rep" > "evidence/plain-$n-$rep.out"
    rm -f "evidence/.raw-plain-$n-$rep"
    set -e
    printf 'n=%-3s rep=%s rc=%s done=%s outbound=%s\n' \
      "$n" "$rep" "$rc" \
      "$(grep -c 'PARSER_PATH_DONE' "evidence/plain-$n-$rep.out" || true)" \
      "$(grep 'WIRE_OUT len=' "evidence/plain-$n-$rep.out" | tr '\n' '|')" \
      >> evidence/plain-sweep.out
  done
done

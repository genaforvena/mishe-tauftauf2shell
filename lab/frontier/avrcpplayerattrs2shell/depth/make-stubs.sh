#!/bin/sh
# Emit local no-op definitions for BlueZ-internal symbols the pinned avrcp.c
# references but this shim never calls. GLib/libc stay real; our own capture
# definition of avctp_send_vendordep_req is in fullfile-driver.c.
set -eu
obj=$1
out=$2
nm -u "$obj" | while read -r kind sym; do
	[ "$kind" = U ] || continue
	case "$sym" in
	g_*|mem*|str*|free|malloc|calloc|realloc|__*|_GLOBAL_OFFSET_TABLE_|avctp_send_vendordep_req|strtoutf8)
		continue ;;
	btd_opts)
		printf 'char btd_opts[4096];\n' ;;
	*)
		printf 'void %s(void) { }\n' "$sym" ;;
	esac
done > "$out"
printf 'void strtoutf8(void) { }\n' >> "$out"

#!/bin/sh
# No-op definitions for daemon-only symbols referenced by the pinned avrcp.c.
# Symbols supplied by the real unit/avctp.c and by driver.c are excluded.
set -eu
obj=$1
avctp_obj=$2
out=$3

nm -g --defined-only "$avctp_obj" | awk '{print $3}' | sort -u > "$out.defs"
{
  printf 'avctp_send_vendordep_req\n'
} >> "$out.defs"
sort -u -o "$out.defs" "$out.defs"

nm -u "$obj" | awk '$1 == "U" {print $2}' | sort -u | comm -23 - "$out.defs" |
while read -r sym; do
	case "$sym" in
	g_*|util_*|timeout_*|mem*|str*|free|malloc|calloc|realloc|__*|_GLOBAL_OFFSET_TABLE_|strtoutf8)
		continue ;;
	btd_opts)
		printf 'char btd_opts[4096];\n' ;;
	*)
		printf 'void %s(void) { }\n' "$sym" ;;
	esac
done > "$out"
rm -f "$out.defs"

# uxplaypin2shell — live listener experiment (2026-11-30, W-uxplay)

Bounded attempt at the named experiment: real UxPlay 1.73.6, loopback-only
RTSP listener, oversized `proof` plist. Outcome: build succeeded; no
request reached the handler; wire path remains UNKNOWN; R5 NO.

## Provisioning (all local, no root, no host package changes)

- `curl -sSL -o uxplay-1.73.6.tar.gz
  https://github.com/FDH2/UxPlay/archive/refs/tags/v1.73.6.tar.gz`,
  extracted to `UxPlay-1.73.6/` (public source provisioning).
- `apt-get download` + `dpkg-deb -x` into `deps/usr/` of `libplist-dev`,
  `libplist-2.0-4`, `libavahi-compat-libdns_sd-dev`, `libavahi-client3`,
  `libavahi-common3`, `libavahi-common-data`, `gstreamer1.0-libav`.
  Build env: `PKG_CONFIG_PATH=deps/usr/lib/x86_64-linux-gnu/pkgconfig`,
  `CMAKE_PREFIX_PATH=deps/usr`, cmake flags `-DNO_X11_DEPS=ON
  -DNO_MARCH_NATIVE=ON` plus include/link paths to extracted deps.
  Run env: `LD_LIBRARY_PATH=deps/usr/lib/x86_64-linux-gnu`,
  `GST_PLUGIN_PATH=deps/usr/lib/x86_64-linux-gnu/gstreamer-1.0`.
- `cmake --build build -j4` produces `build/uxplay`:
  `ELF 64-bit LSB pie executable, x86-64`, `readelf -s | grep -c
  __stack_chk_fail` = 1. Real hardening, unlike the W349 argv build.

## Lab-only source patches (in this copy, not upstream)

- `lib/netutils.c`: `in6addr_any` -> `in6addr_loopback`, `INADDR_ANY` ->
  `htonl(INADDR_LOOPBACK)`; keeps every listener on 127.0.0.1/::1.
- `uxplay.cpp`: skip `start_dnssd()`/`register_dnssd()` and allow a NULL
  dnssd; skip `audio_renderer_init`/`video_renderer_init` and the renderer
  bus watches (no audio/video sink on this host).
- `lib/httpd.c`: IPv6 server fd set to -1 (IPv4 loopback only).

## Request

`python3 send-pin.py 55444 128 C` posts this body to `POST
/pair-setup-pin HTTP/1.1` with `Content-Type:
application/x-apple-binary-plist`: a binary plist (`plistlib.FMT_BINARY`)
with `pk` = 32 `A` bytes and `proof` = 128 `C` bytes. The pinned 1.73.6
handler (`lib/raop_handlers.h:366`) has no length gate and would copy all
128 bytes into `proof[64]`.

## Observations (negative)

- With the renderer/mDNS patches, `diag2.log` reaches `Initialized server
  socket(s)` and `*** ERROR: raop_set failed to set dnssd`.
- In repeated runs (5 s, 6 s and 1 s warmup) `/proc/net/tcp` had no `d8d4`
  (port 55444) entry, `/proc/$pid/fd` had no socket fd, and the client
  failed with `ConnectionRefusedError: [Errno 111] Connection refused`.
- Reaped daemon exit status was 139 (SIGSEGV). gdb attach is blocked by
  `/proc/sys/kernel/yama/ptrace_scope`, so the crash site is UNKNOWN.
- `live-listener.cpp` (minimal `raop_init`/`raop_init2`/
  `raop_start_httpd` harness against the real `libairplay.a`) also failed
  at `raop_start_httpd` (`listener-128.log`).
- Earlier startup blockers, preserved in `live-128.log`: `Required
  gstreamer plugin 'libav' not found` before the plugin was extracted;
  `video_renderer_listen` assertion after renderers were initially left on.

No `/pair-setup-pin` request was accepted, so no chosen bytes at a real
control-flow word, no marker, no command effect. The W349 argv result
stands at its disclosed scope only.

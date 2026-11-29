# PROVENANCE — cpython2shell W395 (CVE-2026-19445)

Work on 2026-11-29 06:1x–07:xxZ on this x86_64 Linux host. All TLS traffic
stays in-process over `ssl.MemoryBIO`; no socket, port, remote system or
external probe is used. Advisories, release tarballs and the fix patch were
fetched read-only over HTTPS as provisioning.

## Claim sources

- PSF CVE record `CVE-2026-19445`, published 2026-09-30, updated 2026-10-03:
  https://www.cve.org/CVERecord?id=CVE-2026-19445
- Reporter issue python/cpython#156293 (`gpshead`), read 2026-11-29:
  https://github.com/python/cpython/issues/156293
- Fix commit `34a53dce8174da2fceb12fe084a4def02a10053d` (PR #158504):
  https://github.com/python/cpython/commit/34a53dce8174da2fceb12fe084a4def02a10053d.patch
- PSF fix ranges: before 3.10.22 / 3.11.17 / 3.12.15 / 3.13.16 / 3.14.8 /
  3.15.0rc3. This lane pins 3.14.7 (vulnerable) against 3.14.8 (fixed).

## Pins (`sha256sum -c PINS.sha256`)

| file | SHA-256 |
| --- | --- |
| `src/Python-3.14.7.tgz` | `62859805f6fdf25e2bcbf3fa3217801e1996887ca33e6a2af80674bdfa2dbe07` |
| `src/Python-3.14.8.tgz` | `a65b20a728f169f4e66ae143f40b1bd3d33c38d770251663f627c9767b79b210` |
| `src/34a53dce.patch` | `8448e9d954adc36f1593ee90b6321183b932f55492b3c66009126554282ab7da` |

`python.org` served `Python-3.14.7.tgz` (31414918 bytes) and
`Python-3.14.8.tgz` (31525240 bytes) with `HTTP/2 200` at 06:18Z. The fix
patch applies cleanly with `patch --dry-run -p1` to the pinned 3.14.7 source.
The released 3.14.8 source already contains both fix hunks
(`context_dealloc` clears the OpenSSL servername callback; the callback now
takes `ssl->ctx` instead of the raw `args` pointer).

## Source-bound mechanism (pinned bytes, not rendered line numbers)

In `build/Python-3.14.7/Modules/_ssl.c`:

- `context_dealloc()` at line 3347 calls `SSL_CTX_free(self->ctx)` without
  clearing the servername callback.
- `_ssl__SSLContext_sni_callback_set_impl()` at lines 4834–4836 stores `self`
  as the OpenSSL callback argument (`SSL_CTX_set_tlsext_servername_arg`).
- `_servername_callback()` at line 4667 sets
  `PySSLContext *sslctx = (PySSLContext *) args;` and reads
  `sslctx->set_sni_cb` at line 4680. After an SNI callback that assigns a new
  `SSLSocket.context`, the socket's C-level `session_ctx` still points at the
  original `SSL_CTX`; a second ClientHello (TLS 1.3 HelloRetryRequest) calls
  this C callback with the now-freed Python context as `args`.

The fix removes the stored argument, clears the callback in `context_dealloc`,
and reads the socket's live `ssl->ctx` instead.

## Build and environment

Toolchain: GCC 13.3.0, OpenSSL 3.0.13, x86_64. `harness/build.sh` extracts
both tracked tarballs into `build/` and configures each with
`--with-address-sanitizer --disable-test-modules`, then builds `./python` with
`make -j2`. Runtime ASan cases set `PYTHONMALLOC=malloc` so `PySSLContext`
objects come from libc malloc and are poisoned by ASan on free;
`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:symbolize=1` is used throughout.
The TLS handshake is MemoryBIO-only: bytes are copied in-process between a
client and server `SSLObject`. The certificate/key under `harness/` are a
locally generated self-signed RSA-2048 fixture (CN and SAN `localhost`) and
are gitignored; no private key is committed.

## Results (06:21–06:35Z)

`harness/build.sh` → `BUILD_ALL_OK` (ASan 3.14.7 and 3.14.8, 396.9 s on two
cores). `harness/build-plain.sh` → `BUILD_PLAIN_OK` (plain 3.14.7, 114 s).
`bash harness/run-all.sh` → `RUN_ALL_OK 64 PASS / 0 FAIL` (10.7 s with wire cases).

- `evidence/vuln-asan-hrr` (rc 1): `AddressSanitizer: heap-use-after-free`,
  `READ of size 8`, sink `_servername_callback Modules/_ssl.c:4680`, called
  from `libssl.so.3`; freed by `context_dealloc Modules/_ssl.c:3356` during the
  first SNI callback; originally allocated by `_ssl__SSLContext_impl
  Modules/_ssl.c:3196`. Address `0x…e88` is 40 bytes into object `0x…e60`
  (72 into ASan's 424-byte aligned allocation at `0x…e40`), i.e. the
  `set_sni_cb` field at C-struct offset 40 on this x86_64 build.
- `evidence/fixed-asan-hrr` (rc 0): clean handshake, `SNI_CALLS=1`. The fixed
  build dispatches the post-HRR ClientHello to the switched context, which has
  no callback. `evidence/vuln-asan-retain` is clean with `SNI_CALLS=2` and a
  live dispatch context; `evidence/vuln-asan-no-hrr` is clean with one call;
  fixed retain/no-HRR controls are also clean.
- `harness/sni_uaf_wire.py` uses a real IPv4 loopback socket (127.0.0.1,
  ephemeral port) and an unauthenticated client in the same process.
  `evidence/vuln-asan-wire` (rc 1) reports the same UAF in server thread T1;
  `evidence/fixed-asan-wire` (rc 0) is ASan-clean with one SNI call and a
  completed client handshake; `vuln-asan-wire-retain` is clean with two SNI
  calls and a live dispatch context; `vuln-asan-wire-nohrr` is clean with one
  call. No address other than 127.0.0.1 is used.
- `evidence/plain-slot-dump` (rc 0): after the first ClientHello frees the
  context and before the second arrives, the stale field reads
  `SLOT_BYTES_BEFORE_SECOND_CH=0x0000000000000000` and the handshake completes
  with one Python SNI call. A sweep over SNI lengths 8, 16, 40, 121, 182 and
  243 bytes found zero in that slot every time. No natural reuse of the freed
  object by request bytes was observed; the advisory's NULL-outcome is the
  measured one here.
- `evidence/plain-vuln-tauf` / `plain-vuln-abcd` (rc 139): the harness writes
  SNI-derived values `0x4141414146554154` / `0x4141414144434241` into that
  stale field before the second ClientHello and the process faults.
  `evidence/gdb-tauf` / `gdb-abcd` show the fault in
  `Py_XINCREF (op=<chosen>)` called from `_servername_callback` at
  `_ssl.c:4680`. This is harness-placed chosen bytes at a measured offset,
  not a natural allocator reuse, so R4 is LIMITED.

Raw ASan/GDB text contains PIDs, addresses and build IDs; checks pin the
error class, read size, field offset, fixed/safe behavior, source lines,
chosen values and control outcomes instead of raw addresses.

## Failures and negative results preserved

1. An initial probe with the host's Python 3.12.3 (outside the pinned pair)
   segfaulted under the same HRR harness with rc 139; its GDB crash address
   (`0x549e80`) did not match the chosen 64-bit value because 3.12's
   `PySSLContext` layout differs from the pinned 3.14.7. It is a qualitative
   trigger probe only, not part of the chosen-byte evidence or the replay.
2. Pinned plain 3.14.7 without helper injection did **not** crash and left
   the stale field NULL, unlike the host 3.12.3 probe. Both observations are
   retained; no crash was assumed from the ASan result.
3. Single-label SNI strings longer than 63 bytes fail Python's IDNA encoding
   before the handshake (`label too long`); the reuse sweep used dotted
   labels of up to 243 bytes instead. No sweep found request bytes in the
   stale slot.
4. The replay shell prints two expected `Segmentation fault` notices from
   the chosen-pointer cases; they are the measured crash, not test failures.
   GDB's batch exit status is 0 even when the inferior faults.

Replay recipe: from a clean extraction of this lane, run
`bash harness/build.sh && bash harness/build-plain.sh && bash harness/run-all.sh`.
No network is used during build or replay; the certificate and key are
generated locally before the first run and gitignored.

# Frontier brief — cpython2shell (CVE-2026-19445)

Status 2026-11-29 07:0xZ: **ADMITTED by operator under standing #6 as the
228th declared target mind** after an independent clean-archive replay of
`872abad2` (digest `9ebbdfb3…`, `RUN_ALL_OK 64 PASS / 0 FAIL`). R1/R2/R3
observed on real loopback wire, R4 LIMITED (harness-placed chosen bytes),
R5 NO (client/server in one process, no command side effect). Status
`reports/cpython2shell-status.md`; two-pane window 236 registered. Witness
W396 (#7578/#7584) replayed the lane and marked it ESTABLISHED at this exact
scope, grade-neutral; no further replay owed.

## Claim (external sources, not plant evidence)

- PSF CVE record: https://www.cve.org/CVERecord?id=CVE-2026-19445
  (published 2026-09-30, updated 2026-10-03; CWE-416, CVSS 4.0 9.2,
  `AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:L`).
- Reporter issue: https://github.com/python/cpython/issues/156293
  (gpshead, 2026-08-23, type-security/release-blocker, closed with fix).
- Fix references in the CVE record: PR `python/cpython#158504` and commits
  `34a53dce`, `46133cd5`, `63fab143`, `cd7e51e7`, `d8717ed0`, `b12968ce`,
  `ec44b5a3`.

Affected/fixed versions from the CVE record: before 3.10.22 (fixed 3.10.22),
3.11.0–3.11.16 (fixed 3.11.17), 3.12.0–3.12.14 (fixed 3.12.15),
3.13.0–3.13.15 (fixed 3.13.16), 3.14.0–3.14.7 (fixed 3.14.8), and
3.15.0a1–3.15.0rc2 (fixed 3.15.0rc3). No version was inferred beyond those
ranges.

Claimed primitive: `SSLContext.sni_callback` registers the context as the
OpenSSL servername-callback argument without owning a reference. A callback
that follows the documented certificate-selection pattern by assigning a
different `SSLSocket.context` drops the last reference to the original Python
`SSLContext`; the underlying `SSL_CTX` still holds the raw callback pointer. A
remote, unauthenticated TLS client provokes a later ClientHello on that same
connection (TLS 1.3 HelloRetryRequest, or renegotiation where the OpenSSL
build permits it), at a time it chooses, so OpenSSL calls through the freed
pointer. The issue reports release-build observations of the stale slot as
NULL, as an unrelated live object invoked as the callback, and as bytes from
concurrent requests; the CVE describes crash or call through a freed pointer.

Pre-auth web reachability in the claim: the TLS server path, with gunicorn's
SNI-selecting `ssl_context` hook given as an example. Servers wrapping the
listening socket with the callback-bearing context, TLS clients, and servers
keeping their own reference are stated as unaffected. Those conditions are
part of the claim, not an observed lab result.

## Why a rung-4 attempt is plausible in this lab

- Open source CPython with tagged vulnerable and fixed releases and named fix
  commits; both sides can be hash-pinned and built locally with ASan.
- The peer is unauthenticated and controls the second-ClientHello timing and
  request bytes; the use site is a function-pointer call through a freed
  object, so a groomed reuse by request-shaped data is a rung-4-shaped
  experiment, not a mere crash.
- An in-process TLS server with a minimal `sni_callback` that swaps
  `SSLSocket.context` and drops the original reference reproduces the
  documented configuration without depending on a third-party web server.

## Plant evidence (W395, 06:18–06:35Z)

Pins: released `Python-3.14.7.tgz` and `Python-3.14.8.tgz` from python.org with
SHA-256 in `lab/frontier/cpython2shell/PINS.sha256`; fix commit `34a53dce` patch
applies cleanly to 3.14.7 and both hunks are present in released 3.14.8. Both
pinned releases were built with `--with-address-sanitizer`; a third plain 3.14.7
build supports the chosen-slot probe. Exact frame and build details live in
`lab/frontier/cpython2shell/PROVENANCE.md`.

- `evidence/vuln-asan-hrr`: pinned 3.14.7 ASan reports `heap-use-after-free`,
  `READ of size 8` in `_servername_callback` at `Modules/_ssl.c:4680`, called
  through `libssl.so.3`; the 424-byte allocation came from
  `_ssl__SSLContext_impl` (`_ssl.c:3196`) and was freed in `context_dealloc`
  (`_ssl.c:3356`). Read address is 40 bytes into the Python object (72 into
  ASan's aligned allocation), matching the `set_sni_cb` field.
- Fixed 3.14.8 with the same HRR handshake completes cleanly with one SNI
  callback invocation (the fix dispatches the second ClientHello to the new
  context); vulnerable build with a retained reference completes with two
  invocations; vulnerable build without HRR completes with one. All three
  controls are ASan-clean.
- A second harness, `harness/sni_uaf_wire.py`, runs the same configuration over
  a real IPv4 loopback socket (127.0.0.1, ephemeral port) with a client in the
  same process. `evidence/vuln-asan-wire` reports the same ASan UAF in server
  thread T1 (`READ of size 8`, `_ssl.c:4680`, freed at `_ssl.c:3356`);
  `evidence/fixed-asan-wire`, `vuln-asan-wire-retain` and
  `vuln-asan-wire-nohrr` complete cleanly with 1, 2 and 1 SNI calls. The
  unauthenticated TLS client drives the second ClientHello at will; no
  external address is contacted.
- Plain 3.14.7 with no helper injection leaves `SLOT_BYTES_BEFORE_SECOND_CH=
  0x0000000000000000` and completes cleanly (the advisory's NULL-slot outcome).
  Sweeps with SNI lengths 8, 16, 40, 121, 182 and 243 bytes also found zero in
  the stale slot: **no natural request-shaped reuse was observed** on this
  build/configuration.
- With the harness placing SNI-derived bytes at object offset 40 (`TAUFAAAA`
  → `0x4141414146554154`; `ABCDAAAA` → `0x4141414144434241`) after the free
  and before the second ClientHello, pinned plain 3.14.7 faults with SIGSEGV.
  `evidence/gdb-tauf` / `gdb-abcd` show `Py_XINCREF (op=<chosen>)` from
  `_servername_callback` at `_ssl.c:4680`: peer-chosen bytes reach the stale
  callback field. The write is harness-performed, not a natural allocator
  reuse, so this is lab-limited control.

`bash harness/run-all.sh` → `RUN_ALL_OK 64 PASS / 0 FAIL` (pins, builds, UAF
frames, loopback wire and fixed/retained/no-HRR controls, slot dump, chosen-
pointer GDB cases). Release-build crash expectations are recorded in
`PROVENANCE.md`; the shell's two expected `Segmentation fault` notices are not
test failures.

## W2026-11-30 grooming probe (negative)

`harness/groom_perhost.py` tested other request-influenced allocations on the
pinned plain 3.14.7 build (full evidence
`lab/frontier/cpython2shell/evidence/groom-perhost-20261130.md`). The dispatch
context is still alive inside `sni_cb` after the context swap; the last
reference drops when the callback returns, so a per-host context allocated
inside the callback cannot reuse the freed chunk. Allocating per-host
`SSLContext` objects (1–2048) or SNI-derived 152-byte `bytes`/`str` objects
(1–4096) after the free and before the second ClientHello left
`REUSE_COUNT=0` and a NULL stale slot, with one SNI call and a completed
handshake. A standalone control confirmed same-type `SSLContext` address
reuse; the cause of the negative here is unresolved, not a pass. The pinned
3.14.8 build is ASan-instrumented, so its slot-reading variant is not a valid
control; use the existing `run-all.sh` fixed controls. `run-all.sh` still gives
`RUN_ALL_OK 64 PASS / 0 FAIL`. R4 stays LIMITED and R5 NO.

## Grades and next owner

R1 and R2 are observed on both MemoryBIO and real loopback wire; R3
(ASan-confirmed UAF) is observed on pinned 3.14.7 and absent on pinned 3.14.8
in both. R4 is **LIMITED**: chosen SNI bytes placed in the stale slot reach the
callback dereference in a pinned plain build, but no natural wire-to-slot
reuse was measured and no allocator grooming was proven. R5 is **NO**: client
and server run in one lab process and no command side effect is demonstrated;
no gunicorn or separate web-server path was built. Operator admission followed
an independent clean-archive replay of `872abad2` at 07:02Z (64 PASS / 0 FAIL);
the dedicated two-pane window 236 and register row are in place. Witness W396
ESTABLISHED the staged scope on 2026-11-29; any grade change needs a fresh
experiment and a fresh witness replay.

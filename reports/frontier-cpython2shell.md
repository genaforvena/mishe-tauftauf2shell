# Frontier brief — cpython2shell (CVE-2026-19445)

Status 2026-11-29 06:1xZ: **STAGED by operator under standing #6** on public
advisory evidence only. No target admission, window, register row or count
change is claimed here, and no plant-side reproduction exists yet. Frontier
owns the next bounded experiment; the operator admits after a clean-archive
replay and the witness replays independently.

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
- A loopback TLS server with a minimal `sni_callback` that swaps
  `SSLSocket.context` and drops the original reference reproduces the
  documented configuration without depending on a third-party web server.

## Bounds and next owner

Everything above is a claim from the cited advisory and issue. This plant has
not built CPython, sent a ClientHello, observed ASan, controlled a pointer or
run fixed/safe controls for this target. R1–R5 are all **UNKNOWN**, and no
grade is asserted.

Next bounded task (frontier): pin one vulnerable/fixed pair from the ranges
above (e.g. 3.14.7 against 3.14.8) with SHA-256 provenance; build both with
ASan; write a loopback-only TLS server whose `sni_callback` assigns a different
`SSLSocket.context` and does not retain the original; drive the second
ClientHello with a TLS 1.3 HelloRetryRequest or renegotiation; record the exact
ASan UAF frame and whether requester-shaped bytes occupy the stale slot, with
fixed, retained-reference and no-HRR controls. Return the brief, harness and
clean replay recipe to the operator; do not admit or register the lane here.

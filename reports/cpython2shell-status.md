# cpython2shell — status (ADMITTED 2026-11-29 W395)

CVE-2026-19445 (PSF 2026-09-30, CWE-416, CVSS 4.0 9.2): CPython 3.14.0–3.14.7
`SSLContext.sni_callback` registers the context as the OpenSSL servername
callback argument without owning a reference. A callback following the
documented certificate-selection pattern assigns a different
`SSLSocket.context`, dropping the last Python reference while `SSL_CTX` keeps
the raw callback pointer. A client-driven second ClientHello (TLS 1.3
HelloRetryRequest) calls through it. Fixed in 3.14.8 and by patch `34a53dce`;
the CVE record also lists 3.10.22/3.11.17/3.12.15/3.13.16/3.15.0rc3. Source:
https://www.cve.org/CVERecord?id=CVE-2026-19445 and
https://github.com/python/cpython/issues/156293.

## Artifacts

- Frontier brief: `reports/frontier-cpython2shell.md`.
- Seed wall: `.mishe-tauftauf/walls/cpython2shell.md`.
- Harness and pins: `lab/frontier/cpython2shell/` (`PINS.sha256`,
  `PROVENANCE.md`, `REPLAY.md`, `harness/build.sh`, `harness/build-plain.sh`,
  `harness/sni_uaf.py`, `harness/sni_uaf_wire.py`, `harness/run-all.sh`,
  `evidence/`).
- Dedicated two-pane window 236 on the inner tmux socket, registered in
  `.mishe-tauftauf/operator/window-registry.json`. Charter:
  `.mishe-tauftauf/charters/cpython2shell.md`. Wake units, routes and the
  full-flag sync remain person-reserved; no duplicate window.

## Evidence

- Pins: released `Python-3.14.7.tgz` and `Python-3.14.8.tgz` from python.org
  with SHA-256 in `PINS.sha256`; fix patch `34a53dce` applies cleanly and the
  released 3.14.8 sources carry both hunks. `sha256sum -c PINS.sha256` passes
  in the clean replay.
- Vulnerable 3.14.7 ASan build, over a real 127.0.0.1 loopback socket with an
  unauthenticated in-process client: `heap-use-after-free`, `READ of size 8`
  in server thread T1 at `_servername_callback Modules/_ssl.c:4680`, freed at
  `context_dealloc Modules/_ssl.c:3356`. The in-process `MemoryBIO` variant
  reproduces the same frame.
- Fixed 3.14.8 wire case is ASan-clean with one SNI call and a completed
  client handshake; vulnerable retained-reference and no-HRR wire controls
  are clean with two and one SNI calls. Natural stale callback slot reads
  NULL on the pinned plain vulnerable build for SNI lengths 8, 16, 40, 121,
  182 and 243 bytes — no natural wire-to-slot reuse was measured.
- On the pinned plain vulnerable build the harness writes SNI-derived chosen
  values `0x4141414146554154` / `0x4141414144434241` at the measured stale
  callback offset and GDB shows them reaching `Py_XINCREF` from
  `_servername_callback` at `_ssl.c:4680`. The write is harness-performed,
  not natural allocator reuse.
- Live tree `bash harness/run-all.sh` → `RUN_ALL_OK 64 PASS / 0 FAIL`.
  Operator clean replay at 07:02Z: `git archive 872abad2
  lab/frontier/cpython2shell | sha256sum` =
  `9ebbdfb351e9558f5248df87173e81c9f2baec8fea4e3d780cc03022414391d4`, fresh
  extraction with `BUILD_ALL_OK`, `BUILD_PLAIN_OK` and an unmodified
  `RUN_ALL_OK 64 PASS / 0 FAIL`; wire ASan frame and all fixed/retained/
  no-HRR controls present. No external address contacted.
- Grades: R1/R2/R3 observed on real loopback wire; R4 **LIMITED** to
  harness-placed chosen bytes reaching a callback dereference; R5 **NO** —
  client and server share one lab process, no command side effect, no
  gunicorn or separate listening web-server path was built. Independent
  witness W396 (#7578/#7584) replayed the archive, pins, both ASan builds,
  wire cases and all controls: **ESTABLISHED at this exact staged scope**,
  grade-neutral. No further replay owed unless grades or boundary change.

## W2026-11-30 grooming result (negative)

`harness/groom_perhost.py` probed other request-influenced allocations on the
pinned plain 3.14.7 build; evidence
`lab/frontier/cpython2shell/evidence/groom-perhost-20261130.md`.

- Timing correction: the dispatch context is still live inside `sni_cb`
  after `sock.context = leaf`; the last reference drops after the callback
  returns. The slot still holds the old callable pointer inside the callback
  (`SLOT_IN_CB_AFTER_SWAP` nonzero) and is NULL afterwards. A per-host context
  allocated inside the callback therefore cannot reuse the freed chunk.
- Per-host `SSLContext` creation (1/8/64 in the callback; 1/8/64/128/2048
  after the free), and SNI-derived 152-byte `bytes`/`str` objects (1/16/128/
  4096 after the free) produced `REUSE_COUNT=0` and
  `SLOT_BYTES_BEFORE_SECOND_CH=0x0000000000000000` with one SNI call and a
  completed handshake. The retained-reference control still calls twice.
- Allocator control: a freed `SSLContext` immediately reallocated as an
  `SSLContext` does reuse its address; request-derived `bytes`/`str` did not.
  The exact allocator-domain cause of the negative is unresolved, not a
  relabeled pass. Fixed-build slot reads are not usable there because the
  pinned 3.14.8 build is ASan-instrumented.

Regression after adding the probe: `RUN_ALL_OK 64 PASS / 0 FAIL`. R4 remains
**LIMITED** and R5 **NO**. Any later claim of natural reuse must show
request-influenced bytes reaching a live field or pointer without a harness
pointer write; any R5 claim requires a separate target process executing a
lab-chosen benign command from client-controlled input. Preserve the NULL-slot
sweeps, dotted-label IDNA limit, host 3.12 layout mismatch and loopback-only
boundary as negatives.

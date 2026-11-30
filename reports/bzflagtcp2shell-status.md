# bzflagtcp2shell — status (ADMITTED 2026-11-29 W396)

CVE-2026-130849 / GHSA-9q5f-g948-c95m: BZFlag `bzfs` before 2.4.32 contains a
heap out-of-bounds write in `NetHandler::tcpReceive()`. A TCP client declares
a body length of exactly 1024; the vulnerable guard compares against
`MaxPacketLen` (1024) even though `tcpmsg` must also hold the 4-byte header,
so `receive(1028)` writes four bytes past `tcpmsg` into the adjacent `tcplen`
read offset. A chosen negative offset makes the next `recv()` write chosen
bytes before the buffer. Fixed in 2.4.32 by commit `8e501d685aef549090b36326
0979a4eb93484ea1`. Sources:
https://github.com/advisories/GHSA-9q5f-g948-c95m and
https://github.com/BZFlag-Dev/bzflag/commit/8e501d685aef549090b363260979a4eb93484ea1.patch

## Artifacts

- Frontier brief: `reports/frontier-bzflagtcp2shell.md`.
- Seed wall: `.mishe-tauftauf/walls/bzflagtcp2shell.md`.
- Charter: `.mishe-tauftauf/charters/bzflagtcp2shell.md`.
- Harness and pins: `lab/frontier/bzflagtcp2shell/` (`PINS.sha256` data in
  `PROVENANCE.md`, `harness/extract.py`, `harness/harness.cpp`,
  `harness/run.sh`, verbatim `fn-vuln.inc` / `fn-fixed.inc`, `evidence/`).
- Dedicated two-pane window 237 on the inner tmux socket, registered in
  `.mishe-tauftauf/operator/window-registry.json` and adopted as-is (no second
  window created). Admitted 11:2xZ under standing #6 as the 229th target mind;
  wake units, routes and the full-flag sync remain person-reserved.
  Independent witness W397 replay closed 2026-11-29 grade-neutral (findings
  confirmed as labeled); register `established` stays false.

## Evidence

- Pins: tag archives `v2.4.30` (vulnerable) and `v2.4.32` (fixed), SHA-256 in
  `PROVENANCE.md`; upstream fix patch applies cleanly to the pinned
  vulnerable tree (`FIX_APPLIES_CLEAN`), and the fixed release carries both
  hunks verbatim.
- The two functions are sliced byte-for-byte from each pinned
  `src/game/NetHandler.cxx` (hashes in `PROVENANCE.md`); a real IPv4 loopback
  TCP connection supplies every byte consumed by the pinned `recv()`. The
  only harness-supplied parts are the unused symbols and a class preserving
  the pinned `char tcpmsg[1024]; int tcplen;` adjacency.
- ASan on the vulnerable pin: `heap-buffer-overflow`, `WRITE of size 20` in
  `recv`, frames `NetHandler::receive harness/fn-vuln.inc:66` and
  `NetHandler::tcpReceive harness/fn-vuln.inc:4`. Plain build: twenty chosen
  `TAUF` wire bytes at the observed negative offset `tcpmsg-32`.
- Controls: fixed pin rejects `len=1024` before any copy (ASan and plain
  clean); safe `len=1020` is clean on both pins. `bash harness/run.sh` →
  `RUN_ALL_OK 5 PASS / 0 FAIL`, rc 0.
- Operator clean-archive replay at 11:19Z: `git archive 15e9c632
  lab/frontier/bzflagtcp2shell | sha256sum` =
  `5c2299f240a7b063cc133ba63145ed160cb1cdb53dba5d49f141f718160dcc45`,
  fresh extraction in `/tmp/operator-bzflag-clean`, unmodified `bash
  harness/run.sh` with three pin OKs, ASan `WRITE of size 20` through the
  pinned `recv`/`receive`/`tcpReceive` frames, plain
  `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES OFFSET=-32`, fixed pin rejecting
  `len=1024`, safe `len=1020` clean, `RUN_ALL_OK 5 PASS / 0 FAIL`, rc 0.
- The observed offset is `-32`, not the originally intended `-16`: the pinned
  `tcplen += size` runs after the overrun, the first `recv()` consumed all
  1024 requested bytes on this host, and the four planted body bytes are
  little-endian `-1056`, so `-1056 + 1024 = -32`. The `recv()` length was
  measured, not assumed; both the planted value and the observed offset are
  preserved and the harness checks the actually observed offset.
- Grades: R1/R2/R3 observed on real loopback wire into pinned functions;
  R4 **LIMITED** (harness-supplied object, no natural heap layout, no
  pointer-bearing victim, no dereference or command side effect); R5 **NO**.
  Witness W397 replay closed 2026-11-29 grade-neutral; `established=false`
  unchanged.

## Next bounded experiment

Make c-ares dev headers available in the lab, build a real
`bzfs --disable-client --enable-asan`, connect a plain loopback TCP client and
send the same two-stage stream; then inspect the natural object layout to see
what field, if any, precedes `tcpmsg` in the production build. Keep R4 LIMITED
until a natural wire-to-slot reuse reaches a live field or pointer, and R5 NO
until a separate target process executes a lab-chosen benign command from
client-controlled input. The full-server configure currently fails at
`ares_init in -lcares`; that negative is preserved. Loopback only.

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
- Grades after W398 real-server replay: R1/R2/R3 observed on a real loopback
  TCP stream into a live 2.4.30 `bzfs` process and into the pinned functions;
  R4 **DEMONSTRATED** in the live server (see below); R5 **NO**. Witness W397
  replay closed 2026-11-29 grade-neutral at the staged scope; `established`
  stays false until operator/witness fold of this grade move.

## W398 (2026-11-30) — natural wire-to-pointer write in a live `bzfs`

The earlier `ares_init in -lcares ... no` configure negative was a missing dev
header, not an upstream incompatibility. `libc-ares-dev` was downloaded as a
public distro package and extracted under the gitignored
`lab/frontier/bzflagtcp2shell/deps/cares/` prefix; `configure
--disable-client --disable-bzadmin --enable-asan` and `make -j4` then built
`build-real-vuln/src/bzfs/bzfs` (2.4.30, ASan) with rc 0.

`lab/frontier/bzflagtcp2shell/real-server/attack_client.py` sends the
`BZFLAG\r\n\r\n` connect header, the CVE message header in **network** byte
order (`len=1024`), the body whose last four bytes are little-endian `-1056`,
20 chosen `TAUF` bytes, and a 16-byte stage that completes a header with code
1 to reach `NetHandler::getTargetIP()`. Instructions, exact commands and
evidence paths are in `real-server/README.md`.

- GDB trace (`real-server/evidence/gdb-trace.log`): stage 1 from
  `NetHandler::tcpReceive NetHandler.cxx:588` via
  `GameKeeper.cxx:374` — `length=1028 tcplen_before=-1056 size=1024`;
  stage 2 — `length=4 tcplen_before=-32 size=20`, with the 20 chosen bytes
  dumped at `tcpmsg-32`; stage 3 — `tcplen_before=-12 size=16`.
- In the production object `std::string dotNotation` (`include/NetHandler.h:227`)
  immediately precedes `tcpmsg[1024]` (`:231`). The stage-2 write therefore
  replaced its data pointer, size and the first four capacity bytes.
- Clean ASan run (`real-server/evidence/vuln-real-asan.log`): live server
  `SEGV` in `__sanitizer::internal_strlen` via `logDebugMessage bzfio.cxx:84`
  ← `handleCommand bzfs.cxx:4679` ← `handleTcp bzfs.cxx:5615`.
  `gdb-session.log` names the dereferenced address
  `0x4655415446554154`, the little-endian reading of the chosen
  `TAUFTAUFTAUFTAUFTAUF` bytes.
- Safe control `len=1020` (`vuln-real-safe.log`, `vuln-real-safe-client.log`):
  no ASan error; listener stays up.

This is a natural heap field and a pointer-bearing victim in the live server,
not the harness-supplied adjacency. R4 moved from LIMITED to DEMONSTRATED.
R5 stays NO: no lab-chosen command side effect is executed.

## Next bounded experiment

Finish the upstream-fixed control by running the same stream against a real
fixed `bzfs` build (`build-real-fixed`, patch `pins/fix-8e501d6.patch` applied
to the pinned vulnerable tree; both hunks verified identical to 2.4.32). If
it rejects `len=1024` and stays alive, the live-server control set is complete.
R5 needs a separate target process executing a lab-chosen benign command from
client-controlled input; no path to that is measured. Loopback only.

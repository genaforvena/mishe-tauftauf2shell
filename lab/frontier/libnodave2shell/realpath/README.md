# Real libnodave 0.8.5 connection path (2026-11-30 W412)

`sh run.sh` builds the **unmodified** 0.8.5 tarball's `nodave.c` and
`openSocket.c` with GCC ASan (`-fsanitize-recover=address`) and drives the
real `daveConnectPLC()` path against a loopback-only fake S7 endpoint. All
sockets are created by this plant and bound to 127.0.0.1; no external target
is contacted. A second build adds the locally written guard from
`../src/local-fix.patch` (not an upstream fix).

Observed on this host (GCC 12.2.0, x86-64, non-PIE pointer build):

- TPKT length `0x2000`: ASan `WRITE of size 8188` at
  `nodave.c:3583` (`_daveTimedRecv`) via `_daveReadISOPacket:3679`,
  `_daveConnectPLCTCP:3889`, `daveConnectPLC:4092`; 0 bytes after the
  4248-byte `daveConnection` allocated at `daveNewConnection:1518`.
- `daveConnection.msgIn` begins at offset 48. `msgOut` is at +2048,
  `_resultPointer` at +4096, `hook` at +4136, `cache` at +4144. The chosen
  position pattern matches every in-object byte `msgIn+2048..4199`
  (`wrong=0`), including all of those live fields. With the pattern alone
  `_resultPointer=0x403020100fffefd`; `hook`, `cache`, `PDUstartO/I`, `rack`,
  `slot`, `TPDUsize` and `routing` are likewise wire-controlled.
- Pointer-control case: the wire bytes at payload offset 4092 set
  `_resultPointer` to the client's fixed marker address (non-PIE
  `marker_bytes`, `0x447ba0` in this build). The library's own
  `daveGetU16At(dc,0)` then returned `23205` (`0x5aa5`) and
  `daveGetU8At(dc,0)` returned `90` (`0x5a`), the marker bytes. That is an
  attacker-chosen pointer dereferenced by a real libnodave API in the live
  client process. Conditions: fixed non-PIE marker address, ASan recover so
  execution continues after the reported overflow, and a locally generated
  loopback frame; no control-flow redirect or command side effect.
- Controls: safe TPKT length `0x40` leaves the fields unchanged and ASan
  clean; the locally guarded build rejects `0x2000` and produces no overflow
  WRITE and unchanged fields.

`sh run.sh` → `REALPATH_OK 13 PASS / 0 FAIL` on 2026-11-30. It extracts its
own temporary copy of the pinned tarball, builds three binaries and four
loopback scenarios, and deletes its temporary tree on exit.

Grade effect: R4 LIMITED → R4 YES with the conditions above; R5 NO and
`established=false` stay. Independent witness replay of this new evidence is
owed.

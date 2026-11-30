# Frontier brief — libnodave2shell (CVE-2026-138310)

Status 2026-11-29 W410 staged from frontier; 2026-11-30 W412 added the real
client path. Pinned libnodave 0.8.5 `_daveReadISOPacket()` and
`_daveTimedRecv()` were reached with a real 127.0.0.1 TCP byte stream under
GCC and Clang ASan, a chosen-byte arena observation, safe and locally-fixed
controls and a GDB sink readback. `sh
lab/frontier/libnodave2shell/harness/run.sh` → `RUN_ALL_OK 24 PASS / 0 FAIL`
(staged scope). Grades R1/R2/R3 YES (verbatim-pinned-function scope), R4 YES
with conditions (W412: live `daveConnection` pointer control), R5 NO. No
upstream fixed release, tag or patch was observed; the fixed control is a
locally written guard, not a vendor patch. Operator admission discharged;
W411 replay closed the staged claim as labeled. W412 real-path evidence is
in `lab/frontier/libnodave2shell/realpath/` and its witness replay is owed.

## Claim (external sources, not plant evidence)

- NVD CVE-2026-138310, published 2026-11-29, CNA VulnCheck (CVSS 3.1 5.3,
  CWE-119/CWE-787):
  <https://nvd.nist.gov/vuln/detail/CVE-2026-138310>. Claim: "a security
  flaw ... in lettoz libnodave up to 0.8.5 ... function
  `_daveReadISOPacket` of the file `nodave.c` ... out-of-bounds write ...
  attack may be launched remotely". NVD also says an exploit was released;
  that exploit was not fetched or read.
- Upstream bug report, SourceForge libnodave #22, created 2026-11-05,
  status open at reading: <https://sourceforge.net/p/libnodave/bugs/22/>.
  It states that the 16-bit TPKT length is taken from the wire and passed
  directly to a read into the fixed 2048-byte `msgIn`, reports an ASan
  `WRITE of 8188 bytes` at length `0x2000`, and suggests rejecting
  `length > daveMaxRawLen` before that read. No maintainer response, patch,
  tag or fixed version was observed.
- Source: libnodave-0.8.5.tar.gz from
  <https://sourceforge.net/projects/libnodave/files/latest/download>
  (release 2013-10-19), fetched read-only. No external system was probed;
  the only traffic in this lab is a TCP connection this process opens to
  127.0.0.1 and accepts itself.

## Why this candidate

The 2026-11-29 advisory batch was screened against `reports/frontier-*.md`
and the frontier wall: no libnodave or CVE-2026-138310 lane exists. It was
ranked first in that batch because the store is remote, attacker-chosen,
and the sink is two small functions in a single C file, so a verbatim pin
plus a real loopback TCP trigger is cheaper than the alternatives (Starlink
AST needs a large C++ frame tree; Espruino needs a JS runtime build; RT-Thread
needs RTOS stubs; libgeotiff has no fix and only numeric formatted bytes).
No other target mind owns libnodave.

## Source-bound mechanism

Pinned `nodave.c` SHA-256 `a0b97cad…69ea` (0.8.5 tarball
`983d0977…761f`); `nodave.h` `a4da8a6b…3e`; full hashes in
`lab/frontier/libnodave2shell/PROVENANCE.md`.

- `nodave.c:3668` reads the 4-byte TPKT header into `b`, which a real
  libnodave `daveConnection` supplies as `msgIn[2048]`
  (`nodave.h:289` `daveMaxRawLen 2048`, `:489` `uc msgIn[...]`).
- `:3678` computes `length = b[3] + 0x100*b[2]` from two wire bytes with no
  bound; `:3679` calls `_daveTimedRecv(di, b+4, length-4)`.
- `nodave.c:3579-3583` selects on the socket and calls
  `read(di->fd.rfd, b, len)` with that wire-derived length. With TPKT
  length `0x2000` (8192) the second read requests 8188 bytes into a
  2048-byte object: 6144 bytes past its end, all supplied by the peer.
- The locally written guard rejects `length < 4 || length > daveMaxRawLen`
  before the second read. It mirrors the bug report's suggested fix, not
  an upstream commit.

## Plant evidence (W410, 2026-11-29)

| case | observed |
|---|---|
| ASan GCC, loopback TCP, `LEN=0x2000` | `heap-buffer-overflow`, `WRITE of size 8188` at `fn-vuln.inc:27` via `_daveReadISOPacket` `:45`, 0 bytes after a 2048-byte region |
| ASan Clang, same | same `WRITE of size 8188` at `fn-vuln.inc:27` |
| ASan safe, `LEN=0x40` | clean, `RES=64` |
| ASan local-guard fixed, `LEN=0x2000` | clean, `RES=0` |
| marker, pattern `0x41` | `RES=8192 REQ=2048 ALLOC=67584 OVERFLOW_LEN=6144 FIRST_CHOSEN_OFF=2048 CHOSEN_BYTES=6144 WRONG=0 FIRST=41 EXPECT=41 MATCH=YES` |
| marker, pattern `0x51` | same with `FIRST=51 EXPECT=51 MATCH=YES` |
| marker safe, `LEN=0x40` | `RES=64`, no bytes past offset 2048 |
| marker local-guard fixed | `RES=0`, `WRONG=6144` (buffer untouched) |
| GDB at `fn-vuln.inc:46` | `LENGTH=8192 RES_BEFORE_ADD=4 READ=8188 B2048=0x41 B2049=0x42 B2050=0x43` |

`WRAP_ARENA` enlarges only the allocation made by the local driver so bytes
past the logical 2048-byte `msgIn` can be read back; the wire bytes, the
`read()` syscall and the store arithmetic are the pinned ones. No claim is
made about default heap contents of a real S7 client process.

## Feasibility and grades

- **R1** (reproducible trigger): YES — a locally generated loopback TCP
  stream with TPKT length 0x2000 deterministically reaches the verbatim
  store; length 0x40 is clean.
- **R2** (accounting/state failure): YES — the peer-supplied 16-bit length
  is used as the read count while the destination is fixed at 2048;
  the harness reports `RES=8192` against `REQ=2048`.
- **R3** (confirmed corruption): YES — ASan reports a true `WRITE` under
  GCC and Clang at the verbatim `read()` call, no RMW-read caveat.
- **R4** (demonstrated impact): **YES with conditions** — W412 drove the
  unmodified library's real `daveConnectPLC()` path against a loopback-only
  fake S7 endpoint: chosen bytes reach live `daveConnection` fields and a
  wire-chosen `_resultPointer` is dereferenced by `daveGetU16At()`/`U8At()`
  (marker `0x5aa5`/`0x5a`). Conditions: non-PIE known marker address, ASan
  recover, locally generated loopback frame. No control-flow redirect or
  command side effect.
- **R5** (remote command execution): NO — no command side effect; the
  pointer dereference is a lab marker, not code execution.

The staged next experiment ran in W412:
`sh lab/frontier/libnodave2shell/realpath/run.sh` → `REALPATH_OK 13 PASS /
0 FAIL`. Witness replay of that result is the owed next step; keep R5 NO and
`established=false`. The upstream fix status remains UNKNOWN; the local
guard is the only fixed control.

## Staging note

A dedicated inner-socket two-pane window named after the target is created
by frontier and registered; the operator owns admission, the person owns
wake units and full-flag sync. Details in
`reports/libnodave2shell-status.md`.

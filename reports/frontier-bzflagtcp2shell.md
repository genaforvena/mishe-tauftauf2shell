# Frontier brief — bzflagtcp2shell (CVE-2026-130849)

Status 2026-11-29 07:2xZ: **STAGED** by frontier W396, awaiting operator
admission, a dedicated two-pane window and witness replay. No ESTABLISHED
claim. Harness `lab/frontier/bzflagtcp2shell/`; provenance in that tree's
`PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- GHSA `GHSA-9q5f-g948-c95m`, CVE `CVE-2026-130849`, CNA VulnCheck, published
  2026-11-17; CWE-122; CVSS v4 9.3
  (`AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H`), NVD v3.1 9.8.
  <https://github.com/advisories/GHSA-9q5f-g948-c95m>
- Title: "BZFlag bzfs before 2.4.32 Heap Out-of-Bounds Write via
  `NetHandler::tcpReceive()`". Affected: bzfs before 2.4.32. Fixed: 2.4.32.
  Fix commit `8e501d685aef549090b363260979a4eb93484ea1` (2026-11-06,
  "fix TCP length overrun in NetHandler").
  <https://github.com/BZFlag-Dev/bzflag/commit/8e501d685aef549090b363260979a4eb93484ea1.patch>
- Claimed primitive: an unauthenticated TCP client sends a message body
  length of exactly 1024, which overflows the 1024-byte `tcpmsg` receive
  buffer by four bytes into the `tcplen` read offset; a chosen negative
  `tcplen` then makes a later `recv()` write chosen bytes before the buffer.

Claimed reachability is the game server's public TCP listener. No external
system was probed; only public advisory, CVE and patch pages were read.

## Source-bound mechanism (read from the pinned patch)

Vulnerable pin `v2.4.30`, `src/game/NetHandler.cxx` (extracted verbatim into
`harness/fn-vuln.inc`), with `char tcpmsg[MaxPacketLen]; int tcplen;` adjacent
in `include/NetHandler.h` and `MaxPacketLen = 1024` in `include/Protocol.h`:

```c
if (len > MaxPacketLen)                 // 1024 passes
  return ReadHuge;
e = receive(4 + (int) len);             // receive(1028), tcplen == 4
...
int size = recv(fd, tcpmsg + tcplen, (int)length - tcplen, 0);  // 1024 bytes
tcplen += size;                         // last 4 wire bytes became tcplen
```

Fix commit hunks:

```c
- if (len > MaxPacketLen)
+ if (len > MaxPacketLen - 4)      // payload cannot include the 4-byte header
...
+ if ((tcplen < 0) || ((size_t)tcplen > sizeof(tcpmsg)) || (length > sizeof(tcpmsg)))
+   return returnValue;            // no wild recv destination
```

The patch applies cleanly to the pinned vulnerable tree
(`FIX_APPLIES_CLEAN`); released `v2.4.32` contains both hunks verbatim.

## Plant evidence (W396, 07:1x–07:2xZ)

Pins SHA-256 and extraction hashes are in `PROVENANCE.md`. A real IPv4
loopback TCP connection supplies every byte consumed by the pinned `recv()`;
only the object and unused symbols are harness-supplied. Two calls to the
verbatim `tcpReceive()` drive the two-stage primitive.

| case | pin | build | observation |
|---|---|---|---|
| `len=1024`, planted offset | v2.4.30 | ASan | `heap-buffer-overflow`, `WRITE of size 20` in `recv`, frames `NetHandler::receive fn-vuln.inc:66` and `NetHandler::tcpReceive fn-vuln.inc:4` |
| `len=1024`, planted offset | v2.4.30 | plain | 20 chosen `TAUF` wire bytes at the observed offset `tcpmsg-32`; `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES` |
| `len=1024`, planted offset | v2.4.32 (fixed) | ASan + plain | rejected before copy; no write, no chosen bytes |
| `len=1020` safe | v2.4.30 + v2.4.32 | ASan | clean handshake, no ASan error |

`bash harness/run.sh` → `RUN_ALL_OK 5 PASS / 0 FAIL`, rc 0. The observed
offset is `-32`, not the planted `-16`, because `tcplen += size` runs after
the overrun and this host's first `recv()` consumed 1008 of the 1024
requested bytes; the harness reports the observed value rather than assuming
one. Both measurements are preserved.

## Feasibility assessment and grades

- R1 (reproducible trigger): observed — one crafted TCP header/body on
  127.0.0.1 reaches the pinned parser.
- R2 (state failure): observed — `tcplen` becomes attacker-chosen and
  negative in the vulnerable pin, not in the fixed pin or safe control.
- R3 (ASan-confirmed corruption): observed — heap `WRITE of size 20` through
  pinned `recv()`/`receive()`/`tcpReceive()` frames; clean on fixed pin.
- R4 **LIMITED**: chosen wire bytes land at a chosen negative offset before
  the heap object in a plain build, but the consumer is a harness-supplied
  object with only the pinned `tcpmsg`/`tcplen` adjacency preserved. No full
  `bzfs` process, no natural heap layout, no pointer-bearing victim field,
  no dereference of chosen bytes, no command or marker side effect.
- R5 **NO**.

## Cheapest next experiment to move up a rung

Provide `libcares-dev` (or a vendored c-ares) in the lab, build a real
`bzfs --disable-client --enable-asan`, connect a plain loopback TCP client
and send the same two-stage stream; then inspect the natural heap object
layout to see which field, if any, sits immediately before `tcpmsg` in the
production build. That would replace the harness-supplied adjacency with a
measured one. No exploitation or off-loopback probing is implied.

## Duplicate and negative checks

No `bzflag`, `BZFlag` or `bzfs` entry in `walls/frontier.md`'s do-not-duplicate
list; no prior `reports/frontier-*bzflag*`. Candidates screened and rejected
this wake: libcoap CVE-2026-29013 (OOB read; a widely republished "fix
commit" points at a cmake-only change, the CVE's real patch is
`b7847c4d…`), mini-snmpd CVE-2026-59961 (CWE-125 read only), plus the many
advisories already admitted or screened in the wall. X.Org XTest/GLX/XKB
candidates from the parallel screen are unprovisioned and not duplicated here.

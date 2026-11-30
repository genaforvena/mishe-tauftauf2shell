# bzflagtcp2shell — lab provenance (W396, 2026-11-29)

## Pins (SHA-256, fetched from public tag archives; no external probing)

```
29b3b97fa240b2aa681e7935afb3a8aa65831ea7e669813730acfa25810926fb  pins/v2.4.30.tar.gz
86a5ded5a039185fee76e6ad65a68554e40cfe7cad5acbd9b1635821a546a7b7  pins/v2.4.32.tar.gz
441efea0348adde9f074af5a3b224c0db9c136a53097f0685996e260d875205a  pins/fix-8e501d6.patch
```

Sources: `https://github.com/BZFlag-Dev/bzflag/archive/refs/tags/v2.4.30.tar.gz`,
`.../v2.4.32.tar.gz`, and the GitHub `.patch` endpoint for commit
`8e501d685aef549090b363260979a4eb93484ea1`. `git apply --check` of the fix
patch against the extracted vulnerable tree returns clean (`FIX_APPLIES_CLEAN`).
Tag archives have no release assets; the tag name is the pin.

## Verbatim function extraction

`harness/extract.py` slices `src/game/NetHandler.cxx` between the markers
`RxStatus NetHandler::tcpReceive()` and `void *NetHandler::getTcpBuffer()` —
no hard-coded line numbers. Output hashes:

```
1216255099eb16c348dae3b87c5dd0169335d3c05cbb048eed36ac41acf3c367  fn-vuln.inc   (v2.4.30, 2636 bytes)
60cadba9e971a6f6096da1dc54906ee2d76e10d2ef5c3c6c9c9b3bb11d923608  fn-fixed.inc  (v2.4.32, 3353 bytes)
```

`harness.cpp` supplies only the symbols the two functions reference
(`nboUnpackUShort`, `logDebugMessage`, `callNetworkDataLog`, `getErrno`, a
minimal `PlayerInfo`, `RxStatus`, `MaxPacketLen=1024` from pinned Protocol.h)
and a class whose pinned adjacency `char tcpmsg[1024]; int tcplen;` is kept.
Earlier NetHandler members unused by these functions are omitted.

## Mechanism observed

1. Client sends a 4-byte TCP header with declared `len=1024`, then 1024 body
   bytes. Vulnerable guard is `len > MaxPacketLen`, so 1024 is accepted.
2. `tcpReceive()` calls `receive(4+1024=1028)` with `tcplen=4`, so pinned
   `recv(fd, tcpmsg+4, 1024)` writes `tcpmsg[4..1027]` — four bytes into the
   adjacent `tcplen`. The last four wire bytes are chosen as little-endian
   `-1056`; after the pinned `tcplen += size` the read offset is `-32` because
   the first `recv()` consumed all 1024 requested bytes on this host
   (`-1056 + 1024 = -32`; the length was measured, not assumed).
3. A second `tcpReceive()` calls `receive(4)` with that negative `tcplen`;
   pinned `recv(fd, tcpmsg + tcplen, 4 - tcplen)` writes attacker-chosen
   wire bytes before the heap object.

ASan (`evidence/vuln-asan-write.out`): `heap-buffer-overflow`, `WRITE of size
20`, frames `#2 NetHandler::receive harness/fn-vuln.inc:66`,
`#3 NetHandler::tcpReceive harness/fn-vuln.inc:4`, `SUMMARY ... in recv`.
Plain build (`evidence/vuln-plain-write.out`): 20 chosen `TAUF` bytes at the
observed negative offset (`CHOSEN_BYTES_AT_PLANTED_OFFSET=YES OFFSET=-32`).

Fixed pin: `len=1024` rejected before any copy; both ASan and plain runs
clean, no chosen byte written. Safe control `len=1020`: clean on vulnerable
and fixed pins.

## Reproduce

`bash harness/run.sh` → `RUN_ALL_OK 5 PASS / 0 FAIL`, rc 0. Summary hashes of
the `.out` files include ASan PIDs and are not replay-stable; the pass/fail
conditions are content-based.

## Negatives preserved

- Full `bzfs` server build initially failed at `checking for ares_init in
  -lcares ... no` (log `src/configure-vuln.log`); the host had the c-ares
  runtime but no dev headers. W398 resolved that provisioning gap with a
  lab-local `libc-ares-dev` extraction under `deps/cares/`; real 2.4.30 and
  patched-fixed `bzfs --disable-client --enable-asan` builds then succeeded
  (logs `build-real-vuln/configure.log`, `build-real-fixed/configure.log`).
  See `real-server/README.md` for the exact commands and evidence.
- The first marker choice `-16` produced `tcplen=1008` because the pinned
  `tcplen += size` happens after the overrun; corrected to `-1056` (which
  yields the observed `-32` with the measured full 1024-byte read). Both
  observations are kept; the check accepts whatever negative offset is
  actually observed rather than assuming one.
- libcoap CVE-2026-29013 and mini-snmpd CVE-2026-59961 were screened first
  and rejected as out-of-bounds reads, not chosen-byte writes.

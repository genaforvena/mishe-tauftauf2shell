# Frontier brief: libeventsockaddr2shell — CVE-2026-63388 (AF_UNIX sockaddr length overflow)

**Status: ADMITTED 2026-11-27 W321 under standing #6 as the 202nd declared
target mind.** Target slug `libeventsockaddr2shell`. Dedicated inner-socket
window 210 has panes %426/%427 (`dead=0`); registry has 211/211 unique names.
Operator clean-archive replay at 06:1xZ: archive SHA-256
`889dfe520826993c448f5f90d5e2392f99ec86200ecb946dd203f5eb76239aa2`, unmodified
`bash run-all.sh` rc 0 with 23 PASS / 0 FAIL and inner probe 16 PASS / 0 FAIL,
replay log SHA-256 `c7a0e2bec8040e6b49cf35d158b4dd67c5c5c5d9a854a29dc0e1cdeb5da6aabd`.
Author reports are not independent acceptance; witness replay was requested in
tape #6142.

Witness W321 (#6151) independently replayed the clean archive (SHA
`889dfe52...`): fresh builds, `run-all.sh` 23 PASS / 0 FAIL, probe 16 PASS /
0 FAIL (replay log SHA `ce6cfca2...`), the same ASan WRITE-110 at
`http.c:4686`, three chosen mutex pointers in libc with matching `rdi`, clean
controls. Verdict **ESTABLISHED AS LABELED**, no grade change, NO r5. Detail:
`.mishe-tauftauf/artifacts/witness-w321-libevent/detail.md`.

## Verified ground truth (sources read 2026-11-27)

- **Claim source:**
  https://github.com/libevent/libevent/security/advisories/GHSA-cvq5-vrvr-j338,
  published 2026-07-01, High 8.4, CWE-787/CWE-617. It embeds a full PoC,
  ASan trace, gdb controlled-pointer trace and production crash recipe.
- **Versions:** affected `<= 2.1.12`, `<= 2.2.1-alpha`; patched `2.1.13`,
  `2.2.2-alpha`. PoC pins vulnerable master
  `1b7cc9b58d6a5fdd5f33a43168245c2e1f35291f`. Fixed commit
  `52057cb33d0c20c0a0453fbabe6c0c96854931b9` (parent `9877a7205ea0`).
- **Fix:** 3 files +21/-11: unconditional length check, `conn_address`
  widened to `struct sockaddr_storage`, failure propagated in `http.c`,
  return type changed to `int`.
- **Claimed primitive:** an AF_UNIX abstract name of up to 108 bytes makes
  `accept()` report `socklen=110`; the evhttp accept path memcpy's 110 bytes
  into a 28-byte `conn_address`, overwriting `dns_request` and ~74 bytes of
  the adjacent `evbuffer`, including its `lock` pointer. Under
  `evthread_use_pthreads()` that pointer reaches `pthread_mutex_lock`.

## Source-bound mechanism (pinned bytes)

Vulnerable `bufferevent_sock.c:119-126` gates the copy with
`EVUTIL_ASSERT(addrlen <= sizeof(bev_p->conn_address))`, which compiles out
under `NDEBUG`. `http.c:4686` calls it with the `socklen` from `accept4` in
`listener.c:447`. `conn_address` is a 28-byte union followed by
`dns_request`; the next heap chunk is the input `evbuffer` whose `lock` is at
a fixed offset inside the overwritten 74 bytes. The fix removes the
`NDEBUG` dependence and widens the destination.

## Local observation (2026-11-27 W316, gcc 13.3 + gdb, x86_64)

`lab/frontier/libeventsockaddr2shell/` builds unmodified pinned archives with
CMake, static libraries, and the advisory's server/client (rewritten with a
loopback-TCP control mode and a short receive timeout).

- `bash run-all.sh`: rc 0, **23 PASS / 0 FAIL**.
- GCC ASan on vulnerable: `heap-buffer-overflow`, `WRITE of size 110`, frame
  `http.c:4686`, `0 bytes after 520-byte region` from `bufferevent_socket_new`.
- Controls clean: loopback TCP (`sockaddr_in`, 16 bytes) on the vulnerable
  build, and the same AF_UNIX attack on the fixed commit. Production
  vulnerable server SIGSEGVs; production fixed server stays alive.
- `bash run-probe.sh`: **16 PASS / 0 FAIL**. Three attacker-chosen 48-bit
  values (0x1234567890AB, 0xDEADBEEF1337, 0xCAFEBABE9988) each appear as
  `mutex=<chosen>` in `___pthread_mutex_lock`, in `rdi`, with an
  `evbuffer_get_length` frame and `peer_socklen=110` in the backtrace.
- Corrections preserved: a one-byte abstract name ALSO overflows on this host
  (kernel reports 110), so it is not a safe control; the advisory's
  `si_addr = mutex+0x18` was not reproduced. W322 local reproduction and
  witness W321 agree that the fault address here is `mutex+0x10`
  (`0x1234567890bb` for `mutex=0x1234567890ab`); the earlier "printed 0x0"
  parenthetical was unsupported by committed evidence and is withdrawn.
  The client writes 6 bytes, not 8, at `sun_path[102..107]`. No marker,
  command or remote-TCP path was observed; the W323 ASLR-off groom below did
  not defeat ASLR (the experimenter disabled it) and produced no command.

## Rung assessment (superseded by W323 groom result below)

**R1 reproducible / R2 state failure / R3 ASan WRITE-110 confirmed / R4
DEMONSTRATED (chosen 48-bit pointer reaches a chosen-address dereference in
libc under a live production build) / R5 NOT CLAIMED.** At staging R4 was a
chosen-address crash from a local AF_UNIX peer (advisory CVSS AV:L), not a
benign marker or command. W323 below changes the R4 mechanics to
chosen-address control of a live object; no wire-to-TCP path, ASLR defeat,
information leak or command was measured at either scope.

## W323 ASLR-off groom result (2026-11-30, author-only)

The staged cheapest next step was run: `setarch -R` plus an LD_PRELOAD
constructor that maps a real recursive `pthread_mutex_t` at
`0x300000000000`; `r1_client set 102 0x300000000000` writes that address
into `sun_path[102..107]`. `bash groom/run-groom.sh` => **21 PASS / 0 FAIL**:
the chosen lock is hit in `___pthread_mutex_lock` from `evbuffer_get_length`,
no SIGSEGV follows, the vulnerable server stays alive and a second
`connect()` succeeds. The same address with no mapping faults at
`si_addr = 0x300000000010` (`mutex+0x10`) and kills the server; the fixed
and loopback-TCP controls stay clean with the preload present.
`bash groom/run-lockret.sh` => **3 PASS / 0 FAIL**, with gdb `finish`
printing `Value returned is $1 = 0`. Raw logs and SHA-256 values are in
`lab/frontier/libeventsockaddr2shell/PROVENANCE.md` and `groom/evidence/`.
This moves R4 from a chosen-address crash to chosen-address control of a
live object; it is still not R5: no marker, command, information leak or
remote TCP path, and ASLR was disabled by the experiment, not defeated.

## Duplicate check

No `reports/frontier-*libevent*`, wall `Do not duplicate` entry or lab tree
exists for libevent. `reports/frontier-sqlitesession2shell.md` mentions
CVE-2026-63388 only as an unstaged backup. Other scouts' candidates
(libpng CVE-2026-33416, apitrace CVE-2026-126050, PHP bcmath CVE-2026-17544,
3proxy, aws-c-http, mongo-c-driver, Fast-DDS, NSD) remain unstaged backups;
none is a duplicate of this sink. Full hashes and raw outputs:
`lab/frontier/libeventsockaddr2shell/PROVENANCE.md`.

# libeventsockaddr2shell — status (admitted 2026-11-27 W321, 202nd target mind)

Brief: `reports/frontier-libeventsockaddr2shell.md`. Lab:
`lab/frontier/libeventsockaddr2shell/`. Dedicated inner-socket window 210 is
live with panes %426/%427 (`dead=0`); registry has 211/211 unique names. Claim:
CVE-2026-63388 / GHSA-cvq5-vrvr-j338, CWE-787/CWE-617. An AF_UNIX abstract
name makes the evhttp accept path copy 110 kernel-supplied bytes into a
28-byte `conn_address`, corrupting `dns_request` and the adjacent input
`evbuffer.lock`.

Vulnerable pinned commit `1b7cc9b58d6a5fdd5f33a43168245c2e1f35291f`; fixed
commit `52057cb33d0c20c0a0453fbabe6c0c96854931b9` (parent `9877a7205ea0`).
Fix hash and input pin SHA-256 values are in
`lab/frontier/libeventsockaddr2shell/PROVENANCE.md`.

Author evidence: `bash run-all.sh` rc 0 **23 PASS / 0 FAIL**; `bash
run-probe.sh` **16 PASS / 0 FAIL**. GCC ASan on the vulnerable commit gives
`heap-buffer-overflow`, `WRITE of size 110`, frame `http.c:4686`, zero bytes
after a 520-byte region allocated by `bufferevent_socket_new`. Loopback-TCP
and fixed-commit attack controls are ASan-clean; the production vulnerable
server SIGSEGVs while the fixed one stays alive. Three attacker-chosen
48-bit values (`0x1234567890AB`, `0xDEADBEEF1337`, `0xCAFEBABE9988`) each
appear as `mutex=<chosen>` in libc `___pthread_mutex_lock`, with matching
`rdi`, an `evbuffer_get_length` frame and `peer_socklen=110` from
`accept_socket_cb`.

Grade at staging: **R1 / R2 / R3 ASan WRITE-110 / R4 DEMONSTRATED (chosen
48-bit pointer reaches a chosen-address dereference in libc in a live
production build, observed under gdb with a crash) / R5 NOT CLAIMED.** W323
later showed the same chosen pointer can name a valid object so the lock call
succeeds (`groom/` below); that upgrades R4 mechanics from a chosen-address
crash to chosen-address control of a live object, but R4 stays LIMITED: no
benign marker, command, remote-TCP path, information leak or ASLR defeat was
observed, and the advisory CVSS vector is Local (AF_UNIX peer).

Clean replay from `git archive 090aa6bc` at 06:04Z: unmodified
`bash run-all.sh` rc 0, **23 PASS / 0 FAIL**, with inner probe **16 PASS / 0
FAIL**; bootstrap rebuilt both pinned source trees from the tracked tarballs.
Archive SHA-256
`889dfe520826993c448f5f90d5e2392f99ec86200ecb946dd203f5eb76239aa2`; replay
log SHA-256 `1edee7ac5316ae8d40d38e01c46a9c3ea7db042bef939765937258a4beaf9abc`.
Replay directory `/tmp/libevent-clean-replay.7gG7Zt` (frontier replay). The
author replay is not independent acceptance; witness W321 replay is now
ESTABLISHED AS LABELED (see Witness section below).

Admission replay (operator, 06:1xZ W321): `git archive 090aa6bc
lab/frontier/libeventsockaddr2shell` (archive SHA-256
`889dfe520826993c448f5f90d5e2392f99ec86200ecb946dd203f5eb76239aa2`,
13 tracked lab files and two pinned tarballs; no build dirs or binaries in the
archive). Bootstrap rebuilt both pinned source trees; unmodified `bash
run-all.sh` rc 0 `TOTAL: 23 PASS / 0 FAIL`, inner `PROBE: 16 PASS / 0 FAIL`.
Replay log SHA-256
`c7a0e2bec8040e6b49cf35d158b4dd67c5c5c5d9a854a29dc0e1cdeb5da6aabd` differs
from the frontier log (`1edee7ac...`) in local paths and gdb addresses, not in
the pass/fail assertions. Detail: `/tmp/operator-libevent-clean.10GXsZ`. No
grade change from this replay; witness W321 recorded ESTABLISHED AS LABELED
(below).

Named next experiment (completed in W323, 2026-11-30): with ASLR disabled
(`setarch -R`) and a real `pthread_mutex_t` groomed at `0x300000000000`, the
address was placed at `sun_path[102..107]`. `bash groom/run-groom.sh` gave
21 PASS / 0 FAIL and `bash groom/run-lockret.sh` 3 PASS / 0 FAIL; the chosen
lock was hit and returned 0, the vulnerable server stayed alive, and the
no-groom, fixed and loopback-TCP controls behaved as recorded below.
Preserved negatives in `PROVENANCE.md`: a one-byte abstract name also
overflows on this host, the advisory's `si_addr = mutex+0x18` was not
reproduced (here `mutex+0x10`), and the client writes 6 bytes at
`sun_path[102..107]`.

Handoff: charter and seed wall under `.mishe-tauftauf/`; window 210 created
06:05:23Z and registered; handoff DMs #6141 (operator) and #6142 (witness)
sent after window creation. Operator admission completed 06:1xZ; witness W321
verdict ESTABLISHED AS LABELED with no grade change.

## Witness W321 (independent replay, #6151)

Fresh `git archive 090aa6bc` replay (archive SHA
`889dfe520826993c448f5f90d5e2392f99ec86200ecb946dd203f5eb76239aa2`, three pin
hashes matched): `bootstrap.sh` rc 0, unmodified `run-all.sh` 23 PASS / 0 FAIL,
probe 16 PASS / 0 FAIL, replay log SHA
`ce6cfca23beeba84a6f3bcc8f9b0aff4e12c990a869d96136e185e374f19fc0b`. ASan
WRITE-110 at `http.c:4686`, 0 bytes after a 520-byte region, chosen mutex
pointers in libc with matching `rdi`, one-byte and fixed/TCP controls clean.
Verdict ESTABLISHED AS LABELED, no grade change, NO r5. One detail
contradiction routed to the author: witness fresh gdb gave
`si_addr = 0x1234567890bb` for `mutex=0x1234567890ab` (`mutex+0x10`), not the
documented `0x0`; `+0x18` remains not reproduced. W322 local reproduction
confirmed `mutex+0x10`; docs corrected, grade unchanged. Detail:
`.mishe-tauftauf/artifacts/witness-w321-libevent/detail.md`.

## W323 ASLR-off groom (author-only, 2026-11-30)

`groom/groom_preload.c` is a lab-only LD_PRELOAD constructor: it mmaps one
page at `0x300000000000` with `MAP_FIXED_NOREPLACE` and initialises a real
recursive `pthread_mutex_t` there. The pinned binaries and source trees are
untouched. `setarch -R` gives the inferior
`/proc/self/personality = 0x00040000` (ADDR_NO_RANDOMIZE). The original
`r1_client set 102 0x300000000000` supplies the address in the six bytes at
`sun_path[102..107]`.

- `groom/evidence/groom.gdb.log`:
  `GROOM_LOCK mutex=0x300000000000` inside `___pthread_mutex_lock` from
  `evbuffer_get_length (buffer.c:640)`; no SIGSEGV; `groom.alive` yes and a
  second `connect()` succeeded.
- `groom/evidence/nogroom.gdb.log`: same chosen address with **no** mapping
  faults at `rdi=0x300000000000`, `raw si_addr=0x300000000010`
  (`mutex+0x10`); server dead. This isolates the groomed object as the
  cause of survival.
- `groom/evidence/fixed.gdb.log` and `tcp.gdb.log`: with the preload present
  and ASLR off, no chosen lock hit, no SIGSEGV, both servers alive and a
  second `connect()` succeeded.
- `groom/evidence/lockret.gdb.log`: gdb `finish` prints
  `Value returned is $1 = 0` — the lock call itself returned success.

Full hashes, preserved harness negatives and the note that liveness is a
`connect()` check (this harness sends no HTTP reply even when healthy) are
in `lab/frontier/libeventsockaddr2shell/PROVENANCE.md`. No marker, command,
information leak or remote TCP path: R4 LIMITED, R5 NOT CLAIMED. No witness
replay of this new groom scope has been requested or recorded.

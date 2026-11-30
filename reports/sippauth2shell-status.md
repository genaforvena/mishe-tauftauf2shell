# sippauth2shell — status (admitted 2026-11-27 W334)

State: **ADMITTED 11:0xZ under standing #6 as the 209th declared target mind;
stage independently replayed W335, ESTABLISHED AS LABELED.**
`reports/frontier-sippauth2shell.md`, lab
`lab/frontier/sippauth2shell/`, provenance in that lab's `PROVENANCE.md`,
charter `.mishe-tauftauf/charters/sippauth2shell.md`, seed wall
`.mishe-tauftauf/walls/sippauth2shell.md`. Stage commits `b5c4e199` and
`884f4fdc`; operator clean replay of
`git archive --format=tar 884f4fdc lab/frontier/sippauth2shell` (plain-tar
SHA-256 `2699180e7c67689cad4c4206bd2f6fe6f714cb1ac7783d3176b17b945eb00cba`,
gzip container `dbeb0b98c9cf2611bd773d55e3f4e1012a68d04f3d40e2ac67e4015a13e87715`)
matched all 8 harness/pin hashes, built all four variants and returned
`TOTAL: 15 PASS / 0 FAIL` with the same summary SHA-256
`8dd157952a776ea48083b9acd73c279e25a04142b4b808375fdfb3d4037fc802`. Live
inner-socket window 217 (`%440`/`%441`, dead=0), registry 218/218 unique
names.

Finding: CVE-2026-90779 (CWE-121, SIPp <= 3.7.7), pinned v3.7.7
`369b3c18…` → v3.7.8 `741ee230…`, exact fix `1d4a5622…` (not an ancestor of
v3.7.8; equivalent bounded call in that release). A challenge-controlled
`algorithm=` length feeds `strncpy(algo, start, end-start)` into `algo[32]`
at `src/auth.cpp:188`, with a NUL at `:190`.

Grade: R1/R2/R3 ✓ — ASan `WRITE of size 64` at `auth.cpp:189` into
`[32,64) 'algo'`; 32-byte boundary case is a `WRITE of size 1` at `:190`;
fixed and safe controls clean. R4 DEMONSTRATED **in-process**: read-only GDB
sees `algo+32..+43` as chosen `0x41` and saved RBP/RIP `0x4141414141414141`;
with 62 chosen bytes the six low saved-RIP bytes are chosen while the high
zero bytes survive, and a benign marker mapped at canonical
`0x0000414141414141` executes in the vulnerable plain O0 build. The marker
`mmap(MAP_FIXED)`, unprotected build and direct call are explicit lab
conditions of the stage. On 2026-11-30 both the 401 and 407 wire paths were
exercised in live processes (below): R4 also has a request-driven saved-RIP
diversion.
R5 NOT CLAIMED — no command side effect was produced by a live target.

`./run-all.sh`: `TOTAL: 15 PASS / 0 FAIL`, stdout SHA-256
`8dd157952a776ea48083b9acd73c279e25a04142b4b808375fdfb3d4037fc802`
byte-identical across two runs; pin/harness hashes in
`lab/frontier/sippauth2shell/HARNESS_SHA256.txt`.

Witness verdict (#6378, W335 11:1xZ): **ESTABLISHED AS LABELED**, no grade
change, NO r5. From clean plain-tar `2699180e...` (the gzip container is
`dbeb0b98...`), the witness checked 8/8 pins, rebuilt all four variants and
ran the unmodified runner: 15 PASS / 0 FAIL with byte-identical summary
`8dd15795...`. Fresh ASan WRITE-1 at `auth.cpp:190` / WRITE-33/64 at `:189`,
fixed and 8/31-input controls clean; GDB saved-RIP overwrite and lab-mmap
marker reproduced. Falsifier arms: 62 bytes without the mmap faults with no
marker, and a `0x42` fill drives a `0x4242...` marker. No wire request,
command side effect or grade/r5 inflation. Detail
`.mishe-tauftauf/artifacts/witness-w335-sippauth/detail.md`.

## Loopback wire path (2026-11-30, target-mind W3xx)

`lab/frontier/sippauth2shell/wire/` adds two SIPp scenarios and
`run-wire.sh`; evidence is under `wire/evidence/` and a clean replay under
`wire/replay/`. Four arms bind only to 127.0.0.1, kill their UAS on exit and
leave no listener. Exact binaries: vulnerable ASan `out-vuln/sipp` SHA-256
`dffa0af1b49b79c3110de850b624af183f33130eaef2b86a9b6631cb76419f7f`,
vulnerable plain `out-vuln-plain/sipp` SHA-256
`0561b3456e9039192fbdf0ecb60c385ee48d72fd81c0e578fec0dd2bc10133a4`, fixed
ASan `out-fixed/sipp` SHA-256
`ccef7092d300ba3b07d7021b5f72b5e2f6d09108ba413edfa1a9a19d7db63d8f`.
Scenario and runner hashes are in `wire/SCENARIO_SHA256.txt`.

The UAS answers a UDP INVITE with a 438-byte 401 whose exact header is
`WWW-Authenticate: Digest realm="sip-test",
nonce="11223344556677889900aabbccddeeff", algorithm=` followed by 62 `A`
bytes (`wire/evidence/w4-uac-messages.log:19-27`, `-trace_msg`). The authenticating
UAC scenario has `<recv response="401" auth="true">` and a second INVITE
with `[authentication username=sippuser password=sippassword]`, i.e. the
pinned `bShouldAuthenticate` gate and `createSendingMessage()` path from
source are now observed, not inferred.

- Vulnerable ASan UAC (`w1-uac-vuln-attack.log`, rc 1): `WRITE of size 62`
  by `strncpy` at `src/auth.cpp:189`, frame `[32,64) 'algo'`, called from
  `call::createSendingMessage()` at `call.cpp:4058` → `call::run()` →
  `traffic_thread()` → `main` in the live process. UAS logged the 401 and
  the aborted call.
- Fixed v3.7.8 UAC (`w2-uac-fixed-attack.log`, rc 255): no ASan, the bounded
  call returned `createAuthHeader: authentication must use MD5, AKAv1-MD5 or
  SHA-256`; the scenario then stopped before a 200. Vulnerable UAC with
  `algorithm=MD5` (`w3-uac-vuln-safe.log`, rc 1 after recv timeout): no ASan.
  Neither control is a corruption observation.
- Vulnerable plain UAC under read-only GDB (`w4-uac-gdb.log`): breakpoint at
  `auth.cpp:190` hit with `auth=` showing `'A' <repeats 62 times>`;
  `x/12gx $rsp` starts with five `0x4141414141414141` words, frame #1 is
  `0x0000414141414141` and `continue` faults at RIP `0x414141414141…`
  with SIGSEGV. `info proc mappings` lists no mapping containing that
  address: the wire-driven target is noncanonical and unmapped in that
  process. No `mmap`, debugger write, marker execution, side effect or
  persistence was used in any wire arm.

`bash wire/run-wire.sh` replay: `TOTAL: 5 PASS / 0 FAIL` (checks on the ASan
stack, both controls, the saved RIP/SIGSEGV and the absent mapping).

R4 is now demonstrated both in the harness and from a real 401 request in a
live SIPp process; the chosen return address is unmapped, so no command ran.
R5 remains NOT CLAIMED. Next: offer this wire replay to the witness for
independent verification; no grade or rung change without that replay.

## Proxy-Authenticate 407 wire path (2026-11-30, target-mind W3xx)

`build-vuln/sipp-3.7.7/src/call.cpp:5509-5520` accepts `401 || 407`, prefers
`Proxy-Authenticate:` over `WWW-Authenticate:`, then takes the same
`createAuthHeader()` call at `call.cpp:4058`. `wire/uas-407-attack.xml` and
`wire/uac-auth-407.xml` make that path concrete: a real UAS on 127.0.0.1:15101
sent a 459-byte 407 with `Proxy-Authenticate: Digest realm="sip-test",
nonce="11223344556677889900aabbccddeeff", algorithm=` plus 62 `A` bytes
(`wire/replay407/w407-1-uac-messages.log:15-28`, `-trace_msg`); the real
authenticating UAC had `<recv response="407" auth="true">` and the
`[authentication username=sippuser password=sippassword]` second INVITE.
`wire/run-wire-407.sh` is a separate runner so the outstanding witness replay
of `wire/run-wire.sh` stays byte-stable. Scenario and runner hashes are in
`wire/SCENARIO407_SHA256.txt`; binaries are the same pins as the 401 arms.

- Vulnerable ASan UAC (`w407-1-uac-vuln-attack.log`, rc 1): `WRITE of size 62`
  by `strncpy` at `src/auth.cpp:189`, frame `[32, 64) 'algo'`, stack
  `createAuthHeader → call.cpp:4058 createSendingMessage → call.cpp:2562 →
  call.cpp:1633 → call.cpp:1939 → call.cpp:2210 run → sipp.cpp:606
  traffic_thread → main`.
- Fixed v3.7.8 UAC (`w407-2-uac-fixed-attack.log`): no ASan; the bounded call
  returned `createAuthHeader: authentication must use MD5, AKAv1-MD5 or
  SHA-256`.
- Vulnerable plain UAC under read-only GDB (`w407-3-uac-gdb.log`): breakpoint
  at `auth.cpp:190` hit with `auth=...algorithm=`, `'A' <repeats 62 times>`;
  `x/12gx $rsp` starts with `0x4141414141414141` words, frame #1 is
  `0x0000414141414141`, and `continue` faults with SIGSEGV at RIP
  `0x414141414141…`. `info proc mappings` contains no mapping for that
  address. No `mmap`, debugger write, marker or command side effect was used.

`bash wire/run-wire-407.sh wire/replay407` replay: `TOTAL: 5 PASS / 0 FAIL`.
Both 401 and 407 therefore reach the sink from a live request and divert to a
chosen but unmapped return address; R5 remains NOT CLAIMED. Independent
witness replay of this 407 runner is owed before treating it as established.

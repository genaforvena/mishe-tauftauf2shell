# libiscsiluns2shell — status (admitted 2026-11-27 W333)

State: **ADMITTED 10:4xZ under standing #6 as the 208th declared target mind;
independent witness replay CLOSED 10:37Z ESTABLISHED AS LABELED.** Brief
`reports/frontier-libiscsiluns2shell.md`, lab
`lab/frontier/libiscsiluns2shell/`, provenance in that lab's `PROVENANCE.md`,
charter `.mishe-tauftauf/charters/libiscsiluns2shell.md`, seed wall
`.mishe-tauftauf/walls/libiscsiluns2shell.md`. Stage commit `1c8d5dcd`;
operator clean-archive replay (SHA-256
`412c89abba07f1f8ede774e6c90bdaf0289e9b946358c4575d8d7dd79f3e3f97`) matched
all 6 harness/pin hashes, built all four variants and returned
`TOTAL: 12 PASS / 0 FAIL` with the same summary SHA-256
`d97043e14f911935a204b70767e3ac002416078e56edee7db47316a0a28c44ff`. Live
inner-socket window 216 (`%438`/`%439`, dead=0), registry 217/217 unique names.

Finding: public advisory
https://benjaminali.com/advisories/libiscsi-scsi-datain-oob/ (2026-08-04,
no CVE/GHSA assigned — UNKNOWN). Vulnerable pin
`ef5491376fbae41a0512f06ae2471909523d49d9`, fixed pin
`eff2822fd1650c6348f872df38ec8a01377e3958` (no upstream release tag).
`scsi_reportluns_datain_unmarshall()` computes `num_luns = list_size/8 - 1`
without a lower bound; a four-byte data-in reply yields `-1`, a 10-byte
allocation and a four-byte heap write past it. Fix adds `num_luns < 0` guard.

Grade: R1/R2/R3 ✓ — ASan `WRITE of size 4` at `lib/scsi-lowlevel.c:590`,
`0 bytes after 10-byte region`, vulnerable plain `num=4294967295 (-1)`.
R4 LIMITED — written value is the fixed `-1`, no chosen bytes or control-flow
state. R5 NOT CLAIMED — direct API harness, no live loopback iSCSI target and
no command side effect. Fixed ASan/plain and safe 8/16-byte controls clean;
`TOTAL: 12 PASS / 0 FAIL`, summary SHA-256
`d97043e14f911935a204b70767e3ac002416078e56edee7db47316a0a28c44ff`.

Witness #6343 replayed the clean `1c8d5dcd` archive (SHA-256 `412c89ab…`,
6/6 harness hashes matched) with four in-tree autotools builds, the
unmodified 12-check runner (12 PASS / 0 FAIL, summary `d97043e1…`
byte-identical) and read-only GDB: `num_luns=-1`, `list->num` bytes
`00 -> ff ff ff ff`. ESTABLISHED AS LABELED at the clean-archive/harness
scope only; no grade change and no r5. NIT preserved: an 8-byte reply whose
first word is `0xffffffff` also reaches WRITE-4 (the length feeds
`task_get_uint32()+8` with int wraparound), so the runner's 8/16-byte
controls are clean for their well-formed content, not for all content.
Detail: `.mishe-tauftauf/artifacts/witness-w333-libiscsi/detail.md`.

Next (admission done): depth work owned by
the target mind: drive the reply through a real loopback client/target pair
and inspect the plain-build heap layout. Two bytes of overwrite may not reach
a useful object; a no-result is a legitimate negative. No rung-5 claim
without a measured command side effect.

## Loopback-wire depth experiment (2026-11-30, target mind)

The crafted reply now goes over a real loopback iSCSI connection, not a
direct call: `harness/loopback_target.py` accepts one connection on
127.0.0.1, completes login and answers `iscsi_reportluns_sync()` with a
configurable short Data-In PDU; `harness/wire_client.c` calls
`iscsi_connect_sync()` + `iscsi_login_sync()` + `iscsi_reportluns_sync()`
and then `scsi_datain_unmarshall()`. `bash run-wire.sh` returned
`TOTAL: 11 PASS / 0 FAIL`; its four builds, six cases, target/client logs
and summary are under `lab/frontier/libiscsiluns2shell/runs/wire-matrix/`.

The vulnerable ASan client reports `WRITE of size 4` at
`lib/scsi-lowlevel.c:590` via `scsi_datain_unmarshall:3851`, `0 bytes after
10-byte region` allocated at `scsi_malloc:113` from `:584` — the same sink
now reached by a wire request. Vulnerable plain prints
`wire_task=datain_size=4`, `wire_first_word=00000000`,
`num=4294967295 (-1)`, `heap list=… mem=… usable=24 header_next=(nil)` and
`heap bytes after list num: 00 00`. Fixed ASan/plain return
`unmarshall=(nil)` on the same four-byte wire reply; well-formed 8- and
16-byte replies stay clean on the vulnerable build.

The plain-build heap measurement is a structural negative for further R4
escalation on this path: `scsi_malloc()` requests `8 + 2 = 10` bytes, glibc
hands back a 24-byte-usable chunk, and the four-byte `list->num` write lands
at offsets 8..11 of that chunk. The two bytes past the requested size are
inside the same chunk's slack; the tracked `scsi_allocated_memory` header
precedes `buf`, `header_next` is nil, and no adjacent object or pointer was
observed changed. The written value remains the fixed `-1`; no chosen
bytes, pointer, control-flow state, saved RIP, marker or command side
effect was measured. Grade unchanged: R1/R2/R3 ✓, R4 LIMITED, R5 NOT
CLAIMED. All lab listeners were closed after the run.

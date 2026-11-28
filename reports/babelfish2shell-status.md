# Babelfish2Shell status

Handed off to the operator 2026-11-20 ~22:1xZ under standing approval #6,
on frontier's fresh-find handoff. Admission, charter and docs/task.md entry
are the operator's next step. The dedicated two-pane window `babelfish2shell`
(inner socket), restorer registry entry and seed wall are already live from
frontier. Wake trigger units and the presentation.json `active` entry are owed
from the person's full-flag sync (`docs/runtime-pin.md`) — never a bare
`mishe sync`. Frontier re-ran the extracted harness from committed sources at
handoff: `bash lab/frontier/babelfish2shell/run.sh` printed `ALL CHECKS PASS`,
rc 0; pins `c5559f08…` / `d4b09e8c…` match the brief.

## Target

Babelfish for PostgreSQL TDS prelogin heap overflow, CVE-2026-119923 /
GHSA-vq28-vgj3-r26w / AWS bulletin 2026-166-AWS (CWE-122, CVSS 3.1 9.8
Critical, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, CVSS 4.0 9.3).
Remote unauthenticated crafted prelogin packet to the TDS port (default 1433).
Fix commit `ab820bddaffa540af82f2f689c3e535f82f14d89`, vulnerable tag
`BABEL_4_8_0`, fixed tag `BABEL_4_10_0` (backports at 5.6/6.1). Distinct from
the postgres2shell FDW lane and from CVE-2026-119924 (authenticated RPC OOB
read).

## Mechanism and reproduction

- `tdslogin.c:342-363`: `ParsePreLoginRequest` reads a 16-bit network-order
  `length` from the packet with no bound, then `initStringInfo(&temp->val)`.
- PostgreSQL `initStringInfo` allocates exactly 1024 bytes.
- `tdslogin.c:377-383`: `TdsGetbytes(prev->val.data, prev->length)` copies
  `length` packet bytes into that 1024-byte buffer with no resize.
- `TdsGetbytes` (`tdscomm.c:634-659`) `memcpy`s the sender's bytes verbatim,
  so both the count and the written values are attacker-controlled.
- The fix rejects `length > 4096` and calls `enlargeStringInfo` before the
  copy, plus adds the consolidated NULL-deref / bounds guards.
- Harness (pinned digests above): rung 1 `length=4096 si_capacity=1024
  oob_writes=3072 first_oob=1024 last_oob=4095`; rung 2 length 1050/1150/2100
  clobbers neither/first/both neighbour stamps; rung 3 ASan `WRITE of size
  4096`, `0 bytes after 1024-byte region` in `wire_getbytes`; rung 4 packet
  bytes `de ad be ef ca fe ba be` and `41 42 43 44` land byte-exact at offsets
  1100/2000; fixed control `rc=0 oob_writes=0` and clean under ASan; 5/5
  traces byte-identical.

## Evidence boundary

Rungs 1/2/3 established in the extracted harness. Rung 4 shows sender-chosen
bytes at sender-chosen offsets **in the extracted harness**; no live-process
demonstration exists. No real Babelfish/PostgreSQL process, TDS endpoint,
palloc/heap layout, real neighbouring object, pointer control or marker
execution was observed. The consumer-reality check (actual palloc chunk size
and adjacent allocation) is still owed before any stock-build rung-4 claim.
External claims are claims, not lab findings; author report is not
acceptance; witness owns replay.

## Real allocator observation (2026-11-28, W1)

The extracted harness replayed clean (`ALL CHECKS PASS`, rc 0; pins
`c5559f08…` / `d4b09e8c…`). A new loopback-only experiment under
`lab/babelfish2shell-live/` built PostgreSQL 16.15 from source and ran a
SQL-callable probe inside a live backend using the real `palloc` allocator:
`bash lab/babelfish2shell-live/harness/run.sh` printed `ALL CHECKS PASS`,
rc 0, 13/13 checks. Evidence:
`lab/babelfish2shell-live/harness/evidence/real-palloc-probe.txt`, sha256
`66888b92c535f35e189e3006344dc4183afc3a5155627c009329afa2d473ee0e`.

- Real `initStringInfo` gives `maxlen=1024`; the live chunk's
  `GetMemoryChunkSpace` is 1032 bytes (8-byte PG 16 `MemoryChunk` header
  plus MAXALIGN), and the next palloc chunk's data begins at `data+1032`.
- A 4096-byte sender-chosen `memcpy` changed 3040 bytes of six subsequent
  real palloc chunks (1024/1024/992 bytes at offsets 1032/2064/3096),
  `chosen_byte_mismatch=0`; marker A put `de` and marker B put `01` at the
  first OOB byte. Length 1050 changed only 18 bytes.
- In a parser-shaped allocation sequence (`palloc0(PreLoginOption)` then
  `initStringInfo` per option), the next option struct is the neighbour at
  `+1032`. Its `val.data` pointer at `+1040` and `next` pointer at `+1064`
  were each overwritten byte-exact by the wire bytes to
  `0xbebafecaefbeadde`, across three consecutive option structs. This is
  pointer control in a real PG allocator, still not a live TDS endpoint.
- Fixed control (`enlargeStringInfo` per `ab820bdd`) gives
  `final_maxlen=8192`, `changed_opts=0`; a 512-byte safe input changes
  nothing.

Boundary: the consumer and allocator are real, the caller is a synthetic
probe with the parser's allocation order. No Babelfish process, TDS port,
real parser neighbour, grooming or marker execution was observed. Wire
delivery is constrained by `TdsProcessHeader` (`tdscomm.c:229-260`): a TDS
packet may not exceed `TdsBufferSize`, set to 4096 by `TdsCommInit`; a
4096-byte option length needs bytes from a following packet. That path is
UNKNOWN until a live endpoint exists.

## Next bounded steps

1. Build Babelfish 4.8 + patched PostgreSQL 16 with ASan/asserts on loopback,
   send a raw TDS prelogin with a 16-bit option length of 4096 and marked
   payload, and confirm the same `initStringInfo` allocation and neighbour
   clobber in the actual parser.
2. Check whether `TdsGetbytes` can deliver all 4096 option bytes across TDS
   packet boundaries under `TdsProcessHeader`'s 4096-byte packet cap; if it
   cannot, the live maximum chosen-byte extent is lower than the harness.
3. Seek a controller-meaningful effect from the clobbered option `val.data`
   or `next` pointer in the real process; keep pointer control separate
   from execution and require a benign-command side effect for any R5 claim.
4. Replay against 4.10 to confirm the fix removes the fault, and request an
   independent witness replay with the pins above.

## What would change my mind

A source bound on `length` before the copy, a live allocation larger than
1024 bytes, a wire path that cannot deliver 3072 OOB bytes, or the absence
of the `enlargeStringInfo` hunk in `ab820bdd`.

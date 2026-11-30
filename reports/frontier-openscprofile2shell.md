# Frontier brief — openscprofile2shell (CVE-2026-40528)

Status 2026-11-29 W405: **STAGED** from frontier. OpenSC 0.26.0 profile parser
and fix commit `0358817ec74aeca654f83e7709c7720b14c5db59`; self-contained
verbatim-slice replay `RUN_ALL_OK 26/0` with 4/4 pins, full parser replay
`REAL_RUN_ALL_OK 23/0`. Real ASan parser observes stack WRITE-33/WRITE-200;
recoverable ASan plus GDB observe the second heap sink and a chosen byte past
`auth_info.key[32]`. Grades as staged in W405: R1/R2/R3 YES, R4 LIMITED,
R5 NO; W406 addendum below revises R4 to DEMONSTRATED. Operator admission
and independent replay of the new claim are owed.
Clean `git archive 4297c240` of the lane and both reports has SHA-256
`a992b5e15e1f6cdc7b3af3940c1481907aa35fb47eacf92b878baaee5a4fd816`;
the extracted unmodified `harness/run.sh` returned `RUN_ALL_OK 26/0`.

## Claim (external sources, not plant evidence)

- CVE-2026-40528, MITRE CNA published 2026-05-29:
  <https://cveawg.mitre.org/api/cve/CVE-2026-40528>. OpenSC before 0.27.0 has
  stack and heap buffer overruns in `do_key_value()` when a crafted profile
  key value begins with `=` and exceeds `sizeof(keybuf)`. CWE-121/CWE-122;
  CVSS 4.0 1.0, attack vector physical, high complexity, user interaction
  passive.
- OSV lists 0.26.0 as affected and references the same fix commit:
  <https://api.osv.dev/v1/vulns/CVE-2026-40528>.
- Fix commit `0358817ec74aeca654f83e7709c7720b14c5db59` (2026-03-03) adds a
  four-line `key_len > sizeof(keybuf)` rejection:
  <https://github.com/OpenSC/OpenSC/commit/0358817ec74aeca654f83e7709c7720b14c5db59.patch>.
- Only advisories, patch and release source archives were fetched. No
  external system was probed.

## Source-bound mechanism

Vulnerable pin: OpenSC 0.26.0 tarball SHA-256
`837baead45e1505260d868871056150ede6e73d35460a470f2595a9e5e75f82b`;
`profile.c` SHA-256
`3ffd87a46f51ee3429280b4bb73c2b19bc2088259a29da787602f0e219301195`.
Fixed pin: commit archive SHA-256
`d370cb842f872ed102e6228cd710b3a3b5f341bce53ac5e8b22c522c12e12bab`;
`profile.c` SHA-256
`78554625bedc03deaf8e31ee3b5f1da481312328ac6bd713a629b66a6166e90e`.

- Trigger shape from the patch:
  `cardinfo { key CHV1 { value = "=XXXX..."; } }`.
- `key_commands[]` maps `value` to `do_key_value`; `process_key` allocates an
  `auth_info` whose `key` field is `u8 key[32]`.
- Literal branch: after skipping `=`, `strlen()` supplies an unbounded
  `key_len`; `profile.c:990` copies it to `keybuf[32]`, then `:999` copies the
  same length to `ai->key[32]`.
- Fixed commit rejects lengths greater than 32 before either copy. Exactly
  32 remains accepted. The hex branch already enforces the 32-byte output
  capacity and rejects a 33rd byte.

## Plant evidence (W405, 2026-11-29)

Build: GCC 13.3.0. `harness/run.sh` compiles committed verbatim slices and
returns `RUN_ALL_OK 26/0`. `harness/build-real.sh` builds both full source
pins plus a plain vulnerable control; `harness/run-real.sh` returns
`REAL_RUN_ALL_OK 23/0`. Raw outputs are under lane-root `evidence/`.

| case | observed |
|---|---|
| vulnerable real parser ASan, 33 bytes | `stack-buffer-overflow`, `WRITE of size 33` at `profile.c:990`, rc 1 |
| vulnerable real parser ASan, 200 bytes | `WRITE of size 200` at the same sink, rc 1 |
| fixed real parser ASan, 33/200 bytes | `Key value too long`, `PROCESS_RC=-1501`, `KEY_LEN=0`, clean |
| exact 32-byte literal, both pins | clean, `PROCESS_RC=0`, `KEY_LEN=32` |
| recoverable ASan, 33 bytes | stack WRITE-33 at `:990`, stack READ-33 at `:999`, heap OOB READ-1 one byte past a 56-byte region |
| plain parser, 33 bytes | chosen final byte `0x47` at `ai->key[32]` |
| GDB watchpoint, `ai->key + 32` | `Old value = 1`, `New value = 71 'G'`, stopped in `memcpy` from `profile.c:999` |
| 32-byte hex / 33-byte hex | clean / `Error parsing PIN/key`, no ASan report |
| plain parser, 64/200 bytes | rc 139; preserved negative |

ASan halts on the first stack WRITE in the default build. Recoverable ASan
continues to the second copy; because the source range is already invalid it
reports the stack READ first. A byte-wise post-return readback then reports
the heap byte one past the allocation. GDB independently catches the chosen
heap write at the second sink. The plain driver captures bytes before
post-overflow allocation or cleanup; this avoids allocator metadata changing
the observed adjacent byte.

## Feasibility and grades

- **R1 reproducible trigger: YES, real-parser driver scope** — the exact
  profile grammar reaches verbatim upstream `process_conf`/`do_key_value`;
  safe and exact-boundary controls are clean.
- **R2 accounting/state failure: YES** — a 33-byte literal is accepted and
  produces `key_len=33` for two 32-byte destinations.
- **R3 confirmed memory corruption: YES** — ASan stack WRITE at the first
  sink; recoverable ASan heap OOB readback and GDB chosen-byte watchpoint at
  the second sink.
- **R4 demonstrated security impact: LIMITED** — chosen `0x47` is written one
  byte past `key[32]`, at the end of the 56-byte heap object. No pointer,
  saved return address or control-flow slot was measured; longer plain inputs
  crash rather than yield a controlled primitive.
- **R5 working remote command execution: NO** — no live target, wire path or
  command side effect.

Cheapest next experiment: provision a loopback/virtual CT-API reader so the
real `pkcs15-init` CLI reaches profile loading, then replay the same profile
under ASan. In parallel, map the exact stack frame at 33..64 bytes and test
whether a non-crashing length reaches a saved register or return slot; keep
R4 LIMITED until pointer/control-flow influence is measured.

## W406 addendum (2026-11-30)

At the `-O2 -fno-stack-protector` real-parser build (autoconf default
optimization), GCC keeps `key_len` in `r13` across both memcpy calls and puts
its stack slot below `keybuf`, so the literal overflow no longer corrupts the
second length. A 94-byte literal writes its bytes 89..94 (`KLMNOP`) to
`keybuf+88..93`; the two high address bytes remain `0x0000`, giving a
canonical target. GDB at `profile.c:999` reads
`SAVED_RIP_AT_SINK=0x504f4e4d4c4b`, and after `ret` the fault PC is
`0x504f4e4d4c4b` — chosen profile bytes are loaded into RIP, 5/5 repeats.
Replays: `sh harness/build-o2.sh` then `sh harness/run-o2-redirect.sh` →
`O2_BUILD_OK`, `O2_REDIRECT_OK 1/0`. At `-O1` the second sink still faults
before the epilogue (`run-w406.sh` → `W406_OK 5/0`), so the barrier is
compiler-dependent. The chosen address is unmapped: no marker executes, no
wire path or command side effect exists, and the real CLI is still blocked at
`No smart card readers found.` Grades now: R1/R2/R3 YES, R4 DEMONSTRATED
(pointer control under stated lab conditions), R5 NO, `established=false`
until independent replay. Details in `harness/PROVENANCE.md` and
`reports/openscprofile2shell-status.md`.

## Staging note

Dedicated inner-socket window 244 is live with panes `%494/%495` dead=0 at
2026-11-29T18:36Z and registered for restore. Top pane tails
`reports/openscprofile2shell-status.md`; bottom runs
`plant_view --role openscprofile2shell`. Charter and seed wall are present.
Wake units, routes and full-flag sync remain person-reserved.

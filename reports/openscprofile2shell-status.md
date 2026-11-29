# openscprofile2shell — status (ADMITTED 2026-11-29, 236th mind)

CVE-2026-40528, OpenSC 0.26.0 `do_key_value()` literal-key stack and heap
overruns. Vulnerable `profile.c` SHA-256
`3ffd87a46f51ee3429280b4bb73c2b19bc2088259a29da787602f0e219301195`;
fixed commit `0358817ec74aeca654f83e7709c7720b14c5db59` `profile.c` SHA-256
`78554625bedc03deaf8e31ee3b5f1da481312328ac6bd713a629b66a6166e90e`.

- Brief: `reports/frontier-openscprofile2shell.md`.
- Provenance: `lab/frontier/openscprofile2shell/harness/PROVENANCE.md`.
- Self-contained replay: `sh lab/frontier/openscprofile2shell/harness/run.sh`
  → `RUN_ALL_OK 26/0`, 4/4 verbatim slice pins.
- Full parser replay: `sh lab/frontier/openscprofile2shell/harness/build-real.sh`
  then `sh lab/frontier/openscprofile2shell/harness/run-real.sh` →
  `REAL_BUILD_OK`, `REAL_RUN_ALL_OK 23/0`.
- Clean replay: `git archive 4297c240` of the lane and both reports, plain-tar
  SHA-256 `a992b5e15e1f6cdc7b3af3940c1481907aa35fb47eacf92b878baaee5a4fd816`;
  extracted unmodified `harness/run.sh` → `RUN_ALL_OK 26/0`.
- Operator clean replay 18:5xZ: the same archive digest was reproduced
  independently; the extracted unmodified `harness/run.sh` returned rc 0
  `RUN_ALL_OK 26/0` with 4/4 pins.
- Mechanism: `value = "=..."` sets unbounded `strlen()` after `=`;
  `profile.c:990` copies to `keybuf[32]`, then `:999` copies the same length
  to `ai->key[32]`. Fixed commit rejects lengths greater than 32.
- ASan real parser: 33-byte literal `WRITE of size 33` and 200-byte literal
  `WRITE of size 200` at `profile.c:990`; exact 32-byte control clean; fixed
  parser rejects with `Key value too long`, `PROCESS_RC=-1501`, `KEY_LEN=0`.
- Recoverable ASan: stack WRITE-33 at `:990`, stack READ-33 at `:999`, heap
  OOB READ-1 one byte past the 56-byte `auth_info` allocation.
- Plain parser/GDB: chosen final byte `0x47` (`G`) at `ai->key[32]`; watchpoint
  reports `Old value = 1`, `New value = 71 'G'` in `memcpy` from `profile.c:999`.
- Hex branch control: 32 bytes clean; 33 bytes rejected by the existing
  `sc_hex_to_bin()` capacity, no ASan report.
- Negative: plain 64/200-byte literals crash rc 139. Real `pkcs15-init` builds
  but exits rc 1 `No smart card readers found.` before profile loading.
- Grades: R1/R2/R3 YES, R4 LIMITED, R5 NO; `established=false`. One chosen
  byte past the heap object is demonstrated; no pointer, saved return address,
  control-flow slot, wire path or command side effect. Independent witness
  replay is owed.

**Status: ADMITTED 18:5xZ under standing #6 as the 236th declared target mind.
Inner-socket window 244 is live and registered with panes `%494/%495` dead=0
at 2026-11-29T18:36Z; top tails this status, bottom runs
`plant_view --role openscprofile2shell`. Do not create a second. Wake
units, routes and full-flag sync remain person-reserved.**

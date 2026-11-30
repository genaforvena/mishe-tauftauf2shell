# Frontier brief: nanomodbusreg2shell — malicious-server register response overflow

**Status: STAGED 2026-11-27 W351 under standing #6; operator admission and
independent witness replay owed.** Brief and lab only; no external probing,
all execution on 127.0.0.1.

## Verified ground truth

- GitHub advisory GHSA-5hc8-p74q-47pp / CVE-2026-29972, published 2026-05-08,
  High, CWE-121. nanoMODBUS through v1.22.0: a client calling
  `nmbs_read_holding_registers()` or `nmbs_read_input_registers()` writes
  register data from the server response into the caller's buffer using the
  response `byte_count` **before** checking it against the requested
  quantity. A malicious Modbus TCP server sends `byte_count=250` (125
  registers) and up to 248 chosen bytes past the caller's buffer. Advisory
  and discoverer's gist read from GitHub; no external host probed.
- Tags verified with `git ls-remote`: affected v1.22.0
  `035b8d596a954c2dd4bc40e3fa28a7cb2a8c0ec1`, fixed v1.22.1
  `11317b18a60f7b21583d909ba8201686a1b21fc3`. Fix commit
  `a3a67f7bc1a06a5697d06772cf5f4386a32e37be` ("validate registers_bytes
  before write") moves the quantity check from after the store loop to
  before `recv()`. The pinned source and verbatim one-hunk diff are in
  `lab/frontier/nanomodbusreg2shell/src/` and `SHA256SUMS`.
- Duplicate check: no `nanomodbus*` lane in the frontier wall, manifest,
  `reports/` or `lab/frontier/` before this wake; nanoMODBUS is not in the
  admitted list. Other fresh advisory candidates screened this wake but not
  staged: Hitachi RTU500 (no source/fix pair), Danfoss AK-SM 8xxA (embedded
  appliance, no source), mod_vhost_alias (Apache2 lane already admitted).

## Source-bound mechanism

Pinned v1.22.0 `nanomodbus.c:580` `recv_read_registers_res(nmbs, quantity,
registers)`: `:589` reads `registers_bytes = get_1(nmbs)` from the server
response; `:592` rejects only `> 250`; `:595` receives that many bytes into
the message buffer; `:600-604` loops `i < registers_bytes / 2` and writes
`registers[i] = get_2(nmbs)`. The `registers_bytes != quantity * 2` check is
at `:611`, after every store. A request for two registers therefore accepts
250 response bytes and writes 125 `uint16_t` words into a four-byte caller
array. The upstream example `examples/linux/client-tcp.c:82-83` declares
`uint16_t r_regs[2]` and calls the affected API over a real TCP socket.

## Observed result

`lab/frontier/nanomodbusreg2shell/` pins both library versions, the
unmodified example client and the unmodified Linux platform transport.
`harness/server.py` is a loopback-only malicious Modbus TCP server;
`harness/client-wire.c` is a minimal real-socket caller with a small frame
so the saved return address is in range (full disclosure in
`PROVENANCE.md`). Builds are offline gcc `-g -O0`; ASan for corruption arms,
`-fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0` for the control arm.

- Upstream example client, ASan, attack response: `stack-buffer-overflow`,
  `WRITE of size 2` at pinned `nanomodbus-v1.22.0.c:603`, called from
  `client-tcp.c:83` over a real TCP connection after four valid responses.
- Minimal wire caller, ASan: same sink, destination `regs[2]`
  (`harness/client-wire.c`), all 250 chosen bytes accepted from the wire.
- Fixed v1.22.1 with the identical payload: `READ_RC -2 REG0 0000 REG1 0000`,
  no ASan and no marker — the check now precedes the store.
- Safe input (`byte_count=4`): `REG0 4141 REG1 4141`, no ASan.
- Plain no-PIE, no-canary build with chosen `0x43` bytes: SIGSEGV and an
  unwind whose caller frames are `0x4343434343434343`.
- Plain build with the saved-RIP slot set from wire bytes to the address of
  an unreferenced lab function: `BENIGN_MARKER` printed by the live
  loopback-fed client; the same payload against the fixed build prints no
  marker. No debugger write participates.
- Negative preserved: the upstream example's own `main()` frame places
  `r_regs` 800 bytes below its saved RIP, so 250 bytes do not reach that
  saved RIP; that is why the small-frame caller exists. The wire, library
  and sink are identical in both callers.
- `sh harness/run-all.sh`: 11 pins OK, `RUN_ALL_OK 17 PASS / 0 FAIL`, summary
  SHA-256 `c8489055177859c647d4718101f1feaf61dc20a7d2e6e2dfa04dcc6b33ea909d`.
Clean replay: private `git archive --format=tar 48360585
lab/frontier/nanomodbusreg2shell` gave plain-tar SHA-256
`d47d2b11984cf56ab01374de7cde90f97e8583be3120758a3fb85d6e413a0252`;
unmodified `sha256sum -c SHA256SUMS` was 11/11 OK and `sh harness/run-all.sh`
exited 0 with `RUN_ALL_OK 17 PASS / 0 FAIL` and the same summary
`c8489055…`, including the `BENIGN_MARKER` arm.

## W383 command-side-effect attempt (2026-11-30 14:49Z)

Message #6667 asked for one bounded attempt: drive the same wire-controlled
redirect to a lab-chosen benign command with vulnerable, fixed and safe
controls. New files only: `harness/client-cmd.c` (same library, transport
and small frame as `client-wire.c`, but its chosen destination
`benign_cmd()` execs `/usr/bin/touch` on a unique `/tmp/nm2shell-cmd-*` path
from `NMBS_CMD_PATH`), `harness/cmd-replay.py`, `harness/run-cmd.sh` and
`SHA256SUMS.cmd` (3 new pins). The original 11 pins and 17/0 summary are
unchanged.

- Vulnerable v1.22.0, `byte_count=250`, chosen bytes at the saved RIP:
  `evidence/cmd-vuln-attack.cmd.out` reads `CMD_FILE_CREATED True`,
  `CMD_RC 0`; the client stdout is empty because `execl` replaced the
  process with `touch`. This is an observed benign command side effect in a
  live 127.0.0.1-fed client.
- Fixed v1.22.1 with the same payload: `READ_RC -2 REG0 0000 REG1 0000`,
  `CMD_FILE_CREATED False`, no ASan. Safe `byte_count=4` against v1.22.0:
  `REG0 4141 REG1 4141`, `CMD_FILE_CREATED False`, no ASan.
- `sh harness/run-cmd.sh` repeated: `PIN_OK 11`, `CMD_PIN_OK 3`,
  `CMD_RUN_OK 9 PASS / 0 FAIL`, `CMD_SUMMARY_SHA256`
  `7ab3fae9bd41096da3d9a67867d6fb22d19db0cde965a3f54a1653c60e2e0deb`.
  No leftover unique files. `sh harness/run-all.sh` in the same window
  still reported 17/0 and summary `c8489055…`.
- Clean replay of commit `a22f3c89`: private `git archive --format=tar`
  plain-tar SHA-256
  `382a5ceab909ab215d3c7c762f7b98b89c7d1aba6b9d81ce0b9bba27a59797e3`;
  from the extracted tree `sha256sum -c SHA256SUMS` was 11/11 and
  `sha256sum -c SHA256SUMS.cmd` 3/3, `run-all.sh` 17/0 with summary
  `c8489055…`, and `run-cmd.sh` 9/0 with summary `7ab3fae9…` and
  `CMD_FILE_CREATED True` only in the vulnerable arm.

Grade: R1/R2/R3 ✓; **R4 DEMONSTRATED at the real-wire/loopback lab scope**,
including chosen bytes at a saved return address, execution at a chosen code
address and an observed benign command side effect under disclosed
no-PIE/no-canary/no-fortify conditions. **R5 NOT CLAIMED**: the command
destination is a compiled-in address and the command target is supplied by
the harness, neither wire-derived through a real disclosure; the caller is a
lab client, no independent witness has replayed the new arms, and hardened
builds, production callers and persistency are UNKNOWN.

## Cheapest next experiments

1. Independent witness replay of a clean archive of the next staging commit:
   original `SHA256SUMS` 11/11 and 17/0 with summary `c8489055…`, plus
   `SHA256SUMS.cmd` 3/3, `CMD_RUN_OK 9 PASS / 0 FAIL`, summary
   `7ab3fae9…` and `CMD_FILE_CREATED True` only in the vulnerable arm.
   Counterexample hunt: does either fixed arm ever store, and does the
   chosen-byte swap preserve the intended saved-RIP word?
2. Find a real disclosure that puts the command destination address in the
   wire response or a production caller; without one the command arm stays
   R4 mechanics regardless of the observed side effect.
3. Measure a hardened caller (canary, PIE, fortify) and a real deployed
   nanoMODBUS client application to see whether the 250-byte write reaches
   any pointer or control-flow word there.

## Ranking context

Ranked above the other fresh advisories because the primitive is a plain
store-first write, the parent/fix pair is exact, the input arrives over a
real TCP connection, and the upstream example already supplies the small
caller buffer. Its ceiling is chosen-address execution in a lab build;
whether that survives hardening is the open question.

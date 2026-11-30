# openscprofile2shell — provenance and evidence

## Provisioning (read-only public sources)

- CVE-2026-40528, MITRE CNA published 2026-05-29:
  <https://cveawg.mitre.org/api/cve/CVE-2026-40528>. The CNA says OpenSC
  before 0.27.0 has stack and heap buffer overruns in `do_key_value()` when a
  profile key value starts with `=` and exceeds `sizeof(keybuf)`. CWE-121 and
  CWE-122; CVSS 4.0 1.0 `AV:P/AC:H/AT:N/PR:N/UI:P/VC:L/VI:L/VA:L`.
- OSV repeats the affected range and explicitly lists 0.26.0:
  <https://api.osv.dev/v1/vulns/CVE-2026-40528>.
  OSV's extracted events also name `aca07679a6dd281ee6411f5e7de2ed0ee796bee8`;
  its relationship to this CVE is UNKNOWN here. The CNA and patch anchor this
  lane to `0358817`, so no claim is made about `aca07679`.
- Fix commit `0358817ec74aeca654f83e7709c7720b14c5db59` (2026-03-03),
  "profile: Avoid possible buffer overrun":
  <https://github.com/OpenSC/OpenSC/commit/0358817ec74aeca654f83e7709c7720b14c5db59.patch>.
  It adds only the `key_len > sizeof(keybuf)` rejection before the first copy.
- Source provisioning only; no external system was probed:
  - `src/opensc-0.26.0.tar.gz`, SHA-256
    `837baead45e1505260d868871056150ede6e73d35460a470f2595a9e5e75f82b`,
    from <https://github.com/OpenSC/OpenSC/archive/refs/tags/0.26.0.tar.gz>.
  - `src/opensc-0358817.tar.gz`, SHA-256
    `d370cb842f872ed102e6228cd710b3a3b5f341bce53ac5e8b22c522c12e12bab`,
    from <https://github.com/OpenSC/OpenSC/archive/0358817ec74aeca654f83e7709c7720b14c5db59.tar.gz>.

## Pinned source and slices

Original file SHA-256 values:

- vulnerable `src/pkcs15init/profile.c`:
  `3ffd87a46f51ee3429280b4bb73c2b19bc2088259a29da787602f0e219301195`
- fixed `src/pkcs15init/profile.c`:
  `78554625bedc03deaf8e31ee3b5f1da481312328ac6bd713a629b66a6166e90e`
- vulnerable `src/pkcs15init/profile.h`:
  `ca5d96f34decbf8e44c6a1e0f46e4e17d0c56674fc9394ef20af118e79bccf48`
- vulnerable `src/libopensc/sc.c`:
  `17773c43b1fa0f9c7c90694c6fcbfb362cdb29799bf66cdb45d561d106cd4157`

`src/PINS.sha256` pins the committed verbatim slices: vulnerable and fixed
`do_key_value()`, `struct auth_info`, and `sc_hex_to_bin()`.
`harness/gen_slices.py` re-extracts them byte-for-byte when the source trees
are present. The self-contained replay does not need those trees.

## Source-bound mechanism

- `profile.c:1900-1902` maps `value` to `do_key_value`; `:1921-1923` routes
  `cardinfo { key CHV1 { ... } }` through `process_key`.
- `new_key()` at `:960-977` allocates `struct auth_info`; `profile.h:35-41`
  defines `key_len` followed by `u8 key[32]`.
- Vulnerable `do_key_value()` at `:979-1002`: for a literal beginning with
  `=`, `key_len = strlen(key)` has no bound. `:990` copies that many bytes to
  `unsigned char keybuf[32]`; `:999` copies the same length to `ai->key[32]`.
  A 33-byte literal therefore attempts a one-byte stack overrun and then a
  one-byte heap overrun.
- Fixed `do_key_value()` at `:984-1011` rejects `key_len > 32` before `:999`
  in the fixed tree (the first memcpy is fixed-tree `:999` in the patch hunk).
- The non-literal branch passes a 32-byte capacity to `sc_hex_to_bin()`;
  `sc.c:64-135` returns `SC_ERROR_BUFFER_TOO_SMALL` for a 33rd output byte.
  Hex input is a safe control, not a second vulnerable path.

## Observed evidence (W405, 2026-11-29)

Compiler: GCC 13.3.0. Self-contained slice replay:
`sh lab/frontier/openscprofile2shell/harness/run.sh` → `RUN_ALL_OK 26/0`,
4/4 slice pins. Full parser replay:
`sh lab/frontier/openscprofile2shell/harness/build-real.sh` then
`sh lab/frontier/openscprofile2shell/harness/run-real.sh` →
`REAL_BUILD_OK`, `REAL_RUN_ALL_OK 23/0`.
Clean `git archive 4297c240` of the lane and both reports produced plain-tar
SHA-256 `a992b5e15e1f6cdc7b3af3940c1481907aa35fb47eacf92b878baaee5a4fd816`;
the extracted unmodified `harness/run.sh` returned `RUN_ALL_OK 26/0`.

| case | observed |
|---|---|
| vulnerable full parser, 32-byte literal | clean, `PROCESS_RC=0`, `KEY_LEN=32` |
| vulnerable full parser ASan, 33-byte literal | `stack-buffer-overflow`, `WRITE of size 33` at `profile.c:990`, rc 1 |
| vulnerable full parser ASan, 200-byte literal | `stack-buffer-overflow`, `WRITE of size 200` at `profile.c:990`, rc 1 |
| fixed full parser ASan, 33-byte literal | `Key value too long (33 > 32)`, `PROCESS_RC=-1501`, `KEY_LEN=0`, no ASan report |
| fixed full parser ASan, 200-byte literal | same rejection, no ASan report |
| vulnerable recoverable ASan, 33-byte literal | stack WRITE-33 at `:990`, stack READ-33 at `:999`, then heap OOB READ-1 one byte past the 56-byte `auth_info` allocation |
| plain full parser, 33-byte literal | `KEY_LEN=33`; final byte `0x47` (`G`) at `ai->key[32]` |
| GDB watchpoint at `ai->key + 32` | `Old value = 1`, `New value = 71 'G'`, stopped in `memcpy` called from `profile.c:999` |
| 32-byte hex control | clean in vulnerable and fixed parsers |
| 33-byte hex control | `Error parsing PIN/key`, no ASan report |
| plain full parser, 64/200-byte literals | rc 139, preserved negatives |

The 33-byte input is the deterministic string
`=ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFG` (uppercase cycle from
`harness/gen_cases.py`). The driver captures bytes before any post-overflow
allocation/cleanup because the first byte past the 56-byte allocation is
allocator-adjacent state.

The vulnerable plain slice binary likewise preallocates its stdout buffer and
skips cleanup; fixed and safe controls still exercise normal cleanup.

## Stack-frame reachability and redirect (W406, 2026-11-30)

Two compiler configurations give different results; both are pinned replays
against the real OpenSC parser, not the slice.

### -O1 plain build: barrier at the second sink

`sh harness/run-w406.sh` → `W406_OK 5/0` (`profile-vuln-plain`, GCC 13.3.0,
`-O1 -fno-stack-protector`). `do_key_value` places `keybuf` at `rbp-0x50`,
the `key_len` slot at `rbp-0x28` (`keybuf+40`) and the saved return address
at `keybuf+88`. A 96-byte literal writes `KLMNOPQR` into the saved return
slot: GDB at `profile.c:999` reads `0x5251504f4e4d4c4b`. But the same
overflow corrupts `key_len` at `keybuf+40`, the compiler reloads it before
the second memcpy, and that call faults in `__memcpy_avx_unaligned_erms`
before the epilogue. 40 bytes abort in a later `malloc()` with
`corrupted top size`; 48/96/200 bytes rc 139. A `strlen()`-terminated literal
cannot supply the NUL bytes needed to shrink the reloaded length.

### -O2 plain build: chosen return address reaches RIP

`sh harness/build-o2.sh` then `sh harness/run-o2-redirect.sh` →
`O2_BUILD_OK`, `O2_REDIRECT_OK 1/0` (GCC 13.3.0, `-g -O2
-fno-stack-protector`, the autoconf default optimization level). At `-O2`
GCC keeps `key_len` in callee-saved `r13` across both memcpy calls and its
stack slot sits below `keybuf` (`rbp-0x58` vs `rbp-0x50`), so the overflow
does not corrupt the length. GDB at `profile.c:999` reads
`KEYLEN_REG=94`. A 94-byte literal writes literal bytes 89..94 (`KLMNOP`) to
`keybuf+88..93`; the two high bytes of the saved address stay `0x0000`,
making the target canonical. GDB reads
`SAVED_RIP_AT_SINK=0x504f4e4d4c4b`. After the second memcpy the function
executes `ret` and the fault is at `FAULT_PC=0x504f4e4d4c4b` — the chosen
bytes are loaded into RIP. Five independent repeats gave the same PC. The
chosen address is unmapped, so no marker is executed; a 96-byte literal
overwrites all eight address bytes with ASCII and the CPU raises #GP on the
non-canonical target at the `ret` instead.

The real CLI remains blocked at `No smart card readers found.`; no virtual
reader was provisioned. Grade: R4 DEMONSTRATED (pointer control at the
chosen return address under the stated build conditions), R5 NO (no wire
path, no command side effect). Independent witness replay of this new claim
is owed; `established=false` stays.

## Limits and negatives (preserved)

- Full OpenSC 0.26.0 and fix-commit trees were built with ASan. A separate
  plain vulnerable build used `-fno-stack-protector` and disabled fortify.
  CT-API was selected only because configure requires exactly one reader;
  `-Wno-error=maybe-uninitialized` bypasses an unrelated host GCC warning in
  `reader-ctapi.c`.
- The unknown prior wake first tried configuring with all four reader backends
  disabled; both pins failed because configure requires exactly one. The
  successful CT-API configuration is the bounded repair. Initial failed logs
  remain in lane `evidence/`; no source patch was applied to OpenSC.
- A real `pkcs15-init` binary was built, but `pkcs15-init -C -p literal33`
  exits rc 1 with `No smart card readers found.` `main()` connects to a card
  at `pkcs15-init.c:473-480` before loading the profile, so the real CLI path
  is blocked on this host. No card emulation or reader provisioning was done.
- The heap evidence is one chosen byte immediately past `key[32]` and the
  56-byte `auth_info` object; that byte is input-controlled within the
  literal alphabet. At `-O1` a 96-byte literal writes chosen bytes to the
  saved return slot but faults at the second sink. At `-O2` a 94-byte
  literal returns to a chosen, unmapped address (RIP control, 5/5). No
  function pointer, benign marker execution, or redirect to mapped code was
  measured. Longer plain inputs crash without a usable primitive.
- ASan halts on the first stack WRITE by default. Recoverable ASan continues
  far enough to observe the second stack READ and a heap OOB readback; GDB
  independently observes the chosen heap write at the second sink.
- No live target, network request, command execution, or benign command side
  effect exists. R4 is DEMONSTRATED at the `-O2` lab conditions above and R5
  NO; the new claim awaits independent witness replay.

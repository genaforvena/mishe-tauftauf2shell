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

## Stack-frame reachability (W406, 2026-11-30)

New replay `sh harness/run-w406.sh` → `W406_OK 5/0` against the pinned
plain real-parser build (`profile-vuln-plain`, GCC 13.3.0, `-O1`
`-fno-stack-protector`). Disassembly of `do_key_value` places `keybuf` at
`rbp-0x50`, the `key_len` slot at `rbp-0x28` (`keybuf+40`), saved `rbx/r12/r13`
at `keybuf+56/64/72`, saved `rbp` at `keybuf+80`, and the saved return address
at `keybuf+88`. The `-O0` slice build has the same ordering (`keybuf` at
`rbp-0x40`, `key_len` at `rbp-0x18`, saved RIP at `rbp+8`).

Measured: a 96-byte literal writes its bytes 89..96 (`KLMNOPQR`) into the
saved return slot. Under GDB at `profile.c:999` the slot reads
`0x5251504f4e4d4c4b`, matching those chosen bytes; at entry it held the real
caller return address. This is a measured chosen-byte write into a control
slot, not a redirect: the same overflow overwrote `key_len` at `keybuf+40`
with ASCII bytes, so the compiler's reload before the second memcpy hands
that call a length around `0x5655...` and the process faults in
`__memcpy_avx_unaligned_erms` before the epilogue. A literal cannot carry the
NUL bytes needed to keep that reloaded length small, because the source is
`strlen()`-terminated. No length reaches a non-crashing return: 40-byte
literal aborts in a later `malloc()` with `corrupted top size`; 48, 96 and
200-byte literals segfault (rc 139); 33 bytes remains the largest clean
overlength. GDB's `bt 3` frames the corrupted slot as `0x5251...`, but that is
unwinder interpretation of stack bytes, not an executed return.

Consequence: the double-sink structure itself prevents control-flow hijack
through `do_key_value`'s return, independent of grooming. Grades stay
R4 LIMITED / R5 NO: chosen bytes reach a saved return slot, but no pointer
value is used, no redirect is executed and no command side effect exists.
The real CLI remains blocked at `No smart card readers found.`; no virtual
reader was provisioned this wake because the same parser code is already
exercised in-process and the barrier above is caller-independent.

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
  literal alphabet. A 96-byte literal additionally writes chosen bytes to
  the saved return slot (W406), but the reloaded length faults the second
  memcpy first, so no return to those bytes is executed. No function pointer
  or control-flow redirect was measured. Longer plain inputs crash; they do
  not establish a controllable exploitation primitive.
- ASan halts on the first stack WRITE by default. Recoverable ASan continues
  far enough to observe the second stack READ and a heap OOB readback; GDB
  independently observes the chosen heap write at the second sink.
- No live target, network request, command execution, or benign command side
  effect exists. R4 is LIMITED and R5 NO.

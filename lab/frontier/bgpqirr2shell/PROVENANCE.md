# PROVENANCE — bgpqirr2shell W382 (CVE-2026-138151)

All observations were made on 2026-11-28 18:1x–18:2xZ on this
x86_64 Linux host. No external host was contacted by a probe or client: the
only network endpoint used by the harness is a 127.0.0.1 socket created by
`harness/fake_irrd.py` itself. Advisories, tarballs and patches were fetched
as read-only provisioning over HTTPS.

## Claim sources

- VulnCheck advisory (published 2026-11-28):
  https://www.vulncheck.com/advisories/bgpq4-before-1.17-heap-buffer-overflow-via-irrd-a-len-reply-handling
- Upstream fix PR: https://github.com/bgp/bgpq4/pull/141
- Fix commits: `a232916868d1422edfc7fd5e0a00edd02c80c79a`,
  `37a3adb76f18a800efa6bb02848fbfd6458512e5`
- Release: https://github.com/bgp/bgpq4/releases/tag/1.17

## Pins (`sha256sum -c PINS.sha256` passes)

| file | SHA-256 |
| --- | --- |
| `src/bgpq4-1.16.tar.gz` | `c228e44bb62141851e7213563b5800b9b7b56d183f71563d5f0fe1ecdf57709e` |
| `src/bgpq4-1.17.tar.gz` | `f420e82da10b991399203e01ea2ea3369408ac367425bf48a2e0af145b96bbf4` |
| `src/a232916.patch` | `32475c0c66eecee0e0354cb9533057cd759d529f013592c44184559ac933664f` |
| `src/37a3adb.patch` | `da6e47861606ba4e2afc4ddb0c0c6c25f6241d72f3761ee7ca389e2df6828fb2` |
| extracted `expander.c` in both 1.16 builds | `a907c630391c24e2b7fc7cfb62719cef9998916b03cd681a6c972dfa9aac26dc` |
| extracted `expander.c` in 1.17 | `a601d304967d9c0b9fa5985115704677d4affbc441c441027e4ae3a3c8a6add1` |

The fix patches are kept as provenance; the fixed control build uses the
released 1.17 tarball, which contains both commits. No source overlay was
applied to any build.

## Build

`bash harness/build.sh` (idempotent) runs, per variant:
`sh bootstrap`, then `./configure --disable-shared`, then `make -j2`.
Toolchain: `gcc 13.3.0`, `GNU gdb 15.1`, `Python 3.12.3`, `x86_64`.

- `build/bgpq4-1.16`: vulnerable 1.16,
  `CFLAGS='-O1 -g -fsanitize=address -fno-omit-frame-pointer'`.
- `build/bgpq4-1.17`: fixed 1.17, same ASan flags.
- `build/nofortify/bgpq4-1.16`: vulnerable 1.16,
  `-O0 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` (needed so the chosen
  bytes physically reach the heap before a glibc fortify abort).
- `build/fortify/bgpq4-1.16`: vulnerable 1.16, distro-default fortify;
  negative control (`*** buffer overflow detected ***` before the store).

## Replay

`bash harness/run-all.sh` → `RUN_ALL_OK 18 PASS / 0 FAIL` (exit 0), at
18:27:25Z on the live tree, and `18 PASS / 0 FAIL` at 18:26:01Z after the
harness safe-control correction. Evidence files in `evidence/`:

- `vuln-wrap-asan`: vulnerable ASan, loopback `A18446744073709551615` reply,
  `WRITE of size 234`, `0 bytes after 1-byte region`, malloc `expander.c:728`,
  write `expander.c:753`; rc 1.
- `fixed-wrap-asan`: 1.17 rejects with
  `A-code length 18446744073709551615 invalid or too large (max 268435456)`;
  no ASan; rc 1.
- `vuln-safe-asan`, `fixed-safe-asan`: `A0`/`C` reply, no ASan; rc 0.
- `gdb-tauf` / `gdb-abcd`: GDB dumps of 48 bytes at `recvbuffer` just after
  the pinned `memcpy`, showing the wire-chosen `54 41 55 46` / `41 42 43 44`
  pattern at offsets 0..47 of the 1-byte allocation.
- Per-case `.rc` files and `.server` query logs are saved alongside.

Raw ASan and GDB text contains PIDs, addresses and build IDs; checks pin
the error class, write size, region size, source lines, chosen byte pattern
and control behavior instead of raw bytes. Both GDB dumps show
`RECVPTR=0x5555555724e0` under GDB's default ASLR-disabled setting; that
address is an observation, not a required constant.

## Clean-archive replay (18:37Z)

`git archive cecd642e | sha256sum` =
`5738f464604214054ac2299a7682372f58c951f88e350ced748783682363a71d`.
Extracted to `/tmp/w382-clean`; all four variants rebuilt from the tracked
tarballs (`BUILD_ALL_OK`) and `bash harness/run-all.sh` returned
`RUN_ALL_OK 18 PASS / 0 FAIL`, exit 0, with the same fixed/safe/chosen-byte
outcomes as the live tree. Details in `REPLAY.md`. Author replay, not
witness acceptance.

## Failures preserved

1. One-shot fake server before source negotiation → unrelated
   `sx_report.c:66` stack-buffer-overflow READ from `%s` over a non-NUL
   stack VLA. Fixed by a stateful line-by-line responder. Not part of the
   CVE claim.
2. Invalid 32-byte "safe" body → NULL-callback SEGV in both builds. Fixed by
   using an empty `A0` result plus `C`. Not a vulnerable/fixed differential.
3. Distro-fortified plain build aborts inside `memcpy` before storing bytes;
   the non-fortified build is used only for the chosen-byte dump, with the
   fortified build retained as a negative control.
4. ASan chooses poisoned redzone bytes, not a live adjacent object; R4 is
   therefore limited to the plain-build GDB observation.

## Reproducibility note

The GDB command uses a relative breakpoint offset
(`break expander.c:754`, then `tbreak *($pc + 0x35)`) because the binary is
PIE. `0x35` is the distance from the pinned 1.16 breakpoint at file offset
`0xed12` to the instruction after the vulnerable `memcpy` call at `0xed47`
and is specific to this pinned non-fortified build.

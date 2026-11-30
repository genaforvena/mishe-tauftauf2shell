# Provenance — xipassiveungrab2shell (CVE-2026-93523)

## External claim sources (read-only provisioning; no external target probed)

- X.Org security advisory 2026-10-07, message 003747:
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>.
  CVE-2026-93523: `ProcXIPassiveUngrabDevice()` passes client modifiers to
  `DeletePassiveGrabFromList()` without the validation in the grab path;
  `BITCLEAR(mask, modifier)` indexes an 8-word `Mask` allocation past its end.
  Fixed in xorg-server 21.1.25 / Xwayland 24.1.14, fix commit
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/37a1847a60c6>
  (ZDI-CAN-32366).
- Fix patch read at
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/37a1847a60c6.patch>:
  adds `AllModifiersMask` and a `BadValue` loop over the client modifiers
  before `AllocGrab()` in `ProcXIPassiveUngrabDevice()`.

## Pins (local, SHA-256)

| file | SHA-256 |
|---|---|
| `src/pinned/xorg-server-21.1.24.tar.xz` | `1a4eb36ca65cc3b1b936566d677a9786e13c11cd5806e951ac55f3f5ce3984af` |
| `src/pinned/xipassivegrab-21.1.24.c` | `67f8dfb35bf192746394f546945f6e479ffeb78bd88df6f30d60778e1446e668` |
| `src/pinned/xipassivegrab-21.1.25.c` | `0fe7a04cca421d4c2f682aca2c8d237b000957afbf4992c5b557651022308e9a` |
| `src/pinned/xorg-server-21.1.24/dix/grabs.c` | `64253144ffe98a98aee403496a0b7e6d85dfcc7a0f81d0cb9e59b55b99e9d776` |

PIN_GRABS=64253144ffe98a98aee403496a0b7e6d85dfcc7a0f81d0cb9e59b55b99e9d776

Tarball from <https://www.x.org/releases/individual/xserver/>; the two
`xipassivegrab.c` files from the pinned release tags on GitLab. No other
source was fetched.

## Verbatim slices

- `fn-vuln.inc` lines 7-12 are `dix/grabs.c:66-71` (the `BITMASK`, `MASKIDX`,
  `MASKWORD`, `BITSET`, `BITCLEAR`, `GETBIT` macros) and lines 14-30 are
  `dix/grabs.c:340-357` (`DeleteDetailFromMask()`), copied without change.
  Only the surrounding `#include`s and typedefs live in `driver.c`/`marker.c`.
- `MasksPerDetailMask` is 8 from `include/inputstr.h:165` of the pinned tarball.
  `Mask` is `CARD32` (`unsigned int`, 4 bytes) on a 64-bit X server build via
  the `_XSERVER64` branch of `/usr/include/X11/X.h:78-87`. The logical mask is
  therefore `malloc(8 * 4) = 32` bytes.
- `gate-fixed.inc` carries the constants and predicate from
  `xipassivegrab-21.1.25.c:49-51` and `:356-362` verbatim; the surrounding
  request/window/client scaffolding is replaced by a scalar argument. This is
  a pinned-snippet gate, not a full request processor.
- `XIAnyModifier` is `(1U << 31)` from `/usr/include/X11/extensions/XI2.h:92`.
  Modifier bits are `ShiftMask..Mod5Mask` (0x01..0x80) from `X11/X.h`.

## Sink and index arithmetic

`DeleteDetailFromMask()` allocates 32 bytes and, when `pDetailMask == NULL`,
fills all eight words with `~0L`. `BITCLEAR(mask, detail)` expands to
`mask[detail >> 5] &= ~(1U << (detail & 31))`. A wire modifier of `0x10000`
selects index 2048, i.e. byte offset 8192 past the 32-byte heap object; the
fixed gate rejects that value before the allocation.

## Build variants and caveats

- `driver.c` is the natural glibc build. ASan reports the OOB at
  `fn-vuln.inc:27` as a **READ** because `BITCLEAR` is a read-modify-write and
  the load is instrumented first. No pure-store ASan report is claimed.
- In a natural glibc build the bytes beyond a 32-byte allocation are zero, so
  clearing one bit leaves no visible byte change. `marker.c` links with
  `--wrap=malloc` so the logical 32-byte object sits at the start of a 1 MiB
  arena pre-filled with `0xA5`; this makes the single-bit clear observable at
  any chosen offset. The sink and index arithmetic are unchanged. This is a
  layout/marker experiment, not a claim about the default heap's contents.
- The 2026-11-30 `neighbour.c` build grooms real glibc chunks before the sink
  (a freed chunk A reused as the mask, victim B adjacent or at A+8192) and
  includes the same verbatim `fn-vuln.inc`. It reaches B's chunk-size word and
  a safe-linked tcache fd under that synthetic layout. No live X server, wire
  request, arbitrary pointer, saved return address, control flow or command
  side effect was exercised. All runs are local processes.

## Replay

`sh harness/run.sh` → `RUN_ALL_OK <pass> PASS / <fail> FAIL`. Individual raw
outputs live in `harness/evidence/`. Content-based checks exclude PIDs,
addresses and paths from digests.

`sh harness/run-neighbour.sh` → `NEIGHBOUR_OK <pass> PASS / <fail> FAIL`;
per-bit outputs in `harness/evidence/neighbour-*.out`. This sweep runs the
same sink with modifiers `0x140|bit`, `0x180|bit` and `0x10000|bit` over the
pre-groomed heap; which bits are set in a safe-linked fd varies with ASLR.

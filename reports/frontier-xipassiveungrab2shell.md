# Frontier brief — xipassiveungrab2shell (CVE-2026-93523)

Status 2026-11-29 W406: **STAGED** from frontier. Pinned-function harness of
xorg-server 21.1.24 `DeleteDetailFromMask()` with the verbatim `BITCLEAR`
sink, ASan (GCC and Clang), plain layout/marker chosen-offset controls, GDB
readback and the verbatim 21.1.25 fixed gate. `sh
lab/frontier/xipassiveungrab2shell/harness/run.sh` → `RUN_ALL_OK 25 PASS /
0 FAIL`, 4/4 source pins. Grades R1/R2 YES (pinned-function scope), R3 YES
(ASan OOB at the sink, reported as a read-modify-write read), R4 LIMITED
(deterministic single-bit clear at an attacker-chosen heap offset, constrained
value), R5 NO. Operator admission and independent witness replay are owed.

## Claim (external sources, not plant evidence)

- X.Org advisory 2026-10-07, message 003747:
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>.
  CVE-2026-93523 (ZDI-CAN-32366): `ProcXIPassiveUngrabDevice()` does not
  validate client modifiers; `DeletePassiveGrabFromList()` reaches
  `DeleteDetailFromMask()` and `BITCLEAR(mask, modifier)` indexes past an
  8-word `Mask` allocation. Fixed in xorg-server 21.1.25 and Xwayland
  24.1.14. Authenticated X client, XI2 enabled by default.
- Fix `37a1847a60c6`:
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/37a1847a60c6.patch>.
  Adds `AllModifiersMask` and a `BadValue` loop over the client modifiers
  before `AllocGrab()`.
- Only the advisory, patch and pinned release sources were fetched. No
  external system was probed; no live X server was started for this lane.

## Sibling screening (why this candidate)

The same advisory's backlog candidates were ranked by whether an
attacker-controlled **store** exists and how cheaply the sink can be pinned:

| CVE | primitive in advisory/patch | disposition |
|---|---|---|
| 93515 Present notify | stale-list UAF, crash or info leak | no chosen store; defer |
| 93516 XInput passive grab | dangling `modifierDevice` UAF | no chosen store; defer |
| 93518 XKB `size_syms` truncation | undersized `calloc`, copy loop writes keysyms | viable but needs two-phase XKB SetMap setup; second choice |
| 93519 XFixes barriers | event-list overflow, mostly server-derived fields | viable but needs >100 barriers plus XTEST motion; defer |
| 93520 XKB `ChangeKeycodeRange` | `memset` of `MAP_LENGTH` bytes over a shorter allocation | zero-fill, not chosen bytes; defer |
| 93521 RandR `ChangeProviderProperty` | wrong size/offset, copies old client property bytes past heap | viable chosen bytes; more server scaffolding to pin; second choice |
| 93522 Glamor CopyArea | CPU-FBO overflow | xwayland/glamor only, not 21.1.x; out of lab reach |
| **93523 XIPassiveUngrab modifier** | `BITCLEAR` at `mask[modifier>>5]`, offset from one 32-bit wire field | **picked**: tiny verbatim sink, deterministic offset control, clean fixed gate |
| 93524 XKB `SetMap` | out-of-bounds heap **read**, bytes copied into GetMap reply | no store; R4 not claimable |
| 93536 GestureBuildSprite | stale `WindowPtr`, 4-byte read back | no store; defer |
| 88812 XKB TextDoodad | double free | not in backlog list; UAF, defer |

## Source-bound mechanism

Pinned vulnerable tag: xorg-server 21.1.24 tarball SHA-256
`1a4eb36c…ac55f3f5ce3984af`; `Xi/xipassivegrab.c` SHA-256 `67f8dfb3…e1446e668`;
`dix/grabs.c` SHA-256 `64253144…b99e9d776`. Fixed tag 21.1.25
`Xi/xipassivegrab.c` SHA-256 `0fe7a04c…b557651022308e9a`.

`ProcXIPassiveUngrabDevice()` at `xipassivegrab.c:390-395` takes each client
modifier into `tempGrab->modifiersDetail.exact` and calls
`DeletePassiveGrabFromList()`. The `UPDATE` macro at `dix/grabs.c:586-590`
calls `DeleteDetailFromMask(mask, exact)`. That function (`:340-357`)
`malloc(sizeof(Mask) * MasksPerDetailMask)` — 8 × 4 = 32 bytes — fills eight
words with `~0L` when `pDetailMask == NULL`, then at `:354` executes
`BITCLEAR(mask, detail)`. The macro at `:66-70` is
`mask[detail >> 5] &= ~(1U << (detail & 31))`. A modifier of `0x10000`
therefore writes word 2048 = byte offset 8192 past the 32-byte allocation.
The grab path validates modifiers via `CheckGrabValues()`; the ungrab path
did not. Fixed 21.1.25 inserts the predicate at `:356-362`, rejecting any
non-`XIAnyModifier` value with bits outside `AllModifiersMask` (0xff).

Verbatim slices, constants and pin hashes:
`lab/frontier/xipassiveungrab2shell/harness/PROVENANCE.md`.

## Plant evidence (W406, 2026-11-29)

| case | observed |
|---|---|
| natural ASan, modifier `0x100` (offset 32) | `AddressSanitizer: heap-buffer-overflow`, `READ of size 4` at `fn-vuln.inc:27` inside `DeleteDetailFromMask()`, `0 bytes after 32-byte region` |
| natural ASan, modifier `0x10000` (offset 8192) | same sink report, wild-pointer access range 4 bytes |
| Clang ASan, `0x100` | same heap-buffer-overflow at `fn-vuln.inc:27` |
| safe controls `0x00`, `0xff` | clean under ASan (GCC and Clang); in-bounds bit-clear at offsets 0 and 28 |
| marker layout, `0x100` | `IDX=8 OFFSET=32 CHOSEN_BYTE=0xa4 MATCH=YES` |
| marker layout, `0x10000` | `IDX=2048 OFFSET=8192 CHOSEN_BYTE=0xa4 MATCH=YES` |
| marker layout, `0x20000` | `IDX=4096 OFFSET=16384 MATCH=YES` |
| marker layout, `0x101` | bit 1 already clear in `0xa5`; observed word unchanged — confirms the primitive is a bit-clear, not a chosen byte |
| GDB at `fn-vuln.inc:27`, `0x10000` | `SINK_PRE detail=0x10000 idx=2048`, `SINK_POST word=0xa5a5a5a4 offset=8192` |
| fixed gate, `0x10000` | `RETURN=1 GATE=BADVALUE MOD=0x00010000 SINK=NO`, clean under ASan |
| fixed gate, `0xff` | `RETURN=0`, sink still runs clean |

ASan reports a **read**, not a store: `BITCLEAR` is `&=` and the instrumented
load happens first. No pure-store ASan claim is made. In a natural glibc build
the bytes beyond a 32-byte allocation are zero, so a bit-clear leaves no
visible change; the marker build wraps `malloc` so the logical object begins a
pre-filled arena and the store is observable at any chosen offset. The sink
and index arithmetic are unchanged; this is a layout experiment, not a claim
about default heap contents.

## Heap-neighbour depth experiment (2026-11-30)

`sh lab/frontier/xipassiveungrab2shell/harness/run-neighbour.sh` →
`NEIGHBOUR_OK 11 PASS / 0 FAIL`. Grooming is synthetic: the 32-byte mask
allocation reuses a freed chunk A, with the victim already placed past it;
the sink is still the verbatim 21.1.24 `fn-vuln.inc`. No live X server.

| case | observed |
|---|---|
| modifier `0x140` (mask+40, bit 0) | adjacent B's glibc `size` word `0x31 → 0x30`; A's own size stays `0x31` |
| modifier `0x144` (mask+40, bit 4) | adjacent B's `size` word `0x31 → 0x21` |
| modifier `0x184` (mask+48, bit 4) | B's safe-linked tcache fd bit cleared; decoded next pointer moved `0x…300 → 0x…310`; follow-on `malloc(32)` returned `0x…310` (inside the live C chunk) |
| modifier `0x10006` (mask+8192, bit 6) | V's fd bit cleared at A+8192; follow-on `malloc` returned the decoded pointer, in one run `V-16` (V's chunk header) |
| sweep bits 0..31 | fd change in 6/32 near and 4/32 far cases on one run; every changed case was followed by the modified pointer |
| fixed gate on `0x140`, `0x144`, `0x184`, `0x10006` | all rejected `GATE=BADVALUE ... SINK=NO` |

The safe-linked fd is `(pos >> 12) ^ next`, so a one-bit clear of the stored
word flips one bit of the decoded pointer; which bits are set depends on
ASLR, so a fixed modifier may be a no-op in a fresh process. No chosen byte,
arbitrary pointer, saved return address or control-flow redirect was measured.

## Feasibility and grades

- **R1** (reproducible trigger): YES, pinned-function scope — deterministic
  modifier drives the verbatim sink; safe and fixed controls clean.
- **R2** (accounting/state failure): YES — the request path validates
  modifiers on grab but not on ungrab; fixed code rejects the same input.
- **R3** (confirmed corruption): YES — ASan heap-buffer-overflow at the
  verbatim sink under GCC and Clang, with the RMW-read caveat above.
- **R4** (demonstrated impact): **LIMITED** — a single-bit clear at an
  attacker-chosen heap offset (32, 8192, 16384 bytes past the object) is
  observed in the marker build and under GDB. The 2026-11-30 depth experiment
  additionally reaches an adjacent chunk's glibc `size` word deterministically
  and a safe-linked tcache fd under a groomed layout, with the follow-on
  allocation taking the modified pointer. The value is still one bit, not a
  chosen byte or arbitrary pointer; no saved return address or control-flow
  redirect was measured.
- **R5** (remote command execution): NO — no live target, no wire request, no
  command side effect.

Next experiment: determine whether the synthetic tcache layout is reachable
from the real server's `DeletePassiveGrabFromList()` call path by driving the
exact `XIPassiveUngrabDevice` wire request against a loopback Xvfb built from
the pinned 21.1.24 tree with ASan, with an existing matching passive grab.
If no pointer or length field is reachable there, move to the sibling 93521
RandR prepend path for chosen bytes.

## Staging note

Dedicated inner-socket window 245 is created with two panes: top tails
`reports/xipassiveungrab2shell-status.md`, bottom runs
`plant_view --role xipassiveungrab2shell`. Charter and seed wall are present
under the site home. Wake units, routes and full-flag sync remain
person-reserved.

## Backlog

The remaining advisory siblings are listed in the screening table. 93518 and
93521 are the next viable chosen-write candidates; 93522 needs a glamor/
xwayland lab, and 93515/93516/93524/93536 are UAF or read-only with no
demonstrable chosen store. XTest CVE-2026-109093 was previously rejected on
evidence ceiling; libX11 XKB CVE-2026-88806 is already `libx11xkb2shell`.

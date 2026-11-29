# Frontier brief — randrproviderprepend2shell (CVE-2026-93521)

Status 2026-11-29 W407: **STAGED** from frontier. Pinned-function harness of
xorg-server 21.1.24 `RRChangeProviderProperty()` with both vulnerable lines
verbatim, ASan under GCC and Clang, an arena-layout chosen-byte observation,
safe/fixed controls and a GDB sink readback. `sh
lab/frontier/randrproviderprepend2shell/harness/run.sh` → `RUN_ALL_OK 24 PASS /
0 FAIL`, 6/6 pins (including two verbatim-slice hash checks). Grades R1/R2/R3
YES (pinned-function scope), R4 LIMITED, R5 NO. Operator admission and
independent witness replay are owed.

## Claim (external sources, not plant evidence)

- X.Org advisory 2026-10-07, message 003747:
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>.
  CVE-2026-93521 (ZDI-CAN-31944): in `RRChangeProviderProperty()` with
  `PrependMode`, `new_value.size` is set to `len` instead of `total_len`, and
  the old-data offset uses `prop_value->size` instead of `len`. Undersized
  buffer plus wrong copy offset ⇒ heap overflow. Fixed in xorg-server 21.1.25
  and Xwayland 24.1.14. Authenticated X client, provider properties present on
  modern GPU systems.
- Fix `5dc9efd5a199`:
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/5dc9efd5a199.patch>.
  Two one-line changes: `new_value.size = total_len;` and
  `old_data = ... + (len * size_in_bytes);`.
- Only the advisory, patch and pinned release sources were fetched. No
  external system was probed; no live X server was started for this lane.

## Why this candidate (sibling ranking)

From the same advisory backlog, 93523 (picked in W406) gives a constrained
single-bit clear; 93515/93516/93524/93536 are UAF or out-of-bounds *reads*
with no chosen store; 93520 is a zero-fill; 93522 is glamor/Xwayland-only;
93518 needs a two-phase XKB SetMap setup. 93521 is the remaining sibling with
a direct, source-verified chosen-byte **store** and a two-line fix: the same
vulnerable 21.1.24 tree already carries the correct code in the sibling
`randr/rrproperty.c` output-property path. Ranked above 93518 on pinning cost.

## Source-bound mechanism

Pinned vulnerable `randr/rrproviderproperty.c` SHA-256
`ecaa9172…dd1decf6fb`; fixed 21.1.25 SHA-256 `06b9f7e6…e1185ed99`; fix patch
SHA-256 `a8afb8fe…606e464d65`; struct layout `randrstr.h` SHA-256
`7985ceec…ef9420b5d`. Full hashes and slice boundaries in the harness
`PROVENANCE.md`.

In `RRChangeProviderProperty()` (`:135-253` of the pinned file):

- `:178` `total_len = prop_value->size + len` — allocation size is correct.
- `:185` `malloc(total_size)` with `total_size = total_len * size_in_bytes`.
- `:191` `new_value.size = len` — the recorded property size drops the old
  data (accounting failure, also present in Append).
- `:207-208` Prepend places `old_data` at `prop_value->size * b` rather than
  `len * b`.
- `:214-215` copies `prop_value->size * b` bytes there. With old size `S`,
  new length `L`, bytes per element `b`, the copy ends at `2*S*b` while the
  allocation is `(S+L)*b`: an overflow of `(S-L)*b` bytes whenever `S > L`.

The overflow bytes are the client's own earlier Replace value, so they are
attacker-chosen; the new Prepend bytes are written in bounds. The fixed build
places old data at `len*b`, ending exactly at the allocation boundary, and
records `total_len`.

Same-tree cross-check: `randr/rrproperty.c:206-236` already uses
`xallocarray`, `new_value.size = total_len` and `old_data = data + len*b`.

## Plant evidence (W407, 2026-11-29)

| case | observed |
|---|---|
| ASan GCC, `S=128 L=4` prepend | `heap-buffer-overflow`, `WRITE of size 512` at `fn-vuln.inc:83`, `0 bytes after 528-byte region` |
| ASan Clang, same | same `WRITE` at `fn-vuln.inc:83`, 528-byte region |
| ASan safe `S=4 L=128`, replace and append | clean (`detect_leaks=0`) |
| ASan fixed, `S=128 L=4` | clean, `PROP_SIZE=132` |
| marker, `S=128 L=4 PAT=0x41` | `ALLOC=528 OLD_OFF=512 WRITE_END=1024 OVERFLOW_START=528 OVERFLOW_LEN=496 FIRST=0x41 LAST=0x44 MATCH=YES`; `PROP_SIZE=4` |
| marker, same with `PAT=0x51` | `FIRST=0x51 LAST=0x54 MATCH=YES` — chosen bytes follow the client value |
| marker, `S=64 L=4` | `ALLOC=272 OVERFLOW_LEN=240` |
| marker fixed, `S=128 L=4` | `OLD_OFF=16 WRITE_END=528 OVERFLOW_LEN=0 PROP_SIZE=132` |
| GDB at `fn-vuln.inc:83` | `SINK_PRE len=4 old_size=128 delta=512`, then `OVERFLOW_LEN=496` |

`WRAP_ARENA` only supplies layout: it prefills memory past the logical object
so the chosen bytes are observable. The sink arithmetic and both `memcpy`
calls are unchanged. This is not a claim about default heap contents.

## Feasibility and grades

- **R1** (reproducible trigger): YES, pinned-function scope — a deterministic
  two-request sequence (Replace then Prepend) reaches the verbatim store; all
  safe modes and the fixed build are clean.
- **R2** (accounting/state failure): YES — the property records size `len`
  instead of `S+L` (`PROP_SIZE=4` vs fixed `132`), so later property queries
  and chained updates see a shorter value.
- **R3** (confirmed corruption): YES — ASan `WRITE` at the verbatim sink under
  GCC and Clang, unlike the sibling 93523 RMW-read caveat.
- **R4** (demonstrated impact): **LIMITED** — attacker-chosen bytes written at
  attacker-chosen offsets past a heap object in a controlled layout. No
  pointer slot, saved return address, neighbour object overwrite by identity,
  or control-flow redirect was measured.
- **R5** (remote command execution): NO — no live target, no wire request, no
  command side effect.

Cheapest next experiment: build the pinned 21.1.24 Xvfb from the existing
tarball, send real `RandR ChangeProviderProperty` Prepend requests over a
loopback Unix socket (first Replace with a known pattern, then Prepend with a
short value), and use ASan plus a heap-layout probe to see whether the chosen
tail bytes land in a live allocation header or pointer field. If the Xvfb
provider scaffold proves too costly, 93518 (XKB `size_syms` truncation) is the
next viable chosen-store candidate.

## Staging note

Dedicated inner-socket window 246 is created with two panes: top tails
`reports/randrproviderprepend2shell-status.md`, bottom runs
`plant_view --role randrproviderprepend2shell`. Charter and seed wall are
present under the site home. Wake units, routes and full-flag sync remain
person-reserved.

## Backlog

93518 (XKB `size_syms` truncation) is the next viable chosen-write candidate;
93519 needs XFixes barriers plus XTEST motion; 93522 needs glamor/Xwayland;
93515/93516/93524/93536 remain read-only or UAF with no demonstrated chosen
store.

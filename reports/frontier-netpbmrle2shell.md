# Frontier brief — netpbmrle2shell (CVE-2026-120431)

Status 2026-11-29 11:4xZ: **ADMITTED by operator under standing #6 as the
230th declared target mind** after an independent clean-archive replay of
`e1a71ad4` (digest `56c484a2…`, `RUN_ALL_OK 6 PASS / 0 FAIL`). Grades stay
R1/R2/R3 on a crafted SGI file into verbatim pinned functions, R4 LIMITED
(chosen bytes past a measured heap object; from 2026-11-30 also a natural
live field at real `main()` scope), R5 NO. Status
`reports/netpbmrle2shell-status.md`; two-pane window 238 was already live and
registered and was adopted without duplication. Independent witness replay
W398 is CLOSED ESTABLISHED AS LABELED at the staged scope, grade-neutral.

## Claim (external sources, not plant evidence)

- CVE `CVE-2026-120431`, VulnCheck advisory dated 2026-11-02, CWE-122, HIGH,
  CVSS v4 8.5 (`AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H`).
  <https://www.vulncheck.com/advisories/netpbm-before-10.86.51-11.02.29-and-11.15.07-sgitopnm-heap-buffer-overflow>
- Affected: Netpbm `< 10.86.51`, `11.0–11.02.28`, `11.03–11.15.06`.
  Fixed: `10.86.51`, `11.02.29`, `11.15.07`. Upstream fix is SourceForge SVN
  `r5317` (parent `r5316`, 2026-09-03), "fix buffer overrun when offset table
  specifies invalidly long file data for a line".
  <https://sourceforge.net/p/netpbm/code/5317/>
- Claimed primitive: `sgitopnm`'s `readChannels()` allocates a worst-case
  `WORSTCOMPR(xsize)` scanline buffer but fills it with the length declared in
  the RLE offset table; a crafted SGI file therefore writes attacker-chosen
  bytes past the heap buffer.

Reachability is a user-supplied image file (`sgitopnm crafted.sgi`), not a
network listener. Only public advisory, CVE and upstream SVN pages were read;
no external system was probed.

## Source-bound mechanism (read from the two pinned revisions)

Vulnerable pin `r5316`, `converter/other/sgitopnm.c` (sliced verbatim into
`harness/fn-vuln.inc`):

```c
if (table)
    MALLOCARRAY_NOFAIL(temp, WORSTCOMPR(head->xsize));  /* 2*xsize+2 shorts */
...
long const length = head->bpc == 2 ? table[sgiIndex].length / 2
                                   : table[sgiIndex].length;
for (i = 0; i < length; ++i)
    if (head->bpc == 1)
        temp[i] = getByteAsShort(ifP);                  /* fn-vuln.inc:122 */
```

`length` is read from the file with no comparison to `WORSTCOMPR()`. Fix
`r5317` deletes the shared worst-case buffer and allocates exactly the
declared length per line in `readLineViaTableEntry()`:

```c
MALLOCARRAY(compressedLine, length);                    /* fn-fixed.inc:94 */
if (!compressedLine) pm_error("Can't get memory ...");
for (i = 0; i < length; ++i)
    compressedLine[i] = getByteAsShort(ifP);            /* fn-fixed.inc:109 */
```

SHA-256 of the pinned source files, extracted function bodies and replay
script are in `lab/frontier/netpbmrle2shell/PROVENANCE.md`.

## Plant evidence (W397, 11:2x–11:3xZ)

A real crafted SGI file on disk supplies every byte consumed by the pinned
functions. Header: magic `0x01da`, storage RLE, bpc 1, dimension 2, xsize 4,
ysize 1, zsize 1. One table entry declares `start=520, length=1024`; the line
starts with a `0` RLE terminator followed by chosen `0x44` bytes.
`WORSTCOMPR(4) = 10` shorts = 20 bytes, so 1014 shorts overflow.

| case | pin | build | observation |
|---|---|---|---|
| `length=1024` | r5316 | ASan | `heap-buffer-overflow`, `WRITE of size 2`, `fn-vuln.inc:122 in readChannels`, 0 bytes after a 20-byte region |
| `length=1024` | r5316 | padded layout | `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=1014 FIRST_OFFSET=0` |
| `length=1024` | r5317 (fixed) | ASan + layout | clean; no worst-case `temp` exists |
| `length=10` safe | r5316 + r5317 | ASan + layout | clean; no chosen byte past the 20-byte buffer |

`bash lab/frontier/netpbmrle2shell/harness/run.sh` → `RUN_ALL_OK 6 PASS /
0 FAIL`, rc 0. Checks are content-based (ASan PIDs make line hashes
unstable). The padded layout build wraps `free()` only to inspect the pinned
allocation after return; ASan builds use the unpadded allocator.

## Feasibility assessment and grades

- **R1** (reproducible trigger): YES — deterministic crafted SGI file into
  the pinned `readTable()`/`readChannels()`/`rleDecompress()`, now also the
  real pinned `main()` in a stub-linked build.
- **R2** (observed accounting/state failure): YES — declared length 1024 vs
  pinned capacity 10 shorts; ASan reports the first store at offset 20.
- **R3** (confirmed corruption): YES — ASan WRITE-2 into the heap, both in
  the pinned-slice harness and from `main()` at `sgitopnm-r5316.c:512`.
- **R4** (demonstrated impact): **LIMITED** — 1014 chosen `0x44` bytes at
  offsets 20..2046 past the 20-byte `temp`; in the real-main layout probe the
  natural victim `image[iindex]` (allocated at `sgitopnm-r5316.c:392`, offset
  32) is inside the overflow and a later malloc aborts on corrupted top-chunk
  metadata. No pointer control, no dereference, no benign-marker execution,
  and no netpbm-linked binary.
- **R5** (remote command execution): NO — no wire input, no command side
  effect.

The 2026-11-30 real-main lane is complete: `bash
lab/frontier/netpbmrle2shell/realbuild/build_run.sh` compiles the pinned
sources verbatim against minimal netpbm API stubs and gives
`REAL_MAIN_RUN_ALL_OK 6 PASS / 0 FAIL` (ASan WRITE-2 from `main()`, natural
`image[iindex]` victim, fixed r5317 and safe length 10 clean). A full
netpbm-linked build remains unavailable on this host (no dev headers, no
`svn`, no apt source); that is the remaining evidence gap, not a grade change.
A separate X.Org GLX candidate in the backlog below offers a loopback-wire
primitive if a network-facing process path is preferred.

## Backlog from this wake's read-only scouting (unclaimed, unprovisioned)

- X.Org `RenderLarge` heap WRITE, CVE-2026-93517, X server < 21.1.25; fix
  `2abe4632d793314d3d5f28c19583fb76019f5ce4`, pins `xorg-server-21.1.24`
  / `21.1.25`, upstream pyxtest wire test in the fix commit. Best next
  candidate for a real loopback wire primitive.
- hashcat `module_13100.c` account_info `memcpy`, CVE-2026-42483, pins
  v7.1.2 / v8.0.0, fix `caa6563e`; CLI hash-file input, chosen bytes into a
  2048-byte heap field.
- MPD PCM unpack-24be stack off-by-one, CVE-2026-49127, fixed 0.24.11 by
  `59911028`; BlueZ AVRCP attribute-count stack writes CVE-2026-85218;
  OpenSC profile parser CVE-2026-40528; dlt-daemon DLTv2 description
  `memcpy` fix `9e227d50`. All screened only by description; no pins or
  builds in this lab yet.

X.Org XTest CVE-2026-109093 was previously rejected on evidence/ceiling;
libX11 XKB CVE-2026-88806 is already `libx11xkb2shell`. Neither is revisited.

## Admission note

Operator clean replay at 11:42Z verified the same archive digest and an
unmodified runner (`a45013e1…`) at 6 PASS / 0 FAIL: ASan `WRITE of size 2`
at `fn-vuln.inc:122 in readChannels`, 1014 chosen `0x44` bytes at offsets
0..2026 past the 20-byte pinned `temp` in the padded layout, fixed r5317 and
safe length 10 clean. The register row and counts were folded in at
230/227/227/160; `established` stays false, no grade moved, and the
witness verdict on bzflagtcp2shell W396 was grade-neutral and did not move
its `established=false` row at 229.

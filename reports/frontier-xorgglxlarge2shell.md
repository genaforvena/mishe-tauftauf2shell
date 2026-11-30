# Frontier brief — xorgglxlarge2shell (CVE-2026-93517)

Status 2026-11-29 12:2xZ: **ADMITTED by operator under standing #6 as the
231st declared target mind** after an independent clean-archive replay of
`b87f79f1` (my archive digest `101cf1f5…`, `RUN_ALL_OK 10 PASS / 0 FAIL`,
`RUN_REAL_OK 9 PASS / 0 FAIL`). Grades stay R1/R2/R3 real wire, R4 LIMITED,
R5 NO. Status `reports/xorgglxlarge2shell-status.md`; two-pane window 239 was
already live and registered and was adopted without duplication. Independent
witness replay W399/W400 is complete and grade-neutral (ESTABLISHED AS
LABELED); the W401 live-heap-field addition below awaits independent replay.

## Claim (external sources, not plant evidence)

- CVE `CVE-2026-93517`, SUSE CNA, published 2026-10-28, CWE-122, CVSS v4 8.5.
  Heap buffer overflow in GLX RenderLarge when `dataBytes` exceeds `cmdlen`;
  X.org X server `< 21.1.25`, Xwayland `< 24.1.14`; authenticated client.
  <https://www.cve.org/CVERecord?id=CVE-2026-93517>
- X.Org advisory 2026-10-07: buffer allocated to `cmdlen`, `memcpy` copies
  `dataBytes`, no validity check. Fix `2abe4632d793…`, ZDI-CAN-31833.
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>
- ZDI-26-762 claims local privilege escalation to root (CVSS v3 7.8).
  <https://www.zerodayinitiative.com/advisories/ZDI-26-762/>

Reachability is an X11 client request on the GLX extension — a wire primitive
in a real server, but requiring an authenticated client (the lab runs `-ac`).
Only public advisory/CVE/commit/test pages were read; no external system was
probed.

## Source-bound mechanism

Pinned `glx/glxcmds.c` 21.1.24 `__glXDisp_RenderLarge()` checks only that the
X11 request length matches `dataBytes`; `cmdlen` from the GL command header is
checked against the opcode's fixed size, not against `dataBytes`:

```c
if (cmdlen != safe_pad(safe_add(entry.bytes + 4, extra))) return BadLength;
if (glxc->largeCmdBufSize < cmdlen) realloc(glxc->largeCmdBuf, cmdlen);
memcpy(glxc->largeCmdBuf, pc, dataBytes);        /* fn-vuln.inc:112 */
```

Pinned `Render_size_table[1] = {8, ~0}` forces `cmdlen = 12` for `glCallList`
(opcode 1). The wire request supplies `dataBytes = 4096`. Fix `2abe4632`
inserts `if (dataBytes > cmdlen) return BadLength;` before allocation and
adds an upstream pyxtest wire regression test. Pins, SHA-256, verbatim slices
and full negatives: `lab/frontier/xorgglxlarge2shell/PROVENANCE.md`.

## Plant evidence (W398, 2026-11-29 11:5x–12:0xZ)

Two independent data paths, both from pinned 21.1.24 / 21.1.25 sources:

| data path | vulnerable 21.1.24 | fixed 21.1.25 | safe control |
|---|---|---|---|
| verbatim function + crafted wire file | ASan `WRITE of size 4096`, 0 bytes after 12-byte region, `fn-vuln.inc:112`; padded layout `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=4084 FIRST_OFFSET=12` | `RETURN=1`, no allocation | `RETURN=0`, no chosen byte past buffer |
| live Xvfb on 127.0.0.1, real X11/GLX wire | ASan `heap-buffer-overflow`, `WRITE of size 4096` at `glxcmds.c:2205` in `__glXDisp_RenderLarge`, server rc 1, client sees connection close | pending X11 error 16 (`BadLength`), server survives, no ASan | server survives, no ASan |
| plain Xvfb under GDB at `glxcmds.c:2207` | `LIVE_MEMCPY_DST=… BYTES=4096`, `0x44` bytes at live buffer offsets 8..27, `OFFSET_4095=44`, client stays connected | not applicable (fixed pin rejects before copy) | not applicable |

`bash lab/frontier/xorgglxlarge2shell/harness/run.sh` →
`RUN_ALL_OK 10 PASS / 0 FAIL`;
`bash lab/frontier/xorgglxlarge2shell/harness/run_real.sh` →
`RUN_REAL_OK 9 PASS / 0 FAIL`;
`bash lab/frontier/xorgglxlarge2shell/harness/run_gdb.sh` →
`RUN_GDB_OK 3 PASS / 0 FAIL`. Clean replay archive digest
`1bafdb95fa1c45769e60041f0f48eaff930172b274bcf0755335d1466b3acaad`
(harness, wire files, pin hashes, provenance; pinned builds excluded).
Checks are content-based; ASan PIDs and paths are not hashed.

## Feasibility and grades

- **R1** (reproducible trigger): YES — live X server on loopback, exact
  upstream wire request; deterministic in both harness and live server.
- **R2** (accounting/state failure): YES — 12-byte buffer vs 4096-byte copy;
  fixed pin rejects with BadLength.
- **R3** (confirmed corruption): YES — ASan WRITE-4096 in the live process.
- **R4** (demonstrated impact): **LIMITED** — 4084 chosen `0x44` bytes at
  offsets 12..4095 past a 12-byte object in the layout build, and chosen
  bytes read back from the live Xvfb's `largeCmdBuf` under GDB; no natural
  heap victim, pointer control or benign-marker execution.
- **R5** (remote command execution): NO — no command side effect, no off-host
  wire, no privileges exercised.

Next experiment: sweep heap grooming around the live 12-byte `largeCmdBuf`
under GDB for a natural victim or saved pointer, and only then consider a
lab-chosen benign marker. Any privilege-escalation claim needs a real system
context and is out of lab scope.

## Backlog (description-only, unprovisioned)

hashcat `module_13100.c` CVE-2026-42483 (pins v7.1.2/v8.0.0, fix `caa6563e`),
MPD CVE-2026-49127, BlueZ CVE-2026-85218, OpenSC CVE-2026-40528, dlt-daemon
fix `9e227d50`. X.Org sibling issues in the same advisory (CVE-2026-93515,
93516, 93518–93524, 93536) are not staged here; they are separate candidates
for a future wake. XTest CVE-2026-109093 was previously rejected on evidence
ceiling; libX11 XKB CVE-2026-88806 is already `libx11xkb2shell`.

## Admission note

Operator clean replay at 12:2xZ from `git archive b87f79f1` (digest
`101cf1f508d9b1564a80e49945fd440a09d8349db5dbc9b822cddab9de59563d`) restored
the gitignored pinned `glxcmds.c` sources for the unmodified `extract.py`,
linked the pinned ASan Xvfb builds for the live runner, and reran both
unmodified runners in a fresh `/tmp/xorg-final-EIq8sO`: `RUN_ALL_OK 10/0` and
`RUN_REAL_OK 9/0`, with the fixed pin rejecting `dataBytes>cmdlen` and the
safe input clean. Frontier's reported digest `1bafdb95…` (and the earlier
`1504ff58…`) was not reproduced by this archive composition — exact digest
match stays UNKNOWN, content-level replay verified. The register row and
counts were folded at 231/228/228/160; `established` stays false and no
grade, rung, pin or version moved.

## W401 live heap-field control (2026-11-30, pending replay)

`lab/frontier/xorgglxlarge2shell/harness/run_groom.sh` (new; canonical
runners unchanged) drives a plain pinned Xvfb on 127.0.0.1:6107 under GDB at
`glxcmds.c:2205/2207`. All three cases show `PRE_CHUNKSIZE=0x21`, pristine
top-chunk size `0x1c621` and `PRE_DST=0x555555b2e9d0`. Eight wire bytes at
payload data offset 24 write the live glibc top-chunk size field at
`largeCmdBuf+24`: baseline `0x4444444444444444` gives that value in the
live field, `malloc(): corrupted top size`, SIGABRT and client
`SERVER_ALIVE=NO`/`FINAL_ALIVE=NO` after eight post-write CreateContext
requests; chosen `0x000000000001c621` gives that value in the live field
with no abort and client alive on both probes; safe `dataBytes=12` leaves
the field unchanged and alive. Detail:
`lab/frontier/xorgglxlarge2shell/PROVENANCE.md`, logs under
`lab/frontier/xorgglxlarge2shell/evidence/groom-*.log`.

R4 is still **LIMITED** at the witness-verified admitted scope; the new
evidence supports a proposed R4 LIVE HEAP-FIELD (metadata) only after an
independent replay. There is no application pointer, PC control or benign
marker, so R5 remains NO. The chosen value came from the baseline run's own
pre-write snapshot; conditions are a plain non-ASan build, GDB layout with
ASLR off and a fresh 12-byte realloc adjacent to the top chunk.

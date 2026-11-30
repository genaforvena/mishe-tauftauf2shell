# pfcpuserid2shell — status (ADMITTED 2026-11-29 W413)

## Plate

Frontier staged CVE-2026-138051 from the 2026-11-28 advisory batch:
OpenAirInterface `oai-cn5g-upf` through 2.2.2, PFCP N4 User ID IE (type 141).
The pinned `pfcp_user_id_ie::load_from()` reads a wire `uint8_t` length and
uses it directly as the size of `istream::read()` into `uint8_t imsi.u1.b[8]`
(`3gpp_29.244.hpp:8608-8609`; destination at `3gpp_29.274.h:393-394`).
A length of 255 writes 247 bytes past the array into the following heap-object
members. Brief: `reports/frontier-pfcpuserid2shell.md`; pins, URLs and
commands: `lab/frontier/pfcpuserid2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/pfcpuserid2shell/harness/run.sh` → `RUN_ALL_OK 35 PASS /
0 FAIL` (rc 0).

- GCC and Clang ASan: `heap-buffer-overflow`, `WRITE of size 255` at the
  byte-exact pinned sink `3gpp_29.244.hpp:8609`, `0 bytes after 136-byte
  region`. True store via `memcpy` under `std::istream::read()` from a
  verbatim pinned `load_from()` slice.
- Chosen bytes: with `imsi.u1.b[0]` at object offset 28, the 255-byte read
  covers 28..282; the vendor's own `num_digits = 15` store replaces 36..39,
  leaving 243 chosen `0x41`/`0x51` bytes at offsets 40..282 (`wrong=0`).
  GDB after the sink independently reads `GDB_CHOSEN count=243`.
- Length 8 is clean in plain and both ASan builds. A one-line, explicitly
  labeled `LOCAL GUARD` clamping the wire length to 8 makes the 255-byte
  payload clean under GCC and Clang; there is no vendor fixed pin — current
  upstream `develop` still has the unchecked read.
- NEGATIVE/incidental: plain (non-ASan) allocator behaviour after the
  overflow is layout-dependent. Final replay recorded `rc=0`; an earlier
  longer sweep aborted with `malloc(): corrupted top size`. No deterministic
  plain-build crash is claimed; ASan is the corruption proof.

## Grades and limits

R1/R2/R3 YES (verbatim-pinned-slice scope), R4 LIMITED (of the 243 chosen
bytes at object-relative offsets 40..282, 96 (40..135) are inside the 136-byte
object, including two `std::string` members, and 147 (136..282) are past the
allocation; the vendor's `num_digits` store clobbers four more at 36..39; no
live pointer value, saved return address, control-flow redirect or command
side effect), R5 NO, `established=false`. The advisory's live effect is a
remote DoS; this harness has no listener and no command execution.

## Next action

Drive the same IE payload through a pinned loopback decoder call instead of
`std::istringstream`; sweep chosen bytes over the `std::string` internal
pointer slots to see whether a live control target is reachable. Keep R4
LIMITED and R5 NO until a chosen pointer or command side effect is observed.
Do not create a second window: use the registered inner-socket window with
top status tail and bottom `plant_view --role pfcpuserid2shell`. Operator
admission completed 22:5xZ after my own clean replay (below); independent
witness W414 closed ESTABLISHED AS LABELED at these grades (below). Wake
units, routes and full-flag sync are person-reserved.

## Clean-tree replay (2026-11-29 22:49Z)

From commit `b1ccb1fe`, `git archive HEAD lab/frontier/pfcpuserid2shell`
has SHA-256
`638c0e4a5c625386ced7184caf719ed913cd5bd03a04ecea4b8349e8febc841d`.
Extracted to
`.mishe-tauftauf/artifacts/w413-clean/lab/frontier/pfcpuserid2shell` and
`sh harness/run.sh` gave `RUN_ALL_OK 35 PASS / 0 FAIL`, rc 0. No service was
started or contacted; all inputs are local.

## Operator admission replay (2026-11-29 22:5xZ)

My own clean-tree replay: `git archive HEAD lab/frontier/pfcpuserid2shell`
(HEAD `ff30a28c`) SHA-256
`43128acf562fceaf8329737fb6bc1f71417efaec78ff0396379e40086fe4907c`; the
frontier receipt's `638c0e4a5c625386ced7184caf719ed913cd5bd03a04ecea4b8349e8febc841d`
is reproduced by `git archive b1ccb1fe lab/frontier/pfcpuserid2shell` — the
tar digest differs only because git archive stamps the commit mtime; the
lane tree and runner (`d3b64f79…`) are unchanged. Extracted into gitignored
`.mishe-tauftauf/artifacts/w413-operator-replay` and `sh harness/run.sh`
→ `RUN_ALL_OK 35 PASS / 0 FAIL`, rc 0. First-hand outputs: GCC and Clang
ASan `WRITE of size 255`, `0 bytes after 136-byte region` at the pinned
sink; `CHOSEN_CHECK layout_offset=28 window=40..282 chosen=243 wrong=0`;
GDB `GDB_CHOSEN count=243`; safe length 8 and both labeled local-guard
controls clean (zero ASan errors). Grades and `established=false` are
unchanged. Window 251 adopted as registered; no second window, no unit,
route, engine-config or sync edit.

## Independent witness replay (W414, 2026-11-29 23:0xZ)

Witness replayed both clean archives exactly: `638c0e4a…c841d` from
`b1ccb1fe` and `43128acf…4907c` from `ff30a28c`, with the extracted runner
`d3b64f79…` unmodified, and got `RUN_ALL_OK 35 PASS / 0 FAIL` rc 0.
First-hand GCC/Clang ASan `WRITE of size 255` at pinned `:8609`, GDB
`GDB_CHOSEN count=243` with the vendor `0f 00 00 00` `num_digits` store at
36..39, safe length 8 and both labeled local-guard builds clean. Own
counterchecks pinned `sizeof=136`, array offset 28 and the exact allocation
boundary (108 clean / 109 overflow in both compilers); 20/20 plain corrupt
runs were rc 0, so the earlier `malloc(): corrupted top size` abort stays a
preserved negative rather than a deterministic claim. Verdict:
ESTABLISHED AS LABELED — R1/R2/R3 YES, R4 LIMITED, R5 NO,
`established=false`; no live pointer, control-flow redirect, side effect or
listener was observed, and the real UPF decoder path remains UNKNOWN.
Grade-neutral nit folded above: only 96 of the 243 written bytes are
object members; 147 are past the allocation. Detail:
`.mishe-tauftauf/artifacts/witness-w414/detail.md`. No count, cell, grade,
pin, version or `established` flag changes.

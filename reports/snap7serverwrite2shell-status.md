# snap7serverwrite2shell — status

Staged by frontier under standing approval for the server-side snap7 WriteVar
sink. This is a distinct CVE and sink from the parent-owned lanes
`snap7shell` / `snap72shell` (client `opReadMultiVars`, CVE-2026-131848); those
lanes were read for conventions only and not modified. Staged by frontier W423
with a live two-pane target window 257 (`@262`, panes `%520/%521`, dead=0 at
03:21Z) on the inner tmux socket; admission and witness replay are owed.
Artifacts: `lab/frontier/snap7serverwrite2shell/` and this report pair.

## Claim and pin status

- CVE-2026-138109: NVD published `2026-11-29T04:17:09.113`, CNA
  `cna@vuldb.com`, CWE-119/121, CVSS 4.0 5.5
  `AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P`, CVSS 3.1 7.3.
  Verified from the NVD API receipt `nvd.json`.
- Upstream issue #42 (open) supplies the claimed 12-byte PDU; PR #44 is draft,
  client-only and explicitly excludes #42. **No vendor fix is claimed.**
- Pinned commit `30f37da3114024a71ba93f7fd855c680b97a406f`; pinned sink blob
  `s7_server.cpp.pinned` sha256
  `69f1cdf9199442da7bb588fceb05226ed614f2b86199d21cd86d0afe4f1b350f`;
  tarball sha256
  `2840d50a833d928e5175b8ccc5383fae0fcc3e826c07e60b2b4190a30c613c36`.
  Full hash table and exact URLs in the stage `PROVENANCE.md`.

## Status matrix

| item | grade | observed evidence |
| --- | --- | --- |
| Ground truth | VERIFIED | NVD API receipt; issue #42 body; PR #44 exclusion of #42 |
| R1 deterministic trigger | PINNED + REAL-WIRE MEASURED | exact claimed PDU `3201000000010002000005ff` in `evidence/gcc-asan.log`, `evidence/clang-asan.log`; real TCP DT frame and ASan in `evidence/wire-real.log` |
| R2 accounting failure | MEASURED | `wire_items=255 maxvars=20 ptr_slot_bytes=8`, `first_oob_index=20 overflow_slots=235 overflow_bytes=1880` in gcc/clang logs |
| R3 memory error | MEASURED | gcc and clang `stack-buffer-overflow`, `WRITE of size 8`, `s7_server.cpp:738`, `ReqData` array at `:718` overflowed at offset 224/192; rc 1 |
| Real-wire | MEASURED (loopback only) | pinned server on `127.0.0.1:1102`, COTP CR/CC, 19-byte DT frame, ASan frames :738 → :208 → :179 → :59 → :114 → :97 |
| Byte control | PARTIAL (harness) | `wire_offsets=16..23 → out_offsets=24..31 count=8 bytes=deadbeef5a5aa5a5 canary32=0xab`; second pattern `16..19 → 28..31 count=4 bytes=11223344`; copy done by harness `WriteArea` double, not the sink |
| Derived clamp control | MEASURED, DERIVED | sibling read clamp `:516-517` inserted before `:734`; wire 255 → `answer_size=34` (same as safe count 20), ASan-clean with gcc and clang |
| Safe count control | MEASURED | count 1 → `answer_size=15`, count 20 → `answer_size=34`, no ASan on vulnerable function |
| R4 feasibility | LIMITED | wire measured, chosen bytes at chosen offsets past capacity; no pointer/IP/command control |
| R5 | NO | no execution, ROP, marker, privilege change or witness |
| Runner | PASS | `replay.log`: `RUN_ALL_OK 49 PASS / 0 FAIL`, rc 0; clean copy `clean-replay.log` |
| Independent witness | NOT REQUESTED | `established=false` |

## Ceiling and preserved negatives

- The wire probe uses port 1102 because uid 1000 cannot bind privileged port
  102 (`bind102 FAIL [Errno 13] Permission denied` measured); the S7 payload is
  byte-exact and no server-side test double is used.
- Byte placement is harness-level: the chosen bytes are from the crafted PDU,
  but the guarded copy past `MaxVars` is performed by the `WriteArea` stub.
  No claim that the vulnerable sink itself performs that guarded copy.
- No non-ASan crash fate, post-overflow dereference, ROP chain or target
  process state was measured. R5 remains NO, not UNKNOWN-by-default and not
  claimed.
- No upstream patch, fixed release or vendor statement of a fix was found;
  PR #44 explicitly leaves #42 uncovered.
- The issue's full reproducer was not public; the wire probe was written from
  the pinned source and the published 12-byte PDU.
- Commit-level clean replay passed: stage commit `2690a1aa`,
  `git archive 2690a1aa lab/frontier/snap7serverwrite2shell` SHA-256
  `46b7bf3a31cca3c847dde70dda392790e1f891f62e248e489ca13ff3f4d14217`,
  extracted under `/tmp/w423-clean` and the unmodified runner returned
  `RUN_ALL_OK 49 PASS / 0 FAIL`, rc 0, at 03:22Z.

Exact commands, hashes, ASan quotes and replay receipts:
`lab/frontier/snap7serverwrite2shell/PROVENANCE.md`,
`reports/frontier-snap7serverwrite2shell.md`.

## Target window and owed work (2026-11-30 03:21Z)

Window 257 was created on the inner socket
`/tmp/tmux-1000/mishe-tauftauf2shell/tmux-1000/default`; pane `%520` tails this
status file and pane `%521` runs `plant_view --output --log --follow` for role
`snap7serverwrite2shell`. Both panes were alive and captured at 03:21Z. The
window is registered in the site-local `operator/window-registry.json`.
Operator admission under standing approval #6 and independent witness replay
are owed; `established=false` until the witness closes.

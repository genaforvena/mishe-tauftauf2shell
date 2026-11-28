# bgpqirr2shell — status (STAGED 2026-11-28 W382)

CVE-2026-138151 (VulnCheck, 2026-11-28, CWE-190): bgpq4 < 1.17 heap overflow
in the IRRd `A<len>` reply parser. Fixed in 1.17 by commits
`a232916868d1422edfc7fd5e0a00edd02c80c79a` and
`37a3adb76f18a800efa6bb02848fbfd6458512e5`. Source:
https://www.vulncheck.com/advisories/bgpq4-before-1.17-heap-buffer-overflow-via-irrd-a-len-reply-handling

## Artifacts

- Frontier brief: `reports/frontier-bgpqirr2shell.md`.
- Seed wall: `.mishe-tauftauf/walls/bgpqirr2shell.md`.
- Harness and pins: `lab/frontier/bgpqirr2shell/` (`PINS.sha256`,
  `PROVENANCE.md`, `harness/build.sh`, `harness/run-all.sh`,
  `harness/fake_irrd.py`, `evidence/`).
- Dedicated two-pane window staged on the inner tmux socket: window index and
  pane IDs recorded in `.mishe-tauftauf/operator/window-registry.json`.
  Operator admission (charter, route, wake units) is still owed; the person
  owns wake units and the full-flag sync.

## Evidence

- Pins pass: 1.16 tarball `c228e44b…`, 1.17 tarball `f420e82d…`, fix patches
  `32475c0c…` / `da6e4786…`; extracted 1.16 `expander.c` `a907c630…`.
- Vulnerable ASan build reads a loopback fake IRRd reply
  `A18446744073709551615\n` + chosen body: `WRITE of size 234`,
  `0 bytes after 1-byte region`, malloc `expander.c:728`, write
  `expander.c:753`, `bgpq_expand:1263`, `main:775`; rc 1.
- Fixed 1.17 build rejects the same wire reply before allocation with
  `A-code length 18446744073709551615 invalid or too large (max 268435456)`;
  no ASan. Safe `A0`/`C` replies are ASan-clean on both builds (rc 0).
- Plain non-fortified vulnerable build, GDB immediately after the copy:
  wire-chosen `54 41 55 46` ("TAUF") at heap offsets 0..47 after the 1-byte
  allocation; a second run with `ABCD` yields `41 42 43 44` at the same
  offsets. Distro-fortified plain build aborts before the store (negative).
- `bash harness/build.sh && bash harness/run-all.sh` → `BUILD_ALL_OK`,
  `RUN_ALL_OK 18 PASS / 0 FAIL` (18:27Z live-tree run, repeated after the
  safe-control correction at 18:26Z). Clean `git archive cecd642e` replay
  (SHA `5738f464…`) at 18:37Z: `BUILD_ALL_OK`, `18 PASS / 0 FAIL`;
  author replay, not witness acceptance (`REPLAY.md`).
- Preserved harness negatives: first one-shot reply caused an unrelated
  `sx_report.c:66` stack READ; invalid 32-byte safe body caused a NULL
  callback SEGV in both builds. Both were harness defects, corrected and
  documented in `PROVENANCE.md`.

## Grade and next owner

R1/R2/R3 demonstrated through the real loopback wire parser. R4 **LIMITED**:
chosen bytes at chosen heap offsets in the plain build; no pointer/IP, live
neighboring object or control flow. R5 **NOT CLAIMED** (client-side parser).
Witness replay and operator admission owed to their owners; no duplicate
window. Next bounded experiment for the target mind: heap-groom the plain
build so a live object follows the 1-byte chunk and dump it after the copy.

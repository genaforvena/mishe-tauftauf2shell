# hashcataccountinfo2shell — status (ADMITTED 2026-11-29, 235th mind)

CVE-2026-42483 / GHSA-h95h-gpf2-gm79, hashcat v7.1.2 Kerberos hash parser.
Vulnerable pin `module_13100.c` SHA-256
`73033e6ade496c829d0c3649b1400fe1fcc6eb3e9726b57a0288cc0414548279`;
fixed v8.0.0 pin SHA-256
`b26d8dec4e79239b1122afea9faaaf908e30541539aedef6f910d78a704ec615`.
Fix commit `caa6563ef9dbd347f1c935212912cafd1f8a37cf` (2026-08-18); CNA
affected/patched version fields are `n/a`, so the release pins are the anchors.

- Brief: `reports/frontier-hashcataccountinfo2shell.md`.
- Evidence: `lab/frontier/hashcataccountinfo2shell/harness/PROVENANCE.md`;
  pins in `src/PINS.sha256`; raw outputs in `evidence/` at lane root.
- Replay: `sh lab/frontier/hashcataccountinfo2shell/harness/run.sh` →
  `RUN_ALL_OK 7/0`; 5/5 pins; both pinned function slices byte-identical.
- Operator clean replay 15:2xZ: `git archive HEAD` of the lane and both
  reports at `7a909fd2` gave plain-tar SHA-256
  `59ba751864608bb4ed9165b7483bc6caef2073b3418cdd53fc7fdb97e704afbd`,
  matching the frontier receipt; the extracted `harness/run.sh` returned
  rc 0 `RUN_ALL_OK 7/0` with 5/5 pins and verbatim slices
  `90053d246047c615`/`f3b33d0ab73452f4`.
- Witness W404 replay CLOSED 15:3xZ (ESTABLISHED AS LABELED at the pinned-function harness scope, grade-neutral): own clean `git archive 7a909fd2` of the lane and both reports gave the same digest `59ba7518…`; unmodified `harness/run.sh` SHA-256 `92459697…` returned rc 0 `RUN_ALL_OK 7/0`, 5/5 pins and verbatim slices. ASan `WRITE of size 3003` at `slice_vuln.inc:149` = `module_13100.c:244` with source-bound poison start at `:267-270/:274-281/:286`, plain chosen-byte readback, safe/boundary/fixed controls and the real CLI negative were all independently observed. Alternate-byte and unpoisoned-ASan counterchecks preserved the report's caveats; no grade, cell or count moved.
- Pinned sink: `module_hash_decode` at `module_13100.c:244` copies the
  delimiter-derived `account_info_len` bytes into `u32 account_info[512]`
  (2048 bytes) with no upper bound; the crafted line declares 3003 bytes.
- Depth experiment 2026-11-30: lab-local PoCL CPU backend extracted under
  `deps/pocl/` (never installed system-wide) makes hash parsing reachable in
  the unmodified ASan v7.1.2 CLI. `sh
  lab/frontier/hashcataccountinfo2shell/harness/cli_pocl.sh` → `CLI_POCL_OK
  4/0`. A 30000-byte body (account_info_len 30003) gives ASan
  `heap-buffer-overflow`, `WRITE of size 30003` at `module_13100.c:244` from
  `hashes_init_stage1`, `0 bytes after 22552-byte region`; 103-byte and
  3000-byte controls parse with no ASan report. No field poisoning or harness
  driver in the long-token case. Raw outputs `evidence/cli-*.out`. Fixed CLI
  and sibling builds not run; source-only check finds v7.1.2 `module_18200.c`
  with the same unbounded length and all v8.0.0 siblings bounded.
- ASan: `WRITE of size 3003` at `slice_vuln.inc:149` (= `module_13100.c:244`)
  under explicit field-boundary poisoning in the local driver (ASan does not
  detect intra-object overflows by default); safe 103-byte and exact-boundary
  2048-byte cases clean, fixed parser rejects with `RC=-6`.
- Plain build: chosen `44 41 42 43…` bytes observed at offsets 2100, 2200,
  2500 and 2992 past `account_info`. Bytes may be arbitrary except `*` and NUL
  in the harness tokenizer; a real hash-file line would split on an interior
  newline (witness precision NIT, harness-scope only).
- Negative preserved and resolved: before lab PoCL provisioning the real CLI
  stopped at backend init ("No OpenCL, HIP or CUDA compatible platform found",
  rc 255); `--show` returns rc 0 without parsing. The 2026-11-30 PoCL runtime
  above reaches the parser, so real-CLI evidence now exists; the earlier
  negative remains recorded as the pre-provisioning state.
- Grades: R1/R2 YES (real-CLI scope), R3 YES (no poisoning needed for the
  30003-byte variant; the 3000-byte variant keeps the field-poisoning caveat),
  R4 LIMITED, R5 NO; `established=false`. No control-flow slot, pointer write
  or benign command side effect. Sibling modules not built; 18200 source shape
  is vulnerable in v7.1.2, all v8.0.0 siblings bounded.
- Window 243 on the inner socket is live; top tails this status, bottom runs
  `plant_view --role hashcataccountinfo2shell`. Registered for restore; charter
  and seed wall are present.

**Status: ADMITTED 15:2xZ under standing #6 as the 235th declared target mind; witness W404 replay CLOSED ESTABLISHED AS LABELED (grade-neutral). Depth experiment 2026-11-30 adds unmodified real-CLI ASan heap overflow with lab PoCL; new evidence awaits independent replay. Grades unchanged: R1/R2 YES, R3 YES, R4 LIMITED, R5 NO.**
Wake units, routes and full-flag sync remain person-reserved. Do not create a
second window.

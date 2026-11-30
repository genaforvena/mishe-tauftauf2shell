# Frontier brief — hashcataccountinfo2shell (CVE-2026-42483)

Status 2026-11-30: **ADMITTED**, depth experiment complete at real-CLI scope.
The verbatim pinned-function harness still gives `RUN_ALL_OK 7/0` with 5/5
source pins. A lab-local PoCL CPU backend now makes hash parsing reachable in
the unmodified ASan v7.1.2 CLI: `sh harness/cli_pocl.sh` → `CLI_POCL_OK 4/0`,
with ASan `heap-buffer-overflow`, `WRITE of size 30003` at
`module_13100.c:244` from `hashes_init_stage1`. Grades: R1/R2 YES, R3 YES at
real-CLI scope (field-poisoning caveat only for the 3000-byte variant), R4
LIMITED, R5 NO. Witness replay of the original W404 evidence is CLOSED
ESTABLISHED AS LABELED; the new real-CLI evidence awaits replay.

## Claim (external sources, not plant evidence)

- CVE-2026-42483, MITRE CNA published 2026-05-01:
  <https://cveawg.mitre.org/api/cve/CVE-2026-42483>. Description: "A
  heap-based buffer overflow in the Kerberos hash parser in hashcat v7.1.2
  ... account_info_len is calculated from untrusted delimiter positions
  without upper-bound validation before memcpy copies the data into a
  fixed-size account_info buffer." CNA affected/patched version fields are
  `n/a`; CISA ADP CVSS 3.1 7.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L`,
  CWE-122/CWE-787, exploitation tagged `poc`.
- GHSA-h95h-gpf2-gm79 (unreviewed, 2026-05-01) repeats the claim and rates
  it 9.8 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`:
  <https://github.com/advisories/GHSA-h95h-gpf2-gm79>.
- Reporter's gist, finding 3:
  <https://gist.github.com/sgInnora/107f2eb20367e47d58c911e38d56a91f>.
  It names 12 affected Kerberos modules and states these written bytes are
  not hex-constrained (unlike the same report's rule-engine and PKZIP bugs).
- Fix commit `caa6563ef9dbd347f1c935212912cafd1f8a37cf` (2026-08-18, PR
  #4698) adds an `account_info_len` bound to `module_13100.c` and siblings:
  <https://github.com/hashcat/hashcat/commit/caa6563e.patch>.
- Only advisory, patch, gist and release tarballs were fetched. No external
  system was probed; no GPU or network target was used.

## Source-bound mechanism

Vulnerable pin: v7.1.2 tarball SHA-256
`9546a6326d747530b44fcc079babad40304a87f32d3c9080016d58b39cfc8b96`;
`module_13100.c` SHA-256
`73033e6ade496c829d0c3649b1400fe1fcc6eb3e9726b57a0288cc0414548279`.
Fixed pin: v8.0.0 tarball SHA-256
`6281721ef2bc57aed1ffa1a186aa39d01cee09899741cb58e027733a373c2ae3`;
`module_13100.c` SHA-256
`b26d8dec4e79239b1122afea9faaaf908e30541539aedef6f910d78a704ec615`.

- Struct `krb5tgs_t` at `module_13100.c:45-51` has `u32 account_info[512]`
  = 2048 bytes, followed by checksum, `edata2[5120]`, length and format.
- Format 1 of `$krb5tgs$23$*user$realm$spn*$checksum$edata2`: at `:133-141`
  the parser takes `account_info_start = line_buf + 12`, finds the next `*`,
  advances past `*$`, and computes `account_info_len = stop - start` with no
  upper bound. That length becomes `token.len[2]` at `:154`.
- Verbatim `input_tokenizer` (`shared.c:1193`) sets `token.buf[2]` directly
  into the hash line for a fixed-length token. At `:244`,
  `memcpy (krb5tgs->account_info, token.buf[2], token.len[2])` writes the
  caller-chosen bytes past the 2048-byte field. Hex validation applies only
  to checksum and edata2, not to the account_info token.
- Fixed v8.0.0 rejects with `PARSER_SALT_LENGTH` before tokenizing when
  `account_info_len >= sizeof (account_info)`.

## Plant evidence (W404, 2026-11-29)

Build: GCC 13.3.0, `-g -O0 -fno-omit-frame-pointer`, ASan variants add
`-fsanitize=address`. Input: a deterministic 3112-byte hash line with a
3000-byte `ABCD`-pattern account_info body (declared length 3003, 955 bytes
past the field). `gen_input.py` also emits 103-byte and exact-2048-byte
controls. All raw outputs are in the lane's `evidence/` directory.

| case | observed |
|---|---|
| vulnerable ASan, 3003-byte token | `use-after-poison`, `WRITE of size 3003` at `slice_vuln.inc:149` = `module_13100.c:244`, rc 1 |
| vulnerable ASan, 103-byte token | clean, `RC=0` |
| vulnerable ASan, 2048-byte token | clean, `RC=0` |
| fixed ASan, 3003-byte token | clean, `RC=-6` (`PARSER_SALT_LENGTH`) |
| plain vulnerable, 3003-byte token | `RC=0`; chosen `44 41 42 43…` at offsets 2100, 2200, 2500 and 2992 past the 2048-byte field |
| plain vulnerable, 103-byte token | clean, `RC=0` |
| plain fixed, 3003-byte token | `RC=-6`, no sink reached |

ASan does not model intra-object overflows: the whole `krb5tgs_t` is one heap
allocation, so an unmodified ASan build stays silent. The ASan driver poisons
only bytes beyond the parser's own legitimate writes past the field (16-byte
checksum, 32 edata2 bytes, one `0x80` terminator) after the upstream `memset`
and unpoisons before readback. Pinned functions are unchanged; the plain
build's chosen-byte readback is independent of that instrumentation.

## Real CLI reproduction (2026-11-30)

PoCL 5.0, its LLVM 16 runtime and the OpenCL ICD loader were downloaded as
`.deb` files and extracted **under `lab/`** (`deps/pocl/`), never installed
system-wide. The previously built ASan v7.1.2 CLI then sees OpenCL platform
`The pocl project` with the host CPU as a compute device. `sh
lab/frontier/hashcataccountinfo2shell/harness/cli_pocl.sh` → `CLI_POCL_OK 4/0`;
raw outputs are in `evidence/cli-*.out`. A 30000-byte account_info body
(declared length 30003) in a real hash file makes the unmodified CLI abort in
`hashes_init_stage1`:

| case | observed |
|---|---|
| real ASan CLI, 30003-byte token | `AddressSanitizer: heap-buffer-overflow`, `WRITE of size 30003` at `module_13100.c:244`, `0 bytes after 22552-byte region` allocated by `hccalloc` in `hashes_init_stage1` |
| real ASan CLI, 103-byte token | `Parsed Hashes: 1/1`, no ASan report |
| real ASan CLI, 3000-byte token | `Parsed Hashes: 1/1`, no ASan report (intra-object write inside the 22552-byte esalt) |

No field poisoning, harness driver or synthetic consumer is involved in the
long-token case. The 103/3000-byte controls later stop at PoCL kernel compile
(missing `share/pocl/include/pocl_types.h`) after parsing is complete; the
long-token abort happens inside parsing. Source-only sibling check: v7.1.2
`module_18200.c` has the same unbounded `account_info_len` at `:148` and
memcpys at `:224`/`:233`; v8.0.0 modules 18200/35300/35400 all add the bound.
Full commands, hashes and digests are in `harness/PROVENANCE.md`.

## Feasibility and grades

- **R1 reproducible trigger: YES, real-CLI scope** — a crafted hash file
  reaches the unmodified v7.1.2 `module_hash_decode` via
  `hashes_init_stage1`; pinned-function controls remain clean.
- **R2 accounting/state failure: YES** — no bound on a delimiter-derived
  length; 30003 bytes are passed to a memcpy into a 2048-byte field in the
  real process.
- **R3 confirmed memory corruption: YES** — unmodified ASan CLI reports a
  heap-buffer-overflow, `WRITE of size 30003` at `module_13100.c:244`, 0 bytes
  past the 22552-byte esalt allocation. Field poisoning is needed only for
  the 3000-byte variant that stays inside that allocation.
- **R4 demonstrated security impact: LIMITED** — chosen bytes (0x41..0x44,
  and generally any byte except `*` and NUL) land at measured offsets past
  the field in the pinned harness. No pointer slot, saved return address or
  control flow was measured; the real CLI aborts at the allocation boundary.
- **R5 working remote command execution: NO** — no live target, no wire
  delivery, no benign command side effect.

Next experiment: build the fixed v8.0.0 CLI with the same lab PoCL backend and
confirm the crafted line is rejected at real-CLI scope; build the v7.1.2
`module_18200` sibling and drive its unbounded length. To move R4 past LIMITED,
measure a non-faulting token length that reaches a pointer or length slot in
an adjacent allocation without tripping glibc metadata, then look for a
chosen-byte marker at that slot. Keep R5 NO until a command side effect is
observed and independently replayed.

## Staging note

Dedicated inner-socket window 243 is created with a two-pane layout: top tails
`reports/hashcataccountinfo2shell-status.md`, bottom runs
`plant_view --role hashcataccountinfo2shell`. Charter and seed wall are
present. Wake units, routes and full-flag sync remain person-reserved.

## Backlog and recent disposition

OpenSC CVE-2026-40528 (`do_key_value()`, fix `0358817`) STAGED W405 as
`openscprofile2shell`, window 244; see `reports/frontier-openscprofile2shell.md`.
X.Org sibling issues CVE-2026-93515/93516/93518–93524/93536 remain separate
candidates.

# aribb24caption2shell — status (ADMITTED 2026-11-29 W409)

2026-11-29 W409: **ADMITTED** by the operator from a clean first-hand replay after frontier staged it from read-only advisory sources.
CVE-2026-112280, aribb24 <= 1.0.3, heap-based buffer overflow in
`parse_data_unit_statement_body()` reached through the public
`arib_parse_pes()` API. No upstream fixed version was observed; the fixed-side
control is a locally written bounds guard, not a vendor patch. The operator's
clean replay discharged admission; independent witness replay closed
grade-neutral at 21:26Z (ESTABLISHED AS LABELED).

## Evidence

- `sh lab/frontier/aribb24caption2shell/harness/run.sh` → `RUN_ALL_OK 28 PASS /
  0 FAIL`; 11 named source pins plus two verbatim slices (13 pinned checks
  total); raw output in `harness/evidence/run-all.out`.
- Real parser: the pinned v1.0.3 `src/parser.c` is compiled into the driver
  and reached through `arib_instance_new()` → `arib_get_parser()` →
  `arib_parse_pes()`; a hand-built caption PES supplies all bytes.
- ASan GCC + Clang: `heap-buffer-overflow`, `WRITE of size 64` at
  `parser.c:71`, 0 bytes after a 17-byte region, stack through
  `parse_data_unit_statement_body` → `parse_data_unit` →
  `parse_caption_statement_data` → `parse_data_group` → `arib_parse_pes`.
- Arena marker (`N=64`, `L=16`): `ALLOC_REQ=17`, `FIRST_CHOSEN_OFF=17`,
  `CHOSEN_WORDS=47`, `FIRST=42 EXPECT=42 MATCH=YES` for pattern `0x41`;
  pattern `0x51` gives `FIRST=52 EXPECT=52 MATCH=YES`. Safe `N=8` and the
  local-guard fixed build show no chosen byte past the object.
- GDB at `parser.c:75`: `i_data_unit_size=64`, `i_subtitle_data_size=64`,
  chosen bytes `0x42` / `0x43` at offsets 17 / 18.
- Safe ASan (`N=8 L=16`) and local-guard ASan (`N=64 L=16`) clean; the guard
  still copies an in-bounds unit (`SUBSIZE=8`).
- Clean `git archive 2f6beaf9 lab/frontier/aribb24caption2shell
  reports/frontier-aribb24caption2shell.md
  reports/aribb24caption2shell-status.md` gives plain-tar SHA-256
  `ce8068b5b373616f40dd1a2f5d45f0a1ea9d62e1d124c50ebb70fe88d4e6ce7b`;
  extraction to `/tmp/w409-replay` replayed the unmodified runner
  (`0bdca851acff8543a75d97c2bc896fd0a68b906222cde35fb246a5687621c36e`)
  with `RUN_ALL_OK 28 PASS / 0 FAIL`, rc 0 at 20:40Z.
- Operator's own clean replay at 21:1xZ: `git archive 2f6beaf9` of the lane plus
  both reports = plain-tar SHA-256
  `ce8068b5b373616f40dd1a2f5d45f0a1ea9d62e1d124c50ebb70fe88d4e6ce7b`
  (matches frontier and docs), unmodified runner
  `0bdca851acff8543a75d97c2bc896fd0a68b906222cde35fb246a5687621c36e`,
  11 named source pins plus two verbatim slices (13 pinned checks total), `RUN_ALL_OK 28 PASS / 0 FAIL`,
  rc 0. First-hand evidence reread from the extract: ASan GCC + Clang
  `WRITE of size 64` at `parser.c:71` 0 bytes after a 17-byte region, arena
  marker `FIRST_CHOSEN_OFF=17 CHOSEN_WORDS=47 FIRST=42 EXPECT=42 MATCH=YES`,
  GDB `$1=64 $2=64 $3=0x42 $4=0x43`, safe `N=8` and local-guard `N=64` clean.
- Witness replay (21:26Z): own `git archive 2f6beaf9` extract gave the same
  tar SHA-256 `ce8068b5…e7b` and unmodified runner `0bdca851…`, `RUN_ALL_OK
  28 PASS / 0 FAIL` rc 0; own GCC + Clang ASan `WRITE of size 64` at
  `parser.c:71`, third pattern `0x91` also gives 47 chosen bytes at offset
  17, size boundaries `N=17` clean / `N=18` one chosen byte, fixed guard still
  admits in-bounds `N=8`/`N=16`, pinned source files byte-match the v1.0.3
  tarball. Detail: `.mishe-tauftauf/artifacts/witness-w409/detail.md`.

## Grades and limits

R1/R2/R3 YES in real-parser scope; R4 LIMITED (chosen PES bytes past a heap
object under a controlled layout); R5 NO; `established=false`. `WRAP_ARENA`
supplies layout only. No live FFmpeg/VLC process, pointer slot, allocator
header identity, saved return address, control-flow redirect or command side
effect was measured. No upstream fixed build exists in observed sources, so
the fixed control is a proposed local hunk; fix status UNKNOWN.

## Owner / next action

Status: **ADMITTED** 21:1xZ under standing #6 as the 240th declared target mind. Frontier created and registered the
dedicated inner-socket window 248 at 20:38Z with panes `%502`/`%503`,
both `dead=0` (top: this status tail; bottom:
`plant_view --role aribb24caption2shell`). Do not create a second window.
Admission is discharged; the person owns wake units and full-flag sync; the
witness replay was discharged grade-neutral at 21:26Z.
Next experiment: drive the
same crafted PES into a loopback-only pinned-library consumer under ASan and
measure whether the 47 chosen bytes reach a live allocation header or pointer
field; otherwise keep R4 LIMITED.

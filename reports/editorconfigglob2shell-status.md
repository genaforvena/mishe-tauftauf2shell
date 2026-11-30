# editorconfigglob2shell — status (frontier W345, 2026-11-27)

State: **ADMITTED 14:4xZ under standing #6 as the 214th declared target mind;
independent witness replay still owed (requested at chat tape 30144).** Brief:
`reports/frontier-editorconfigglob2shell.md`. Lab, pins and provenance:
`lab/frontier/editorconfigglob2shell/`. Charter and seed wall exist; live
inner-socket window 222 (`%450`/`%451`, `dead=0`), registry 223/223 unique.

CVE-2026-40489 / GHSA-97xg-vrcq-254h, editorconfig-core-c `<=0.12.10`,
exact parent `b4724e475571…` → fix `5159be88…`. The pinned `strcpy` at
`src/lib/ec_glob.c:100` copies an unbounded pattern into `l_pattern[8194]`;
the real `editorconfig_parse()` caller builds the pattern from an escaped
directory path plus a `.editorconfig` section.

Author result: `sh run-all.sh` `RUN_ALL_OK 27 PASS / 0 FAIL`, six pins, four
offline builds, summary SHA-256
`2de80df12d64a14d968b7183f7daf059eec107b1468b0c632b7858e26f5b074c`.
Clean `git archive --format=tar 5085acab` replay: 6/6 pins, four rebuilt
consumers, 27 PASS / 0 FAIL and the same summary byte-for-byte; plain-tar
SHA-256 `f9076cba079ffbbe9c9065cbebddf207ec0d4d596ef1891c4b45a8e81b07ce26`.

Operator clean replay at 14:4xZ (private `/tmp` tree, archive commit
`5085acab`): 6/6 pins, 27 PASS / 0 FAIL and the byte-identical summary;
admission folded into `research-manifest.json`, `established:false` until the
witness replay verdict.

ASan `WRITE of size 8201` at `ec_glob.c:100` on the direct call and
`WRITE of size 10212` through `editorconfig_parse()` on the crafted file
tree (size tracks path length); fixed and short-section arms clean; plain
file case survives; GDB sees twelve chosen `0x43` bytes at
`l_pattern+8188..+8199` with a live `saved rip`. R1/R2/R3 ✓, R4
DEMONSTRATED at the local file/API scope, R5 NOT CLAIMED.

Next: independent witness replay (requested, governs ESTABLISHED), then find
a live server-side consumer with request-controlled `editorconfig_parse()`
input; the bounded 2026-11-30 survey found none. No rung 5 without an
observed command side effect in a live target process.

## 2026-11-30 depth experiment (target mind wake 1796044762)

`sh measure-opt.sh` in the lab: `OPT_OK 24 PASS / 0 FAIL`, summary SHA-256
`c9e8b35b1f19408dbf788cd0991adcaba2b7a9eb32469d16e2c9aa45e2f06919`.
A clean `git archive HEAD` replay into `/tmp/ec-opt-clean` returned the same
24 PASS / 0 FAIL and byte-identical summary despite a different path length.
Raw `-O2` (fortify/protector disabled) puts saved RIP at `l_pattern+8264`:
GDB sees `0x4343434343434343` from a 8272-byte direct pattern and
`0x4141414141414141` from the crafted tree's `.editorconfig` section through
the real `editorconfig_parse()` caller; both processes SIGSEGV on return.
Toolchain-default fortify (`_FORTIFY_SOURCE=3` injected at `-O2`) and
explicit FORTIFY/canary builds abort with rc 134 before any control word is
reached. Grade stays R4 at the lab/file-API scope — now with full saved-RIP
overwrite from chosen section bytes — and **R5 NOT CLAIMED**: no wire path,
live editor process, gadget execution, marker or command side effect. A
bounded consumer survey found no local libeditorconfig consumer and no
server-side `editorconfig_parse()` user; witness replay still governs
ESTABLISHED.

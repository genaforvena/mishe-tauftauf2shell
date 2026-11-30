# Provenance — astframe2shell (CVE-2026-138373)

## Read-only provisioning

- Claim: NVD CVE-2026-138373, published 2026-11-29, CWE-787, and VulnCheck
  advisory
  <https://www.vulncheck.com/advisories/starlink-ast-before-9.6.0-heap-buffer-overflow-via-astloadframe-axis-permutation>.
- Fix commit: `80e779ba997a0644610862b50a6d6a93e13e3809`
  (<https://github.com/Starlink/ast/commit/80e779ba997a0644610862b50a6d6a93e13e3809.patch>),
  released in v9.6.0. Vulnerable pin: v9.5.0 tarball from
  <https://github.com/Starlink/ast/archive/refs/tags/v9.5.0.tar.gz>.
  Fixed pin: v9.6.0 tarball from
  <https://github.com/Starlink/ast/archive/refs/tags/v9.6.0.tar.gz>.
  No external system is contacted by tests; all dump data is local.

## Pinned bytes (SHA-256)

| artifact | digest |
|---|---|
| `src/ast-9.5.0.tar.gz` | `e79ac4f9645f10b2be5c573a47d998b637d67d603773c2943c2829f705bbc13e` |
| `src/ast-9.6.0.tar.gz` | `928f59e03e1b9bd787f757036408f3a5723d6c9ab08bf43783041f16d348b7d3` |
| `src/ast-9.5.0/src/frame.c` | `783320efd48a67b8422d4ca842a37bd83745da1378661a5f16328f916fa46176` |
| `src/ast-9.6.0/src/frame.c` | `c406f5f8c1e4a4458095369ef4f359a72b7aa5cb39ce1905e09efdbfb15cf251` |
| `harness/slices/loader-950.inc` (v9.5.0 `frame.c:15300-15309`) | `960f9d1ea7098c9fe2a13bcb86cf91ff698383add9a596846cce5335a6c241f3` |
| `harness/slices/sink-950.inc` (v9.5.0 `frame.c:14384-14397`) | `b0a62e80616ee772124ebefc1104c9e1fc23eaa236ffac5714c840d85ca8fdca` |
| `harness/slices/validate-960.inc` (v9.6.0 `frame.c:2022-2081`) | `4eef0d33e211453891dd0f49574ce981d9a751927e6aa3d29da3b43fc247cc1b` |
| harness sources, four dumps, wrappers | pinned in `harness/run.sh:39-66` |

## Scope

The harness pins byte-exact `sed` ranges of the vendor `frame.c` files into
`.inc` slices and maps them to original line numbers with a one-line
`#line` prefix in generated wrappers. A small dump parser and AST stubs
are harness scaffolding in `driver.c`, `dump.c` and `scaffold.c`, clearly
separate from the verbatim slices. No whole-library build is claimed:
two attempts at a full 9.5.0 ASan build timed out on this host (41/120
objects after ~15 minutes). The fixed control is the released 9.6.0
`astCheckPermArray()` body, not a local guard.

## Observed on 2026-11-29 (W412)

`sh harness/run.sh` → `RUN_ALL_OK 47 PASS / 0 FAIL`, rc 0. GCC and Clang
ASan report `heap-buffer-overflow`, `WRITE of size 4` at `frame.c:14397`,
address `0x502000000050` located 20 bytes after a 12-byte region; dump
`prm1=9` → `perm[0]=8` → `&invperm[8] = base+32`. Written values are axis
indices (0, 1, 2), not arbitrary attacker bytes. The released 9.6.0
validator rejects the same dumps with `AST_ERROR code=402` and skips the
sink; identity input stays clean. Marker/GDB readback and all pins are in
`harness/evidence/`.

## Real-library replay (2026-11-30 W420)

New directory `harness/../realpath/` (sibling of `harness/`), all builds
out-of-tree against the same pinned unpacked sources:

| artifact | SHA-256 |
|---|---|
| `realpath/gen-rt.c` | `fa5d745b355de401eea64fb1de46643c0cccf3dc51ca48a07078b11cd6ef2186` |
| `realpath/dumps/native-good.ast` | `f44af65c16b2342a949d347e3db084e1683b80255979a4d7314036b6a3c3155d` |
| `realpath/dumps/native-bad.ast` | `50bf4811757ecd65f9d6b9421d6e795e97297cd045bc0b67fd76c3cfbb227ca9` |

Commands (all local; no network probe):

```
cd lab/frontier/astframe2shell/realpath
cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF \
  -DBUILD_SHARED_LIBS=OFF -DAST_WITH_YAML=OFF \
  -DAST_WITH_PTHREADS=OFF -DAST_ENABLE_WARNINGS=OFF \
  ../../src/ast-9.5.0       # in build-plain; likewise ast-9.6.0 in build-fixed
make -j2
cc ... -fsanitize=address -fno-omit-frame-pointer -c frame.c -o asanobj/frame.c.o
cp build-plain/libast.a build-plain/libast-asanframe.a
ar r build-plain/libast-asanframe.a asanobj/frame.c.o && ranlib ...
sh run.sh
```

`native-good.ast` is emitted by `gen-rt gen` through the public API;
`native-bad.ast` is that file plus one inserted `Prm1 = 9` line (verified
by `evidence/dump-diff.txt`). The driver uses `astWatch`/`astBegin`,
`astChannel` with `SourceFile`/`SinkFile`, `astRead` and `astWrite` only.
Outputs are pinned by `run.sh` and kept in `realpath/evidence/`.

## Allocator-header sweep (2026-11-30 W421)

New directory `header/`, reusing the `realpath/` drivers. Dump digests:

| artifact | SHA-256 |
|---|---|
| `header/dumps/h-control.ast` | `f44af65c16b2342a949d347e3db084e1683b80255979a4d7314036b6a3c3155d` |
| `header/dumps/h-size.ast` | `81441e35f67cdcfd6c55941afa8c8747b210d5c2434ef43e37694725060911cd` |
| `header/dumps/h-size1.ast` | `6dc8686496c2a5becd88680c2af5f9c1c71111ff23bcb57d6a4384bbfdac7e6c` |
| `header/dumps/h-magic.ast` | `b764aeb5a0f1e71f4cae9ae4c6b031c27f821ac2b09cd333a9cabb42ca171864` |
| `header/dumps/h-next.ast` | `f355fb621ecc82affb10a3ba18d6ae3585199fbaae128255bf2bb4f9686297dd` |
| `header/dumps/h-next-md.ast` | `a182a5233ea392461d0af9df681d2861433e08f5ac8776dcc7a0055865dc97af` |

Commands (all local; no network probe):

```
cd lab/frontier/astframe2shell/header
sh run.sh            # 26 PASS / 0 FAIL; GDB header before/after, ASan negative, 9.6.0 rejection
cd ../realpath
mkdir -p build-memdebug-ts
cd build-memdebug-ts
cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF \
  -DAST_WITH_YAML=OFF -DAST_WITH_PTHREADS=ON -DAST_WITH_MEMDEBUG=ON \
  -DAST_ENABLE_WARNINGS=OFF ../../src/ast-9.5.0 && make -j2
cd ..
gcc -g -O0 -Ibuild-plain gen-rt.c -o gen-rt-memdebug build-memdebug-ts/libast.a \
  -Lbuild-plain -l:libast_err.a -l:libast_grf_2.0.a -l:libast_grf_3.2.a \
  -l:libast_grf_5.6.a -l:libast_grf_log.a -l:libast_grf3d.a -l:libast_pal.a \
  -l:libast_cminpack.a -lm -lpthread
cd ../header && sh run-memdebug.sh   # 17 PASS / 0 FAIL; SIGSEGV at memory.c:5699
```

`AST_WITH_MEMDEBUG=ON` without `AST_WITH_PTHREADS=ON` fails to compile in
the pinned 9.5.0 source (`memory.c:5592` uses `AST__GLOBALS`, undefined
without THREAD_SAFE); that build log is preserved as a negative in
`header/evidence/memdebug-make.log`. All other support archives come from
the W420 plain build; only `libast.a` is rebuilt with MEM_DEBUG.

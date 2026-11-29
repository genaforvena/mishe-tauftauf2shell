# PROVENANCE — espruinoregexp2shell (CVE-2026-138304)

## Vendor bytes (read-only provisioning, fetched 2026-11-29)

Advisory: OSV <https://osv.dev/vulnerability/CVE-2026-138304>; upstream issue
<https://github.com/espruino/Espruino/issues/2775>; vendor fix commit
`54983bbe8f3c3fed46e5416c9e60bf00bbc98137` ("Fix out of bounds write if too
many RegExp groups (fix #2775)"). Last affected pin in OSV's GIT range is
`6106910b8a3dc1253e3f8388a68d068f4c71fadf` (2v29); fixed pin is the commit
above. No released fixed version was found; the fixed control is the vendor
commit's hunk, applied to the pinned 2v29 file.

| fetched artifact | local file | SHA-256 |
| --- | --- | --- |
| codeload 2v29 tarball | `src/espruino-2v29.tar.gz` | `0e26c3b6fd3b987cdaebd9fcf1c7eb4f03c59e8f379e49818cd3c0091ccfdf58` |
| `src/jswrap_regexp.c` @ 2v29 | `src/pinned/jswrap_regexp-2v29.c` | `482a80f268f8b12209885508388f85aa24fcb752205b89b422fbebabf12a1a47` |
| `src/jswrap_regexp.c` @ fix commit | `src/pinned/jswrap_regexp-fixed.c` | `7d49e772f22454b4487e339b3acb07118f3ab62ff22edfc775bcd93d1f37dc0e` |

The fix commit also contains unrelated later edits in the same file; only the
`matchhere()` group-count hunk is vendored as `harness/fix-vendor.patch`
(SHA-256 `e1a989dbf1f6b8983a0fdbba4f0480e09f8c2bf8ec1c052dd6a7f944a85c565d`).

## Pinned slices and harness sources

`harness/run.sh` regenerates every `.inc` from the pinned files on each run
and verifies all SHA-256 pins:

| slice | source range | SHA-256 |
| --- | --- | --- |
| `slices/struct.inc` | `jswrap_regexp-2v29.c:28-40` | `9eaf1c3bb49fcc3488a1ac8783b656fda0480c671841dadc8df21e29625da287` |
| `slices/matchhere-vuln.inc` | `jswrap_regexp-2v29.c:196-268` | `d47f1530dc48ebf32a0b9d334b4e3a7a4da1f197a3ade8e1e41c7aedb6bff293` |
| `slices/matchhere-fixed.inc` | `jswrap_regexp-fixed.c:197-272` | `9159262539a3c79c3ca691ffacfb51e01a30b15fe464062573ddcf9b34d41aa7` |

Harness pins (full values in the `pin` lines at the top of `run.sh`):
`driver.c` `341ac14e…`, `scaffold.h` `4ed8476f…`, `poc.js` `55aa280c…`,
`safe.js` `d78ce6a5…`, `chosen.js` `5ac7af13…`. All non-vendor functions
called by the verbatim `matchhere()` slice are harness stubs in
`scaffold.h`/`driver.c`; `g_index` stands in for
`jsvStringIteratorGetIndex() == varIndex + charIdx`.

## Commands

```
sh lab/frontier/espruinoregexp2shell/harness/run.sh
```

Observed: `RUN_ALL_OK 23 PASS / 0 FAIL`. GCC and Clang ASan both report
`stack-buffer-overflow`, `WRITE of size 8` at pinned sink
`jswrap_regexp-2v29.c:217`; nine groups are clean; the vendor-fixed slice is
clean under both compilers; GDB reads chosen indices 65 and 81 from
`groupStart[9]` and `groupEnd[9]` after the sink.

## Supplementary real-runtime lane (not part of the clean replay)

A full Espruino 2v29 LINUX build was made from the pinned tarball
(`make LINUX=1 DEBUG=1 PYTHON=python3`). A fully ASan-instrumented build
trips Espruino's own `jspCheckStackPosition()` guard before reaching the
regex, so the reproducible configuration instruments **only**
`src/jswrap_regexp.c` (`gcc … -fsanitize=address` for that object, linked
with `-fsanitize=address`); all other objects are plain. The recorded
outputs are in `harness/evidence/asan-full-*.out` and
`harness/evidence/gdb-full-chosen.out`. Extraction trees, tarball and
binaries stay local (gitignored); the offline runner above is the replay
contract. Public PoC `harness/poc.js` is the upstream issue's JS verbatim.

No network listener, no service and no off-loopback probe: all test input
is local. Fetching advisory pages and vendor sources was read-only
provisioning.

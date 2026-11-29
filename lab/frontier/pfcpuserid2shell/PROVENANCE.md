# PROVENANCE — pfcpuserid2shell (CVE-2026-138051)

## Vendor bytes (read-only provisioning, fetched 2026-11-29)

Parent repo: <https://github.com/openairinterface/oai-cn5g-upf>.
Pinned parent commit `5a0a6d4309ff8e150458041d3d9f000e4fe469b4` (last
affected per OSV). Its submodule gitlink for `src/common-src` is
`f45181e724d36edba732cf49a75ab2de8275791f`; the vulnerable file lives in
that submodule, not in the parent tree.

Raw-file base:
`https://raw.githubusercontent.com/openairinterface/oai-cn5g-common-src/f45181e724d36edba732cf49a75ab2de8275791f/`

| fetched path | local file | bytes | SHA-256 |
| --- | --- | --- | --- |
| `pfcp/3gpp_29.244.hpp` | `src/pinned/3gpp_29.244.hpp` | 353330 | `11ef58748143b2b2c96fd21708c2ddd3313f8ffb47942444bd5adf1155acd57e` |
| `3gpp/3gpp_29.274.h` | `src/pinned/3gpp_29.274.h` | 68240 | `4cd9008664160a380933efd3b80b92cb5d8d313a2dc22df5e2eda752963f35f1` |
| `common/common_root_types.h` | `src/pinned/common_root_types.h` | 1182 | `d06263d65b918492350b1361b8be266d8cb3f6f6fa6b50ff6691041a56fc7232` |

Also fetched for comparison (not vendored): current `develop` of
`oai-cn5g-common-src/pfcp/3gpp_29.244.hpp` — still contains the same
`is.read(reinterpret_cast<char*>(imsi.u1.b), length_of_imsi);` with no bounds
check. **No upstream fixed bytes exist**, so the fixed control below is
harness-authored and labeled `LOCAL GUARD`.

## Pinned slices and harness sources

`harness/run.sh` regenerates every `.inc` from the pinned files on each run
and verifies all SHA-256 pins:

| slice | source range | SHA-256 |
| --- | --- | --- |
| `slices/imsi-vuln.inc` | `3gpp_29.274.h:373-474` | `55d84d27933d07c78dae5a6584dc76ba934bf7438f4988775e7666598bdb54d8` |
| `slices/msisdn-vuln.inc` | `3gpp_29.274.h:717-798` | `3e4c4ddd42fe28ad58f54fe127792d3b4e293959b0203313e317f96fb1e7f198` |
| `slices/user-id-vuln.inc` | `3gpp_29.244.hpp:8449-8644` | `60c00cc77668824fccdd524b75fc6564ada2a579aba110aaa369bc9e3fb6fc1b` |
| `slices/user-id-fixed.inc` | above + one `LOCAL GUARD` line | `dd8af50d82ee56881aa378e8cbdb2f9dab11968b475e6feead710a5b91726fe3` |

Harness source pins: `driver.cpp` `8049e423…`, `scaffold.h` `fb9ca566…`,
`prelude.h` `fd5b7d36…`, `gdb-readback.cmd` `765a6723…`. Full values are in
the `pin` lines at the top of `harness/run.sh`.

## Commands

```
sh lab/frontier/pfcpuserid2shell/harness/run.sh
```

Outputs under `harness/evidence/`: `asan-gcc-attack.out`,
`asan-clang-attack.out`, `fixed-asan-attack.out`,
`fixed-clang-asan-attack.out`, `marker-attack.out`, `chosen-bytes.out`,
`gdb-readback.out`, `plain-corrupt.out`, `observations.txt`, `run.log`.

Observed in the staged run: `RUN_ALL_OK 35 PASS / 0 FAIL`; GCC and Clang
`WRITE of size 255` at `3gpp_29.244.hpp:8609`, `0 bytes after 136-byte
region`; chosen bytes `layout_offset=28 window=40..282 chosen=243 wrong=0`;
GDB `GDB_CHOSEN count=243`; safe and local-guard fixed cases ASan-clean.
Plain allocator result is recorded but not asserted (`rc=0` in final replay).

No network listener, no external probe: all test input is constructed in
memory by `driver.cpp`. Fetching the advisory pages and raw source files
above was read-only provisioning.

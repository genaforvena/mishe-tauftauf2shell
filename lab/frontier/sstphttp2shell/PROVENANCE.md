# Provenance — sstphttp2shell (CVE-2026-138700)

## Primary claims (provisioning only, no probing)

- NVD CVE API, `pubStartDate=2026-11-29T00:00:00.000`,
  `pubEndDate=2026-11-30T23:59:59.000`, record saved verbatim as
  `evidence/nvd-138700.json`. Published `2026-11-30T14:17:34.770`, source
  `patrick@puiterwijk.org`, CWE-121, CVSS 3.1 7.5
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`.
- Red Hat Bugzilla 2586052, XML receipt `evidence/bugzilla-2586052.xml`.
- GitLab `sstp-project/sstp-client` fix commit
  `289866a427b462f37af4c6c4842721c98c49a5f5`
  ("Fixing up Coverity scan issues.", parent `c54623a6`, 2026-11-15),
  diff `evidence/fix-commit.diff`, metadata `evidence/fix-commit.meta`.
  No release tag contains the fix; latest tag is 1.0.20.

## Pinned bytes

| artifact | SHA-256 |
| --- | --- |
| `sstp-client-1.0.20-dd243124.tar.gz` (tag 1.0.20 = `dd243124a1b702a978437082f47dc7b07c9519e5`) | `dd08cbaf51b6fa5bc633912e5a2124a9f57872d573f928815711c8b312023c2e` |
| `sstp-client-fix-289866a4.tar.gz` (fix commit) | `d2a5517acb6e5c00547eb63b209ae3fc29985a8b98cd43c5a5dd464ed5367de4` |
| `sstp-buff.c.pinned-vuln` | `0aae1aa5d50127b1375c207cf38eac2b9ac3ab4933581f48650390a9dbdb1a31` |
| `sstp-buff.c.pinned-fixed` | `06d46d98c211d605c66f2f566daba57b675fd5560fbdc41c3f2e4bfb718e7dfb` |
| pinned `src/sstp-buff.h` | `674d57a27f3be19da39189ba710771cc80a8a7685ab51adf48fd0343433847c5` |

`genfn.py` extracts pinned lines 21..71 (vulnerable) and 21..73 (fixed)
byte-for-byte into `work/*.inc` with `#line 21 "src/sstp-buff.c"`. The sink
is never retyped; `harness.c` supplies only type shims and the crafted input.

## Build and replay

`sh build.sh` → gcc + clang ASan and plain binaries for both pinned variants.
`sh wire-build.sh` → autoreconf/configure/make of the **real** `sstpc` from
each pinned tree with `CFLAGS=-fsanitize=address -g -O0`; a one-day
self-signed cert for `localhost` / `IP:127.0.0.1` is generated locally.
`sh run-all.sh` produces all `evidence/*.log` and `evidence/*.rc`; final
line `RUN_ALL_OK 42 PASS / 0 FAIL`, rc 0. `gdb-build.sh` / `gdb-run.sh`
build a non-ASan real client from the same pinned archive and break at
`sstp-http.c:158` to read chosen bytes in the live frame.

All wire traffic is loopback-only: `wire-server.py` binds
`127.0.0.1:8443`, the real client is invoked as `localhost:8443`. No
external host is contacted by any runner.

## Known limits

Chosen-byte readback is now observed in the live client frame with GDB after
the call returns (`array=0x7fffffffd870`, `sizeof(array)=1120`, frame bytes
`48 30 37 00` at +1120 and `47 48 49 4a…` at +1152); the guarded harness
block remains a second, deterministic observation. No downstream pointer/IP
control, no R5 claim. ASan aborts the instrumented client before return, so
the live readback necessarily uses the non-ASan build.

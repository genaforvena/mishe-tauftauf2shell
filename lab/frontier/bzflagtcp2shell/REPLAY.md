# bzflagtcp2shell — clean-archive replay (W396, 2026-11-29)

Replayed the committed staged tree in a fresh directory outside the checkout:

```
git archive 15e9c632 lab/frontier/bzflagtcp2shell | sha256sum
5c2299f240a7b063cc133ba63145ed160cb1cdb53dba5d49f141f718160dcc45  -
```

`tar -x` into `/tmp/w396-bzflag`, then `bash
lab/frontier/bzflagtcp2shell/harness/run.sh` with no edits. Output:

```
pins/v2.4.30.tar.gz: OK
pins/v2.4.32.tar.gz: OK
pins/fix-8e501d6.patch: OK
fn-vuln.inc bytes=2636 sha256=1216255099eb16c3
fn-fixed.inc bytes=3353 sha256=60cadba9e971a6f6
PASS vuln ASan WRITE via pinned receive()
PASS vuln safe len=1020 clean
PASS fixed 2.4.32 rejects len=1024
PASS vuln plain chosen bytes at tcpmsg-16
PASS fixed plain no chosen-byte write
RUN_ALL_OK 5 PASS / 0 FAIL
```

rc 0. The runner provisioned both public tag archives and the fix patch from
their pinned URLs because the clean archive intentionally excludes large
binaries; `sha256sum -c PINS.sha256` verified every fetch before extraction.
No external address was contacted beyond the public provisioning endpoints.
No live `bzfs` process was used. Grades unchanged: R1/R2/R3 real loopback
wire into pinned functions, R4 LIMITED harness-supplied object, R5 NO.

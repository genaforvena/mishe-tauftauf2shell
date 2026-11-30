# W409 wire harness provenance

`replay.py` is this plant's standalone driver for the two-phase `XkbSetMap`
recipe in the fix commit
`89101a6c6618f543d7502f2077c7ef1a507af256`
(<https://gitlab.freedesktop.org/xorg/xserver/-/commit/89101a6c6618.patch>),
`test/pyxtest/test_xkb.py::TestXkbSetMapOverflows::test_resize_key_type_size_syms_overflow`.
Chosen keysyms were changed from `0x61+s` to alternating `0x41414141` /
`0x51515151`; everything else in the request sequence follows upstream.

`xclient.py`, `x11.py`, `xkb.py` and `proto/{__init__,x11,xkb,bigrequests}.py`
are unmodified files from `test/pyxtest/` at that commit
(<https://gitlab.freedesktop.org/xorg/xserver>), SPDX-License-Identifier: MIT
where marked. They are vendored only so the wire replay is reproducible
offline once this checkout exists; they are not part of the finding.

Run: `DISPLAY_NUM=99 sh run.sh` from this directory. It starts Xvfb with
`-nolisten tcp` on a loopback Unix socket only, captures raw output into
`../evidence/wire-*.out`, and prints `WIRE_OK` when the 63-level case aborts
inside `SrvXkbResizeKeyType` and the 3-level control stays alive.

## W410 instrumented builds (2026-11-30)

Both builds are out-of-tree meson builds from the pinned 21.1.24 tree at
`lab/frontier/xipassiveungrab2shell/src/pinned/xorg-server-21.1.24/`, kept in
the gitignored site artifacts `w410-asan/build` and `w410-plain/build`.
Flags common to both:
`-Dxvfb=true -Dxorg=false -Dxnest=false -Dxephyr=false -Dglamor=false
-Dglx=false -Ddocs=false -Dlisten_tcp=false -Dxv=false -Dxvmc=false
-Ddri1=false -Ddri2=false -Ddri3=false -Ddrm=false -Dudev=false
-Dsystemd_logind=false -Dsecure-rpc=false`, target `hw/vfb/Xvfb`, `-j2`.

- ASan: `CFLAGS='-O1 -g -fsanitize=address -fno-omit-frame-pointer
  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0'` and `LDFLAGS=-fsanitize=address`.
  Binary SHA-256
  `b08fb2a8e52caea6450e4d1d81e778cd6f98037a7797df30ae44debba19921eb`.
  `XVFB_BIN=<asan Xvfb> EVIDENCE_DIR=<artifact>/evidence DISPLAY_NUM=98 sh
  run.sh` → `ATTACK_OK`/`CONTROL_OK`/`WIRE_OK` rc 0 with
  `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=1:halt_on_error=1`.
  Raw report: `../evidence/wire-asan-xvfb-attack.out` (SHA-256
  `607a70c5511f994861bef2f20341b4cfe2a129ee17e1f6cdbd0281c7ea2557b2`).
- Plain GDB: `CFLAGS='-O0 -g -fno-omit-frame-pointer -U_FORTIFY_SOURCE
  -D_FORTIFY_SOURCE=0'`; binary SHA-256
  `77318e68ff8942c1fd77ff6ea3eacd8dbca4931637a5c0b0909c91fecc2c425c`.
  `inspect-watch.gdb` sets a conditional breakpoint at the first OOB
  `memcpy` (`XKBMAlloc.c:404`, when
  `nSyms + 63*g >= size_syms`), watches the destination word and dumps the
  copied bytes. Raw log: `../evidence/wire-gdb-watch.log` (SHA-256
  `ba0b6c6372f2fe9c12901bfa0339d689929d1bea4255e364913c9a78ff597c3d`).

`run.sh` takes `XVFB_BIN` and `EVIDENCE_DIR` overrides so the same replay
drives the host, ASan and plain binaries without overwriting W409 logs.

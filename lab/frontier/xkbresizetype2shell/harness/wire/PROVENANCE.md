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

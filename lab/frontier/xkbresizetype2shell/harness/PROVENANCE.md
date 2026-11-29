# Provenance — CVE-2026-93518 pinned-function harness (W408)

## Claim sources (read-only provisioning, no external probing)

- X.Org advisory 2026-10-07, message 003747:
  <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>.
  CVE-2026-93518 (ZDI-CAN-31834): `size_syms` in `XkbResizeKeyType()` is
  `unsigned short`; `(nTotal * 15) / 10` truncates for large `nTotal`, giving
  an undersized `calloc` and a subsequent heap overflow. Fixed in
  xorg-server 21.1.25 / Xwayland 24.1.14.
- Fix commit `89101a6c6618f543d7502f2077c7ef1a507af256`:
  <https://gitlab.freedesktop.org/xorg/xserver/-/commit/89101a6c6618.patch>.
  Widens `size_syms`/`num_syms`/`size_acts`/`num_acts` to `unsigned int` in
  `include/xkbstr.h` and adds `if (nTotal > INT_MAX / 15) return BadAlloc;`
  before the multiply in `xkb/XKBMAlloc.c`. The upstream patch also adds a
  Python regression test (two-phase `XkbSetMap`); it is not used here.
- Vulnerable source: xorg-server 21.1.24 tree already pinned under
  `lab/frontier/xipassiveungrab2shell/src/pinned/xorg-server-21.1.24/`.
  Fixed source: raw `xorg-server-21.1.25` tag from the same GitLab repository.

## Exact pins (SHA-256)

| file | hash |
|---|---|
| `../src/pinned/XKBMAlloc-21.1.24.c` | `109619b5c6911cc89107cf65cfd201409500bc5e249e3e3fcb5042c7f34354ec` |
| `../src/pinned/XKBMAlloc-21.1.25.c` | `5a4164f2c50878b0a504bc84da0dc03152c0b705343653472a14c3feabb62fa4` |
| `../src/pinned/xkbstr-21.1.24.h` | `4dce49e2971615385655841f7312bf31c56b62b423826f62274c9cc238baf6a4` |
| `../src/pinned/xkbstr-21.1.25.h` | `74805f13f671025a231792abb07546c7f0efe250aee535362e4586d0e1eda6a3` |
| `../src/pinned/89101a6c6618.patch` | `6396ce4190e49a762e62d132463bf786650b5b817f92bae179a475ef274d33db` |
| `../src/pinned/XKB.h` | `fe1ad789175ca423f5ba8a9797853b076d9fe887c93912ec59dd371ea8ab78bd` |
| `fn-vuln.inc` (21.1.24 lines 267-468) | `cee56ac4579ccaeca839e60714ba15b104d4b9ca72fa53a10d0f06bebfacd76b` |
| `fn-fixed.inc` (21.1.25 lines 267-469) | `98d708f5e9e79d70a99100ad60505e74df271b84bedfaf8be1aebf58fb17108a` |

`run.sh` re-checks every hash and re-derives both slices with `sed`, so a
silent source edit fails the replay. The only difference between the two
function slices is the upstream two-line `INT_MAX / 15` guard; the difference
in observed allocation size comes from the pinned header widening the struct
field from `unsigned short` to `unsigned int`.

## What is and is not server-derived

- Verbatim: the whole `XkbResizeKeyType()` body in `fn-vuln.inc` / `fn-fixed.inc`,
  struct field types from `xkbstr.h` (21.1.24 and 21.1.25), access macros
  copied from pinned `xkbstr.h`, and constants from the pinned `XKB.h` copy.
- Local scaffold: `driver.c` setup builds an `XkbDescRec` with 248 keys, four
  groups per key, width 2, all four group type indices set to a custom type 5,
  and a pre-existing client `syms` array filled with a chosen pattern. No
  `XkbSetMap` wire parsing, X server, socket or rendering path is involved.
  `Bool`/`Status`/`KeyCode`/`KeySym`/`Atom` typedefs match the pinned headers.
- `WRAP_ARENA` replaces `calloc`/`free` with a prefilled 4 MiB static arena so
  bytes past the logical object are readable in a non-ASan build. It changes
  placement only; the sink arithmetic and both `memcpy` loops are untouched.
  The default heap contents of a real X server were not measured.

## Observed arithmetic

For 248 keys, four groups, width 2 and `new_num_lvls=63`, the verbatim loop
computes `nTotal = 1 + 248 * 4 * 63 = 62497`, so the untruncated size is
`(62497 * 15) / 10 = 93745` elements. Assignment to the 16-bit field stores
`28209`; `calloc(28209, sizeof(KeySym))` is 225672 bytes on this 64-bit host.
The copy loop writes up to element `62441`; ASan reports a true `WRITE of
size 16` at `fn-vuln.inc:138`, 1640 bytes past the 225672-byte region (the
`g=3` group copy is issued first). The arena marker finds the first chosen
word at byte 225800, 128 bytes past the allocation, with a 16-byte chosen run;
the gap is the 63-element stride, not extra writes. Fixed: `SIZE_SYMS=93745`,
allocation 749960 bytes, clean. Safe `new_num_lvls=3`: `SIZE_SYMS=4465`,
no overflow.

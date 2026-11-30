# W425 bounded experiment: the in-use chunk after `GSM_MultiWAPSettings`

Date 2026-11-30, plain vulnerable build (no ASan), GDB 15.1 with ASLR off.
Read-only instrumentation: no pinned source, binary or harness change. The
throwaway GDB Python tracers lived in `/tmp`; only inputs and raw logs are kept
here. No external contact: every input is a local file.

## What the neighbouring 224-byte chunk is

`gconv-chunk-id.log`: a malloc-return tracer (one-shot breakpoint at each
`malloc` return address) plus the `backtext.c:2815` / `Number >= 5` breakpoint.
With `settings = 0x555555687d50`, the settings request is `malloc(3140)` at
`LoadBackup backtext.c:3505`. The chunk header `0xe1` sits at `settings+3368`;
its 216-byte user area starts at `settings+3376 = 0x555555688a80` and was
returned by a `malloc(208)` whose caller backtrace is:

```
__gconv_lookup_cache (gconv_cache.c:361)
__gconv_find_transform (gconv_db.c:717)
__wcsmbs_getfct / __wcsmbs_load_conv / get_gconv_fcts
__GI___mbrtowc -> mbtowc (mbtowc.c:63)
EncodeWithUnicodeAlphabetChecked (coding.c:206)
```

i.e. the chunk is a **live glibc gconv step object**, allocated lazily by the
`mbtowc` inside `EncodeUnicode` that writes the chosen `Title05` value. It is
not an unallocated redzone and not an INI structure. At user+40 the intact
value is `0x00007ffff7a30c20`, symbolized as the libc function
`__gconv_transform_internal_utf8` — a function pointer in that live object.

## Long chosen value reaches the function pointer

`wap-20-long-title.backup` is the pinned 20-entry PoC with only `Title05`
changed from `"TAUF05TAUF05"` to the 38-character
`"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789AB"` (all other keys byte-identical).
`StoreUTF16` writes each chosen UTF-16 pair into `Settings[5].Title`, which
starts at chunk user+12 and overlaps the live object. `gconv-long-title-pointer.log`:
at `Number = 5`, chunk header `0xe1`, and

```
user+40 = 0x5200510050004f00   (bytes 00 4f 00 50 00 51 00 52 = UTF-16 "OPQR")
```

so file-chosen bytes replace the whole live `__gconv_transform_internal_utf8`
function-pointer field. The value is **not** an arbitrary address: UTF-16
encoding forces an alternating-zero pattern, so no chosen control-flow target
was constructed.

## Consumer check — negative

`gconv-watchpoint-negative.log`: after the overwrite, a hardware watchpoint on
that pointer was armed and execution continued. The watchpoint never fired.
The process instead reached the already-preserved `SIGBUS` in `INI_GetValue`
(`cfg.c:441`, `User06Unicode`) from INI-structure corruption. No dereference
of the overwritten function pointer, no jump to a chosen address and no
command side effect was observed. Preserve this negative; it is why R4 stays
LIMITED rather than becoming a pointer-control/control-flow claim.

## Controls

`vuln-long-title-asan.log`: the long-title input still gives
`WRITE of size 1`, `38 bytes after 3140-byte region`,
`ReadBackupTextLen backtext.c:279` <- `ReadWAPSettingsEntry :2848` <-
`LoadBackup :3505`, rc 1. `fixed-long-title.log`: released 1.45.2 prints
`Corrupted data returned by phone.`, rc 160, no ASan. The overflow cause is
unchanged; only the chosen-byte length differs.

## Grade effect

R1/R2/R3 unchanged. R4 stays **LIMITED**: file-chosen UTF-16 bytes now reach an
identified live glibc gconv object and fully replace its function-pointer
field, but no chosen pointer was dereferenced and no control flow was
exercised, so "no control-flow target demonstrated" replaces the older
"no identified live victim object / pointer". R5 **NOT CLAIMED**: local text
backup conversion, no remote request and no command side effect.

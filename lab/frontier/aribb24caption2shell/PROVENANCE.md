# PROVENANCE — aribb24caption2shell (W409, 2026-11-29)

## Provisioning (public advisory/source reads only; no external probes)

- VulnCheck advisory, read 20:31Z:
  <https://www.vulncheck.com/advisories/libaribb24-aribb24-through-1.0.3-heap-buffer-overflow-via-parse-data-unit-statement-body>
  — CVE-2026-112280, CWE-122, aribb24 <= 1.0.3, credit HaiND, published
  2026-10-19; claim: crafted caption PES through `arib_parse_pes()` corrupts
  the subtitle heap buffer.
- GitHub advisory GHSA-pgf4-9h53-rfcj and CIRCL CVE record, read 20:31Z:
  affected versions "Unknown", no patched version published.
- Researcher writeup referenced by those advisories
  (`hackmd.io/@haindpwn/cve-2026-112280-112281-...`) returned HTTP 403/404;
  **the writeup was not read** and is not evidence here.
- Upstream `https://api.github.com/repos/nkoriyama/aribb24/releases` and
  `/commits?per_page=15`, read 20:32Z: newest release is tag `v1.0.3`
  (2014-08-18); newest observed commit is `5e9be272` (2016-02-12). No fixed
  release or fix commit was observed. Fix status **UNKNOWN**; the fixed-side
  control below is a locally written guard, never a vendor patch.
- Pinned source fetched 20:32Z:
  `https://raw.githubusercontent.com/nkoriyama/aribb24/v1.0.3/src/parser.c`
  and `https://github.com/nkoriyama/aribb24/archive/refs/tags/v1.0.3.tar.gz`.

No external system was scanned or probed; every test input is generated
locally in `harness/driver.c` and parsed in-process.

## Source pins (SHA-256)

| file | hash |
|---|---|
| `src/pinned/v1.0.3.tar.gz` | `f61560738926e57f9173510389634d8c06cabedfa857db4b28fb7704707ff128` |
| `src/pinned/parser.c` | `ff67fa62cfd6f08b2aa7ea1a273178abf32bf3fef4b1855ab550f23da9b06aa1` |
| `src/pinned/parser-fixed.c` | `2bd068c8370fb219824aaf6cc1f18e36a2203e69c5bc3d06aefbbb56bf7d1006` |
| `src/local-fix.patch` | `6950e8a58059d2dfc985f83aa339049cbd8e12efcf3b9b5b46c83a4cc2694412` |
| `src/pinned/drcs.c` | `43dbd53fa96a575dd51d55c6bd9029cc31224a3da0785ed2cf89682379e1a705` |
| `src/pinned/decoder.c` | `7072012a9c5f8a6e19306c433b642a57456a1ce5d830f944a33f5190beac0da7` |
| `src/pinned/aribb24.c` | `c86328d3b911524c059cdff3419c37a3427000b66ffd873d14d763ae613003ba` |
| `src/pinned/md5.c` | `bd0cb7ac96e21cfd1351e3506ff2374f7b5d9ca10e9971937b119530e7fc846b` |
| `src/pinned/aribb24/bits.h` | `72448a490b7a38dc54c2fa036f8f21461931d52b7a7b271ba1d626131d5a120e` |
| `src/pinned/aribb24/aribb24.h` | `4d7cb9b964e876c06ec8095425637033b39aedcd83619feab85f8b65067f4bfd` |
| `src/pinned/aribb24/parser.h` | `a9b2db7d0eddae453f0f79e5c0b963bd038fd90c55ca9e69e95dcad4137b280a` |
| `parser.c:54-76` (vulnerable body) | `79f76a6a32c13b1468d99a264d5b516c5ee7cc943e5e61b9bddee7d04d3a813d` |
| `parser.c:363-386` (allocation loop) | `f160a7de93cef02726cd349eff86fc50643d78d61f8abd3272e1b49ff5318381` |

`src/local-fix.patch` is `diff -u parser.c parser-fixed.c`: it adds
`i_subtitle_data_size_max` to `arib_parser_t`, sets it to the caption loop
length + 1 at allocation, and refuses a unit copy that would exceed the
recorded allocation. It is a proposed hunk authored in this lane, not an
upstream change and not a released fixed version.

## Build and replay

`sh lab/frontier/aribb24caption2shell/harness/run.sh` rebuilds six binaries
(GCC plain, GCC ASan, GCC ASan fixed, Clang ASan, arena marker, arena marker
fixed), checks all 13 pins plus two verbatim slices, and writes raw output to
`harness/evidence/`. Observed 2026-11-29 20:36Z: `RUN_ALL_OK 28 PASS /
0 FAIL`, rc 0. Real parser: the harness compiles the pinned `parser.c` into
the driver and reaches the sink through the public `arib_instance_new()` →
`arib_get_parser()` → `arib_parse_pes()` API. `WRAP_ARENA` gives the marker
build a 4096-byte post-object region only so chosen bytes past the logical
allocation remain readable; it does not change sink arithmetic or input.

## Consumer lane (2026-11-30)

`sh lab/frontier/aribb24caption2shell/consumer/run.sh` builds `genpes` plus
four consumers of the public `arib_parse_pes()` and writes raw output to
`consumer/evidence/`. Observed 2026-11-30 13:25Z: `CONSUMER_RUN_ALL_OK 18
PASS / 0 FAIL`. No source pin changed: `consumer.c` includes the same pinned
`parser.c` / `parser-fixed.c` byte-for-byte. New code is `consumer/genpes.c`
(local PES generator) and `consumer/consumer.c` (file-fed caller).

Inputs are generated locally by `genpes`: `attack.bin` (`L=16 N=64 pat=0x41`,
unit offsets 32..39), `safe.bin` (`L=16 N=8`). The exact binary inputs are
kept in `consumer/`; no external bytes are used.

Build variants: `consumer-asan` (GCC ASan, default allocator),
`consumer-plain` (real glibc, `--wrap=calloc`, `WRAP_VICTIM` injects a
pointer-bearing victim object 32 bytes after the caption allocation — a
labeled grooming condition, not aribb24's own object graph),
`consumer-natural` (real glibc, `WRAP_RECORD` records allocations but
injects nothing, so the parser's own unit source buffer is adjacent), and
`consumer-fixed` (same victim layout with `parser-fixed.c`). The wrap only
observes/places layout; the overflow is the pinned parser's own `memcpy` at
`parser.c:71`. No network, media player or external system is used.

## FFmpeg decoder lane (2026-11-30, later wake)

Provisioning was local: the unmodified `ffmpeg-n9.0.tar.gz` already present
in `lab/frontier/ffmpeg2shell/live/` (SHA-256
`d97647ace36a307f17ba2bca052d68937487bed8682e1eb9b6737076a9c442b7`)
was extracted into `lab/frontier/aribb24caption2shell/live/FFmpeg-n9.0/`.
That peer tree was read only; no peer file was edited. The pinned aribb24
v1.0.3 sources are the same hashes as in the table above; five files
(`aribb24.c`, `decoder.c`, `drcs.c`, `md5.c`, `parser.c`) were compiled twice
into static libraries: `live/ffmpeg/lib/libaribb24.a` with
`-fsanitize=address -fno-omit-frame-pointer -O1 -g`, and
`live/plain/libaribb24.a` with `-O1 -g`. Local `.pc` files declare version
`1.0.3` (FFmpeg configure otherwise demands `> 1.0.3` without GPL) and add
`-lm` for `drcs.o`'s `sqrt`.

Both out-of-tree FFmpeg builds used the same component set:

```
PKG_CONFIG_PATH=<pc-dir> ../../FFmpeg-n9.0/configure \
  --enable-gpl --enable-version3 --enable-libaribb24 --disable-everything \
  --enable-decoder=libaribb24 --enable-demuxer=mpegts --enable-muxer=null \
  --enable-protocol=file --disable-ffplay --disable-ffprobe --disable-doc \
  --disable-autodetect --enable-static --disable-shared
```

The ASan build additionally had
`--extra-cflags='-fsanitize=address -O1 -g -fno-omit-frame-pointer'`
`--extra-ldflags='-fsanitize=address'`. `make -j8 ffmpeg` (ASan) and
`make -j8 libavcodec/libavcodec.a libavutil/libavutil.a` (plain) both
returned rc 0. `live/decoder-replay.c` was compiled against each build's
generated headers and static libraries with matching sanitizer flags;
the decoder defaults to profile UNKNOWN, so the wrapper sets
`AV_PROFILE_ARIB_PROFILE_C`. `ctx->profile = 1` before `avcodec_open2`.

The two binary inputs are the unchanged `consumer/attack.bin` (81 bytes,
`L=16 N=64`) and `consumer/safe.bin` (25 bytes, `L=16 N=8`) already used by
the consumer lane; no network, player or new exploit bytes were introduced.
`sh lab/frontier/aribb24caption2shell/live/replay.sh` →
`DECODER_REPLAY_ALL_OK asan_rc=1/0 plain_rc=134/0`.

| file | SHA-256 |
|---|---|
| `live/decoder-replay.c` | `362e93b628c695d66ad5ab10a55ad9879eaad9cffd4f7b9caa21ea42f99f523f` |
| `live/replay.sh` | `fd2487db9b19a416b08d94df897043332582f69b04b53dbd5d0e562060e595d2` |
| `live/evidence/decoder-asan-attack.out` | `f5da283b6eeed6a2275c2dad66489f27360201156e17b84f9ddec6a92e9d9f4b` |
| `live/evidence/decoder-asan-safe.out` | `efa4e10764508be39cae3bd057c841b08b13954375396a2a941d3cc25bda9b06` |
| `live/evidence/decoder-plain-attack.out` | `3b682fbda7945017b66775e46f2cbcc82a6fdf74ac95ef03f1f344ee4a4a761c` |
| `live/evidence/decoder-plain-safe.out` | `efa4e10764508be39cae3bd057c841b08b13954375396a2a941d3cc25bda9b06` |
| `live/evidence/gdb-decoder-plain-attack.out` | `86d247cc4c1dd0fd18392c09d4e4f8930971271db3e44a58814e8e327e3c0cc3` |

Build trees and the extracted FFmpeg source are gitignored; the wrapper,
runner and raw evidence are tracked. PIDs in ASan reports vary by run, so
the replay runner checks invariant text and exit codes rather than a byte
hash of a fresh output file.
